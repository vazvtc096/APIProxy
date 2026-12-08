"""细粒度功能开关：路径匹配、批量、空模块卸载、请求门禁。"""
import json
import os
import subprocess
import sys
import textwrap

import pytest

from APIProxy import feature_registry as features
from APIProxy import module_registry as modules


@pytest.fixture(autouse=True)
def _clean_feature_state():
    from APIProxy.ops_settings import save_blob

    def _clear():
        save_blob('feature_state', {'enabled': [], 'disabled': []})
        save_blob('module_state', {'enabled': [], 'disabled': []})
        modules.reset_runtime_state()

    _clear()
    yield
    _clear()


@pytest.fixture
def restored_routes(app):
    yield
    for spec in modules._SPECS:
        if spec.blueprints:
            modules.register_blueprints(app, only=[spec.name])


# ---------------------------------------------------------------------------
# 匹配语义
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('pattern,path,expected', [
    ('builtin.social.posts', 'builtin.social.posts', True),
    ('builtin.social.*', 'builtin.social.posts', True),
    ('builtin.social.*', 'builtin.social.posts.extra', False),
    ('builtin.social.**', 'builtin.social.posts.extra', True),
    ('*.*', 'builtin.social', True),
    ('*.*', 'builtin.social.posts', False),
    ('builtin.*', 'builtin.social', True),
    ('**', 'plugin.foo.deep.nested', True),
    ('builtin.proxy.*', 'builtin.social.posts', False),
])
def test_match_semantics(pattern, path, expected):
    assert features._matches(pattern, path) is expected


@pytest.mark.parametrize('bad', ['a.*.b', 'builtin.*.chat', '** .foo'])
def test_middle_wildcard_is_rejected(bad):
    with pytest.raises(features.FeatureError):
        features.validate_pattern(bad)


def test_legacy_module_selection_is_translated(monkeypatch):
    """旧部署写 ENABLED_MODULES=core,auth，升级后不能变成「全关」。"""
    monkeypatch.delenv('ENABLED_FEATURES', raising=False)
    monkeypatch.setenv('ENABLED_MODULES', 'core,auth')
    features.reset_runtime_state()
    positive, negative = features._parse_selection()
    assert 'builtin.core.**' in positive
    assert 'builtin.auth.**' in positive
    assert all('builtin.social' not in p for p in positive)


def test_default_enables_everything():
    features.reset_runtime_state()
    assert features.selection_report()['positive'] == ['**']
    assert len(features.enabled_features()) == len(features._FEATURES)


# ---------------------------------------------------------------------------
# 功能项与模块的关系
# ---------------------------------------------------------------------------

def test_features_have_unique_paths_and_valid_modules():
    paths = [f.path for f in features._FEATURES.values()]
    assert len(paths) == len(set(paths))
    for f in features._FEATURES.values():
        assert f.domain in ('builtin', 'plugin'), f.path
        assert f.module in modules.MODULES or f.plugin_id, f.path
        assert f.detail, f'功能 {f.path} 缺少 module.detail 说明'


def test_base_features_cannot_be_disabled():
    ok, msg = features.set_feature('builtin.auth.session', False, persist=False)
    assert ok is False
    assert '基础功能' in msg
    assert features.is_feature_enabled('builtin.auth.session')


def test_disabling_one_feature_keeps_others_in_module():
    ok, msg = features.set_feature('builtin.social.redpacket', False, persist=False)
    assert ok, msg
    assert not features.is_feature_enabled('builtin.social.redpacket')
    assert features.is_feature_enabled('builtin.social.chat')
    assert 'social' in features.enabled_modules()


def test_disabling_all_features_of_module_unloads_it():
    """没有任何功能启用的模块必须被整体卸载（不留空壳）。"""
    features.set_pattern('builtin.social.**', False, persist=False)
    assert 'social' not in features.enabled_modules()
    assert 'builtin.social.chat' not in features.enabled_features()


def test_batch_enable_and_disable():
    count, changed = features.set_pattern('builtin.notifications.*', False,
                                          persist=False)
    assert count >= 1 and changed
    assert 'builtin.notifications.inbox' not in features.enabled_features()

    count2, _ = features.set_pattern('builtin.notifications.*', True, persist=False)
    assert count2 >= 1
    assert 'builtin.notifications.inbox' in features.enabled_features()


def test_exclude_pattern_wins():
    features.reset_runtime_state()
    assert features.is_feature_enabled('builtin.social.chat')
    features.set_feature('builtin.social.chat', False, persist=False)
    assert not features.is_feature_enabled('builtin.social.chat')


def test_plugin_feature_registration_lifecycle():
    spec = features.FeatureSpec(path='plugin.demo.hello', title='演示',
                                detail='测试用插件功能', plugin_id='demo')
    features.register_feature(spec)
    try:
        assert features.is_feature_enabled('plugin.demo.hello')  # 默认全开
        features.set_pattern('plugin.demo.**', False, persist=False)
        assert not features.is_feature_enabled('plugin.demo.hello')
        assert features.unregister_feature('plugin.demo.hello')
    finally:
        features.unregister_feature('plugin.demo.hello')


def test_duplicate_feature_registration_rejected():
    spec = features.FeatureSpec(path='builtin.social.chat', title='重复',
                                detail='不应注册成功')
    with pytest.raises(features.FeatureError):
        features.register_feature(spec)


# ---------------------------------------------------------------------------
# 请求门禁：关掉一个功能，只影响该功能的路由
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_redpacket_gate_does_not_break_chat(app, client, restored_routes):
    features.set_feature('builtin.social.redpacket', False, persist=False)
    modules._invalidate_cache()

    r = await client.get('/api/chat/redpacket')
    assert r.status_code == 404

    # 私信路由仍应由业务决定（401/403），而不是被功能门禁拦成 404
    r2 = await client.get('/api/chat/conversations')
    assert r2.status_code != 404


@pytest.mark.asyncio
async def test_disabled_module_still_404(app, client, restored_routes):
    features.set_pattern('builtin.social.**', False, persist=False)
    modules._invalidate_cache()
    r = await client.get('/api/posts')
    assert r.status_code == 404


def test_unload_empty_modules_frees_code(app, restored_routes):
    features.set_pattern('builtin.notifications.**', False, persist=False)
    modules._invalidate_cache()
    before = len(list(app.url_map.iter_rules()))
    unloaded = modules.unload_empty_modules(app)
    assert 'notifications' in unloaded
    assert len(list(app.url_map.iter_rules())) < before


# ---------------------------------------------------------------------------
# 冷加载：功能路径也能裁剪镜像
# ---------------------------------------------------------------------------

def _run(code, **env):
    e = dict(os.environ)
    pkg_parent = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    e.update({'PYTHONPATH': pkg_parent, 'DB_TYPE': 'sqlite', 'DATABASE_URL': '',
              'REDIS_URL': '', 'SQLITE_JOURNAL_MODE': 'delete'})
    e.update({k: str(v) for k, v in env.items()})
    p = subprocess.run([sys.executable, '-c', textwrap.dedent(code)],
                       capture_output=True, text=True, cwd=e['PYTHONPATH'],
                       env=e, timeout=180)
    assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
    return p.stdout


def test_cold_load_by_feature_pattern():
    out = _run("""
        import json, sys
        from APIProxy.__main__ import create_app
        app = create_app()
        mods = sorted(m for m in sys.modules if m.startswith('APIProxy.routes.'))
        print('MODS=' + json.dumps(mods))
        print('N=' + str(len(list(app.url_map.iter_rules()))))
    """, ENABLED_FEATURES='builtin.core.**,builtin.auth.**,builtin.user.**')
    mods = json.loads(next(l for l in out.splitlines() if l.startswith('MODS='))[5:])
    assert not any('routes.social' in m for m in mods)
    assert not any('routes.recharge' in m for m in mods)


def test_selection_report_has_unloaded_modules():
    features.set_pattern('builtin.cluster.**', False, persist=False)
    features.set_pattern('builtin.cache.**', False, persist=False)
    report = features.selection_report()
    assert 'cluster' in report['unloaded_modules']
    assert 'cache' in report['unloaded_modules']
