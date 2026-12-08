"""选择性模块加载 / 运行时启停 / 模块热重载的测试。

覆盖三件事，每一件都有「看起来能做但其实没做」的假实现，测试就是钉住它们：

1. **冷加载**：未启用的模块**不该被 import**。只把蓝图跳过、却仍然 import
   整个路由模块，省不了任何内存与启动时间——用子进程检查 sys.modules。
2. **热启停**：禁用后路由要真的消失（404），启用后要真的回来（不是靠门禁
   放行但路由本来就在）。
3. **热重载**：摘除 → 重注册的往返必须无损（规则数量、视图函数都要对得上）。
"""
import json
import os
import subprocess
import sys
import textwrap

import pytest

from APIProxy import module_registry as modules

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PKG_PARENT = os.path.dirname(_ROOT)


@pytest.fixture(autouse=True)
def _clean_module_state():
    """每个用例前后重置运行时开关，避免用例间（含持久化状态）互相污染。"""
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
    """用例改动路由后自动挂回来——`app` 是 session 级夹具，脏了会影响后续用例。"""
    yield
    for spec in modules._SPECS:
        if spec.blueprints:
            modules.register_blueprints(app, only=[spec.name])


def _subprocess_env(**extra):
    env = dict(os.environ)
    env.update({
        'PYTHONPATH': _PKG_PARENT,
        'DB_TYPE': 'sqlite',
        'DATABASE_URL': '',
        'REDIS_URL': '',
        'SQLITE_JOURNAL_MODE': 'delete',
    })
    env.update({k: str(v) for k, v in extra.items()})
    return env


def _run(code: str, **env_extra):
    proc = subprocess.run([sys.executable, '-c', textwrap.dedent(code)],
                          capture_output=True, text=True,
                          cwd=_PKG_PARENT, env=_subprocess_env(**env_extra),
                          timeout=180)
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    return proc.stdout


# ---------------------------------------------------------------------------
# 注册表自身的一致性
# ---------------------------------------------------------------------------

def test_every_blueprint_reference_is_importable():
    """规格里写的 `module:attr` 必须真的能 import。

    这条守卫防的是「改名后忘了改注册表」：RENAME 之后模块表如果指向不存在的
    属性，冷加载时该模块会静默变成空模块（既不报错也没路由），非常难查。
    """
    broken = []
    for spec in modules._SPECS:
        for ref in spec.blueprints:
            try:
                bp = modules._import_attr(ref)
            except Exception as e:
                broken.append(f'{spec.name} -> {ref}: {e}')
                continue
            if not hasattr(bp, 'name'):
                broken.append(f'{spec.name} -> {ref}: 不是蓝图对象')
    assert not broken, '模块表里的蓝图引用失效：\n' + '\n'.join(broken)


def test_every_service_reference_is_importable():
    """服务与停止函数同样必须可达（否则「禁用模块」会静默停不掉后台任务）。"""
    broken = []
    for spec in modules._SPECS:
        for ref in spec.services + spec.stops:
            try:
                modules._import_attr(ref)
            except Exception as e:
                broken.append(f'{spec.name} -> {ref}: {e}')
    assert not broken, '模块表里的服务引用失效：\n' + '\n'.join(broken)


def test_requires_only_reference_known_modules():
    for spec in modules._SPECS:
        for dep in spec.requires:
            assert dep in modules.MODULES, f'{spec.name} 依赖了未知模块 {dep}'


def test_no_duplicate_module_names():
    names = [s.name for s in modules._SPECS]
    assert len(names) == len(set(names))


def test_no_blueprint_registered_by_two_modules():
    """一个蓝图只能属于一个模块，否则门禁的 endpoint 映射会随机命中。"""
    seen: dict[str, str] = {}
    for spec in modules._SPECS:
        for ref in spec.blueprints:
            assert ref not in seen, f'{ref} 同时属于 {seen[ref]} 与 {spec.name}'
            seen[ref] = spec.name


# ---------------------------------------------------------------------------
# 选择解析
# ---------------------------------------------------------------------------

def test_parse_selection_whitelist_blacklist_and_wildcard():
    keep, drop = modules._parse_selection('proxy,billing')
    assert keep == {'proxy', 'billing'} and drop == set()

    keep, drop = modules._parse_selection('!social')
    assert keep is None and drop == {'social'}

    keep, drop = modules._parse_selection('* !social, !oauth')
    assert keep == set(modules.MODULES) and drop == {'social', 'oauth'}

    keep, drop = modules._parse_selection('all')
    assert keep == set(modules.MODULES)

    keep, drop = modules._parse_selection('')
    assert keep is None and drop == set()


def test_locked_modules_are_always_enabled():
    """core/auth 是 lockable：就算配置写成黑名单也关不掉。"""
    modules._runtime_off.update({'core', 'auth'})
    modules._invalidate_cache()
    active = modules.enabled_names()
    assert 'core' in active and 'auth' in active


def test_dependency_closure_is_applied():
    """只启用 proxy 时，user → auth → core 必须被自动补齐。"""
    modules._runtime_off.update(set(modules.MODULES) - {'proxy'})
    modules._runtime_on.update({'proxy'})
    modules._invalidate_cache()
    active = modules.enabled_names()
    assert {'proxy', 'user', 'auth', 'core'} <= active


def test_unknown_module_is_never_enabled():
    assert modules.is_enabled('no-such-module') is False


# ---------------------------------------------------------------------------
# 启停
# ---------------------------------------------------------------------------

def test_locked_module_cannot_be_disabled():
    ok, msg, affected = modules.set_enabled('core', False, persist=False)
    assert ok is False
    assert '核心' in msg
    assert affected == []
    assert modules.is_enabled('core')


def test_disable_cascades_to_dependents():
    """禁用 user 必须连带关掉 proxy / billing / oauth / social / tasks。"""
    ok, msg, affected = modules.set_enabled('user', False, persist=False)
    assert ok, msg
    assert 'user' in affected
    for dependent in ('proxy', 'billing', 'oauth', 'social', 'tasks'):
        assert dependent in affected, f'{dependent} 应当被级联禁用'

    assert modules.is_enabled('user') is False
    assert modules.is_enabled('proxy') is False


def test_disable_refused_when_it_would_kill_locked_module():
    """禁用 auth 会连带 core 之外的锁定模块 → 直接拒绝，而不是默默关掉。"""
    ok, msg, _ = modules.set_enabled('auth', False, persist=False)
    assert ok is False


def test_enable_requires_dependencies():
    """先关 user，再单独开 billing 必须被拒绝（缺依赖）。"""
    modules.set_enabled('user', False, persist=False)
    ok, msg, _ = modules.set_enabled('billing', True, persist=False)
    assert ok is False
    assert 'user' in msg


def test_status_reports_errors_and_locks():
    rows = {r['name']: r for r in modules.status()}
    assert rows['core']['locked'] is True
    assert rows['auth']['locked'] is True
    assert rows['console']['locked'] is False
    assert rows['debug_console']['default'] is False
    for row in rows.values():
        assert set(row) >= {'name', 'enabled', 'locked', 'requires'}


# ---------------------------------------------------------------------------
# 路由摘除 / 重挂（热重载的底层）
# ---------------------------------------------------------------------------

def test_detach_and_register_roundtrip(app, restored_routes):
    """摘掉再挂回来，规则数必须完全一致（不丢也不重）。"""
    before = len(list(app.url_map.iter_rules()))
    removed = modules.detach_module_routes(app, 'social')
    assert removed > 0
    assert len(list(app.url_map.iter_rules())) == before - removed

    errs = modules.register_blueprints(app, only=['social'])
    assert not errs
    assert len(list(app.url_map.iter_rules())) == before


def test_detach_is_idempotent(app, restored_routes):
    modules.detach_module_routes(app, 'social')
    assert modules.detach_module_routes(app, 'social') == 0


def test_detach_unknown_module_is_noop(app):
    assert modules.detach_module_routes(app, 'nope') == 0


def test_reload_module_reports_unknown(app):
    ok, msg = modules.reload_module(app, 'nope')
    assert ok is False and '未知' in msg


def test_reload_module_roundtrip(app, restored_routes):
    """真跑一次热重载：路由数不变、无错误。"""
    before = len(list(app.url_map.iter_rules()))
    ok, msg = modules.reload_module(app, 'social')
    assert ok, msg
    assert len(list(app.url_map.iter_rules())) == before


# ---------------------------------------------------------------------------
# 门禁：禁用模块必须 404
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_gate_returns_404_after_disable(app, client, restored_routes):
    r = await client.get('/api/posts')
    assert r.status_code in (200, 401, 403)     # 存在（鉴权由业务决定）

    modules.set_enabled('social', False, persist=False)
    modules.detach_module_routes(app, 'social')

    r2 = await client.get('/api/posts')
    assert r2.status_code == 404


@pytest.mark.asyncio
async def test_gate_blocks_even_if_routes_still_registered(app, client):
    """只切开关、不摘路由时，门禁必须自己拦住（防止摘除失败时裸奔）。"""
    modules.set_enabled('social', False, persist=False)
    r = await client.get('/api/posts')
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_gate_does_not_touch_unowned_routes(client):
    """静态资源 / 健康探针不属于任何模块，门禁不得误拦。"""
    r = await client.get('/health')
    assert r.status_code == 200


def test_module_of_endpoint_mapping():
    assert modules.module_of_endpoint('social.feed') == 'social'
    assert modules.module_of_endpoint('auth.login') == 'auth'
    assert modules.module_of_endpoint('pages.index') == 'core'
    assert modules.module_of_endpoint(None) is None
    # 无蓝图归属（scheduler 直接注册到 app）
    assert modules.module_of_path('/api/tasks/3') == 'scheduler'
    assert modules.module_of_path('/api/tasks') == 'scheduler'
    assert modules.module_of_path('/health') is None


# ---------------------------------------------------------------------------
# 持久化
# ---------------------------------------------------------------------------

def test_state_persists_to_db_and_reloads():
    from APIProxy.ops_settings import save_blob
    modules.reset_runtime_state()
    ok, _msg, _aff = modules.set_enabled('social', False, persist=True)
    assert ok

    modules.reset_runtime_state()      # 模拟进程重启（清空内存态）
    assert modules.is_enabled('social') is False

    # 复原：清空 DB 覆盖，避免把状态泄漏给其它用例（尤其是子进程用例）
    modules.set_enabled('social', True, persist=True)
    modules.reset_runtime_state()
    save_blob('module_state', {'enabled': [], 'disabled': []})
    modules.reset_runtime_state()
    assert modules.is_enabled('social') is True


# ---------------------------------------------------------------------------
# 冷加载：未启用的模块连 import 都不该发生
# ---------------------------------------------------------------------------

def test_cold_load_skips_disabled_module_import():
    """`ENABLED_MODULES` 白名单之外的路由模块不得出现在 sys.modules 里。"""
    out = _run("""
        import json, sys
        from APIProxy.__main__ import create_app
        app = create_app()
        mods = sorted(m for m in sys.modules
                      if m.startswith('APIProxy.routes.'))
        print('MODULES=' + json.dumps(mods))
        print('RULES=' + str(len(list(app.url_map.iter_rules()))))
    """, ENABLED_MODULES='core,auth,user')
    modules_line = next(l for l in out.splitlines() if l.startswith('MODULES='))
    loaded = json.loads(modules_line[len('MODULES='):])
    joined = ' '.join(loaded)
    assert 'routes.social' not in joined, f'禁用模块被 import 了：{loaded}'
    assert 'routes.recharge' not in joined
    assert 'routes.admin' not in joined
    # 白名单内的必须真的加载
    assert any('routes.user' in m for m in loaded)


def test_cold_load_reduces_route_count():
    """裁剪之后路由数必须显著下降（否则「选择性加载」名不副实）。"""
    full = _run("""
        from APIProxy.__main__ import create_app
        app = create_app()
        print('N=' + str(len(list(app.url_map.iter_rules()))))
    """)
    slim = _run("""
        from APIProxy.__main__ import create_app
        app = create_app()
        print('N=' + str(len(list(app.url_map.iter_rules()))))
    """, ENABLED_MODULES='core,auth')
    n_full = int(next(l for l in full.splitlines() if l.startswith('N='))[2:])
    n_slim = int(next(l for l in slim.splitlines() if l.startswith('N='))[2:])
    assert n_slim < n_full * 0.5, f'裁剪后仍有 {n_slim} 条规则（全量 {n_full}）'
