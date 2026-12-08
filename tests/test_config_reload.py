"""配置热重载的测试。

核心命题：`configs.reload()` 必须做到「改文件 → 值真的变」，
同时**不假装**做到「什么都能热改」——静态项的变更要明确报 `needs_restart`，
进程内实际值保持不变（否则会出现「报告说改了、连接池还是旧的」这种半死状态）。
"""
import os

import pytest
import yaml

from APIProxy import configs

_ORIG_CONFIG_PATH = configs.CONFIG_PATH


@pytest.fixture
def temp_config(tmp_path, monkeypatch):
    """把 APIPROXY_CONFIG 指向临时文件，并保证用例结束后恢复真实配置。

    这里的恢复是必须的：reload 会整体替换 `_RAW`，如果留着临时文件的内容，
    后续用例读到的就是一份「只有两三个键」的配置，行为会莫名其妙地变。
    """
    path = tmp_path / 'config.yaml'
    path.write_text(yaml.safe_dump({'WAF_GLOBAL_RPM': 111,
                                    'HSTS_MAX_AGE': 12345}), encoding='utf-8')
    for env_key in ('APIPROXY_WAF_GLOBAL_RPM', 'APIPROXY_HSTS_MAX_AGE'):
        monkeypatch.delenv(env_key, raising=False)
    monkeypatch.setenv('APIPROXY_CONFIG', str(path))

    before_rpm = configs.WAF_GLOBAL_RPM
    before_hsts = configs.HSTS_MAX_AGE
    yield path

    monkeypatch.delenv('APIPROXY_CONFIG', raising=False)
    configs.reload(apply_db=False)          # 回到 BASE_DIR/config.yaml
    configs.WAF_GLOBAL_RPM = before_rpm     # 兜一层，确保绝对复原
    configs.HSTS_MAX_AGE = before_hsts


def test_reload_is_idempotent():
    """连续 reload 不应报告任何变化（否则「是否有改动」这个信号就废了）。"""
    configs.reload(apply_db=False)
    for _ in range(3):
        report = configs.reload(apply_db=False)
        assert report['changed'] == []
        assert report['errors'] == []


def test_reload_applies_hot_value(temp_config):
    """配置文件里改一个可热改项 → 生效且被报告。"""
    configs.reload(apply_db=False)
    assert configs.WAF_GLOBAL_RPM == 111

    data = yaml.safe_load(temp_config.read_text(encoding='utf-8'))
    data['WAF_GLOBAL_RPM'] = 222
    temp_config.write_text(yaml.safe_dump(data), encoding='utf-8')

    report = configs.reload(apply_db=False)
    assert configs.WAF_GLOBAL_RPM == 222
    assert 'WAF_GLOBAL_RPM' in report['changed']


def test_static_key_change_requires_restart_and_keeps_runtime_value(temp_config, monkeypatch):
    """改启动期就固化了的项：报 needs_restart，但进程内值**不许**变。

    如果这里允许变，就会出现「Hypercorn 还在旧地址监听，但 configs.BIND_HOST
    已经是新值」的分裂状态——比直接拒绝更危险。

    选 BIND_HOST 而不是 PORT：PORT 只读裸环境变量 `PORT`（不读配置文件里的
    同名键），改配置文件对它无效——那是既有行为，不在本次范围内。
    """
    configs.reload(apply_db=False)
    before = configs.BIND_HOST

    data = yaml.safe_load(temp_config.read_text(encoding='utf-8'))
    data['BIND_HOST'] = '10.9.8.7'
    temp_config.write_text(yaml.safe_dump(data), encoding='utf-8')

    report = configs.reload(apply_db=False)
    assert 'BIND_HOST' in report['needs_restart']
    assert 'BIND_HOST' not in report['changed']
    assert configs.BIND_HOST == before


def test_broken_config_file_keeps_old_values(temp_config):
    """配置写坏了（YAML 语法错）：保持旧值，只报错，绝不半截应用。"""
    configs.reload(apply_db=False)
    rpm_before = configs.WAF_GLOBAL_RPM

    temp_config.write_text('WAF_GLOBAL_RPM: [unclosed\n  bad: : :', encoding='utf-8')
    report = configs.reload(apply_db=False)
    assert report['errors']
    assert configs.WAF_GLOBAL_RPM == rpm_before


def test_container_values_are_updated_in_place():
    """dict / list 类型的配置必须原地更新，不能换成新对象。

    很多模块在 import 期就 `from .configs import SMTP_SETTINGS` 持有了引用，
    若 reload 换新 dict，它们会永远读到旧值——这是热重载最隐蔽的失效方式。
    """
    from APIProxy import configs as c
    original = c.SMTP_SETTINGS
    snapshot = dict(original)
    try:
        c.SMTP_SETTINGS['__probe__'] = 1
        c.reload(apply_db=False)
        assert c.SMTP_SETTINGS is original, 'SMTP_SETTINGS 被换成了新对象'
        assert '__probe__' not in c.SMTP_SETTINGS, '原地更新没有清掉未知键'
    finally:
        c.SMTP_SETTINGS.clear()
        c.SMTP_SETTINGS.update(snapshot)


def test_expression_coverage_is_high():
    """ast 提取必须覆盖绝大多数顶层大写赋值。

    覆盖率掉下去意味着大量配置项悄悄变成「不热改」，而用户会以为改了生效。
    真掉下去时应当先给该键写 `_MANUAL_RESOLVERS` 或明确列入 `_STATIC_KEYS`。
    """
    import ast
    from pathlib import Path
    src = Path(configs.__file__).read_text(encoding='utf-8')
    tree = ast.parse(src)
    top_level = set()
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        for t in targets:
            if isinstance(t, ast.Name) and t.id.isupper() and not t.id.startswith('_'):
                top_level.add(t.id)

    covered = set(configs._expressions()) | set(configs._MANUAL_RESOLVERS) | set(configs._STATIC_KEYS)
    missing = sorted(top_level - covered)
    ratio = len(top_level & covered) / max(1, len(top_level))
    assert ratio > 0.9, f'配置项热重载覆盖率过低（{ratio:.0%}），未覆盖：{missing[:20]}'
    # 未覆盖的应当极少，且都是确实没法自动重算的（条件块内赋值）
    assert len(missing) <= 5, f'有 {len(missing)} 个配置项既不热改也不声明静态：{missing}'


def test_reloadable_and_static_lists_are_disjoint():
    assert not (set(configs.reloadable_keys()) & set(configs.static_keys()))


def test_static_keys_are_real_config_names():
    """`_STATIC_KEYS` 里不该有拼错的键名（拼错等于悄悄失去了重启提示）。"""
    known = set(configs.snapshot()) | set(configs._STATIC_KEYS)
    import ast
    from pathlib import Path
    tree = ast.parse(Path(configs.__file__).read_text(encoding='utf-8'))
    assigned = set()
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else (
            [node.target] if isinstance(node, ast.AnnAssign) else [])
        for t in targets:
            if isinstance(t, ast.Name):
                assigned.add(t.id)
    # 允许「在 if/else 块里赋值」的键（如 CLUSTER_MODE），只要求属性真实存在
    bogus = sorted(k for k in configs.static_keys()
                   if k not in assigned and not hasattr(configs, k))
    assert not bogus, f'_STATIC_KEYS 里存在不存在于 configs 的键：{bogus}'


def test_force_env_overrides_existing_env(tmp_path, monkeypatch):
    """`.env` 里的值在 force_env 时应当覆盖已存在的同名环境变量。

    默认语义是「真实环境变量优先」——这条只在显式 force 时反转，
    否则用户在 .env 里改了值再 reload 会毫无反应（很自然的一次踩坑）。
    """
    import APIProxy.configs as c
    dotenv = os.path.join(os.path.dirname(c.__file__), '.env')
    if os.path.exists(dotenv):
        pytest.skip('.env 已存在，跳过以免覆盖真实文件')

    monkeypatch.setenv('APIPROXY_WAF_GLOBAL_RPM', '999')
    c.reload(apply_db=False)
    assert c.WAF_GLOBAL_RPM == 999

    try:
        with open(dotenv, 'w', encoding='utf-8') as fh:
            fh.write('WAF_GLOBAL_RPM=777\n')
        c.reload(force_env=True, apply_db=False)
        assert c.WAF_GLOBAL_RPM == 777
    finally:
        try:
            os.unlink(dotenv)
        except OSError:
            pass
        monkeypatch.delenv('APIPROXY_WAF_GLOBAL_RPM', raising=False)
        c.reload(apply_db=False)


def test_post_process_keeps_upstream_fallback():
    """reload 后 BASEURL/APIKEY 必须仍回落到第一个上游。

    这条钉的是一个真实事故：reload 只重算表达式、没跑命令式回落，
    结果 BASEURL 被清空，网关全部 502。
    """
    configs.reload(apply_db=False)
    if configs.UPSTREAMS:
        first = configs.UPSTREAMS[0]
        if not configs._get('baseurl'):
            assert configs.BASEURL == first['base_url']
        if not configs._get('apikey'):
            assert configs.APIKEY == first['api_key']


def test_reload_report_shape():
    report = configs.reload(apply_db=False)
    assert set(report) >= {'changed', 'needs_restart', 'unmanaged', 'errors',
                          'config_path', 'source_mtime'}
    assert isinstance(report['changed'], list)
    assert isinstance(report['errors'], list)
