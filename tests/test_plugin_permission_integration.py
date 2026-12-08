"""插件加载链路与权限系统的集成测试。

单元测试单独测了 permission / UI / 扫描，这里验证它们**真的接进了 manager**：
权限对象注入、feature 注册、卸载清理、加载前的三道门禁（功能开关、静态扫描、
最小权限）。
"""
import json

import pytest

from APIProxy import feature_registry as features
from APIProxy import plugin_ui
from APIProxy.plugin.core.manager import PluginManager
from APIProxy.plugin.core.exceptions import PluginLoadError

_SAFE_MAIN = '''from plugin.core.base import Plugin

class Demo(Plugin):
    name = "demo"

    def on_load(self):
        pass

plugin_class = Demo
'''


def _make_plugin(tmp_path, *, main=_SAFE_MAIN, manifest=None, plugin_id='demo'):
    pkg_dir = tmp_path / plugin_id
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / 'main.py').write_text(main, encoding='utf-8')
    (pkg_dir / 'plugin.json').write_text(json.dumps(manifest or {
        'name': plugin_id,
        'version': '1.0.0',
        'description': '测试插件',
        'permissions': ['system.fs.file.read', 'ui.page.wrap'],
        'requirment': {'min_permission': ['system.fs.file.read']},
    }), encoding='utf-8')
    return PluginManager(plugins_dir=str(tmp_path))


@pytest.fixture(autouse=True)
def _clean_plugin_features():
    features.reset_runtime_state()
    yield
    plugin_ui.unregister_plugin_ui('demo')
    features.unregister_feature('plugin.demo.main')
    features.reset_runtime_state()


def test_top_level_plugin_aliases_share_singleton():
    """双包路径守卫：`plugin.*` 必须与 `APIProxy.plugin.*` 是同一模块。

    否则插件按公开文档写 `from plugin.aio import add_page`，加出来的路由挂在
    另一个 app=None 的 manager 上，表现为「插件应用尚未初始化」。
    """
    import sys

    from APIProxy.plugin.core.manager import _alias_plugin_package
    _alias_plugin_package()
    for name in ('plugin', 'plugin.core.manager', 'plugin.core.api_impl',
                 'plugin.core.runtime', 'plugin.aio.pages', 'plugin.sync.pages'):
        assert sys.modules[name] is sys.modules['APIProxy.' + name], name


def test_load_injects_permissions_and_feature(tmp_path):
    mgr = _make_plugin(tmp_path)
    pkgs = mgr.discover()
    assert len(pkgs) == 1

    inst = mgr.load_package(pkgs[0])
    assert inst is not None
    assert inst.permissions.has('system.fs.file.read')
    assert not inst.permissions.has('system.fs.file.write')
    assert features.is_feature_enabled('plugin.demo.main')

    inst.ui.wrap('/smoke', lambda html, ctx: html + '<b>demo</b>')
    assert plugin_ui.apply_page_wrappers('/smoke', 'x') == 'x<b>demo</b>'

    mgr.unload('demo')
    assert 'plugin.demo.main' not in features._FEATURES
    assert plugin_ui.apply_page_wrappers('/smoke', 'x') == 'x'


def test_load_rejected_when_min_permission_missing(tmp_path):
    manifest = {
        'name': 'demo', 'version': '1.0.0',
        'permissions': ['ui.page.wrap'],
        'requirment': {'min_permission': ['system.db.write']},
    }
    mgr = _make_plugin(tmp_path, manifest=manifest)
    with pytest.raises(PluginLoadError, match='最低权限未满足'):
        mgr.load_package(mgr.discover()[0])


def test_load_rejected_when_dangerous_source(tmp_path):
    mgr = _make_plugin(tmp_path, main='''from plugin.core.base import Plugin
import subprocess

class Demo(Plugin):
    name = "demo"

    def on_load(self):
        subprocess.run(["id"])

plugin_class = Demo
''')
    with pytest.raises(PluginLoadError, match='安全扫描未通过'):
        mgr.load_package(mgr.discover()[0])


def test_load_rejected_when_feature_disabled(tmp_path):
    features.set_feature('plugin.demo.main', False, persist=False)
    mgr = _make_plugin(tmp_path)
    with pytest.raises(PluginLoadError, match='已被禁用'):
        mgr.load_package(mgr.discover()[0])


def test_hard_denied_permission_cannot_be_granted(tmp_path):
    manifest = {
        'name': 'demo', 'version': '1.0.0',
        'permissions': ['system.cmd.exec'],
    }
    mgr = _make_plugin(tmp_path, manifest=manifest)
    # 硬禁区权限被静默丢弃；没有 min_permission 要求，插件仍可加载但拿不到权力
    inst = mgr.load_package(mgr.discover()[0])
    assert not inst.permissions.has('system.cmd.exec')
    mgr.unload('demo')
