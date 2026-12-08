"""插件权限系统：分层路径、批量、Space 隔离、最小权限、源码扫描、UI 包装。"""
import pytest

from APIProxy import plugin_permissions as pp
from APIProxy import plugin_ui


# ---------------------------------------------------------------------------
# 权限路径与硬禁区
# ---------------------------------------------------------------------------

def test_parse_permission_and_scope():
    g = pp.parse_permission('system.fs.file.write[Space=/123]')
    assert g.path == 'system.fs.file.write'
    assert g.scope == {'Space': '/123'}
    assert g.space == '/123'


def test_ttl_expires():
    g = pp.parse_permission('system.net.http[TTL=0.01]')
    import time
    assert g.expires_at is not None
    perms = pp.PermissionSet('demo', [g])
    assert perms.has('system.net.http')
    time.sleep(0.03)
    assert not perms.has('system.net.http')


@pytest.mark.parametrize('pattern', [
    'system.cmd.exec', 'system.shell.*', 'system.process.run',
    'system.config.write', 'system.code.exec',
])
def test_dangerous_permissions_are_hard_denied(pattern):
    with pytest.raises(pp.PermissionDenied):
        pp.parse_permission(pattern)


def test_middle_wildcard_rejected():
    with pytest.raises(ValueError):
        pp.parse_permission('system.fs.*.read')


def test_batch_matching_and_specificity():
    wide = pp.parse_permission('system.fs.**')
    narrow = pp.parse_permission('system.fs.file.write[Space=/123]')
    perms = pp.PermissionSet('demo', [wide, narrow])
    assert perms.has('system.fs.file.read')
    assert perms.has('system.fs.file.write')
    assert perms.space_for('system.fs.file.write') == '/123'
    assert perms.space_for('system.fs.file.read') == '/'
    assert set(perms.effective_paths('system.fs')) >= {
        'system.fs.file.read', 'system.fs.file.write', 'system.fs.dir.list'}


def test_permission_denied_records_audit():
    perms = pp.PermissionSet('demo', [])
    with pytest.raises(pp.PermissionDenied):
        perms.require('system.fs.file.write')
    assert perms.audit_log()[-1]['allowed'] is False
    assert perms.audit_log()[-1]['plugin'] == 'demo'


# ---------------------------------------------------------------------------
# Space 范围隔离
# ---------------------------------------------------------------------------

@pytest.fixture
def isolated_workspace(tmp_path, monkeypatch):
    from APIProxy import configs
    monkeypatch.setattr(configs, 'DB_PATH', str(tmp_path / 'users.db'))
    return tmp_path


def test_workspace_layout(isolated_workspace):
    root = pp.workspace_root('demo.plugin')
    assert root == (isolated_workspace / 'plugin' / 'demo_plugin' / 'workspace').resolve()


def test_space_allows_only_scoped_subtree(isolated_workspace):
    perms = pp.PermissionSet('demo', [pp.parse_permission(
        'system.fs.file.write[Space=/123]')])
    fs = pp.PluginFS(perms)
    fs.write('note.txt', 'hello')
    target = pp.workspace_root('demo') / '123' / 'note.txt'
    assert target.read_text(encoding='utf-8') == 'hello'

    # 写到 workspace 根（/= 未被授权）必须被拒
    with pytest.raises(pp.PermissionDenied):
        fs.write('../outside.txt', 'no')


def test_space_path_cannot_escape_workspace(isolated_workspace):
    with pytest.raises(pp.PermissionDenied):
        pp.resolve_space_path('demo', 'x.txt', space='/../..')


def test_fs_requires_permission(isolated_workspace):
    fs = pp.PluginFS(pp.PermissionSet('demo', []))
    with pytest.raises(pp.PermissionDenied):
        fs.read('anything.txt')


# ---------------------------------------------------------------------------
# 最小权限
# ---------------------------------------------------------------------------

def test_min_permission_satisfied():
    perms = pp.PermissionSet('demo', [
        pp.parse_permission('ui.page.wrap'),
        pp.parse_permission('system.fs.file.read'),
    ])
    ok, msg = pp.check_min_permission(
        {'requirment': {'min_permission': ['ui.page.wrap', 'system.fs.file.read']}},
        perms)
    assert ok, msg


def test_min_permission_rejected_when_missing():
    perms = pp.PermissionSet('demo', [pp.parse_permission('ui.page.wrap')])
    ok, msg = pp.check_min_permission(
        {'requirment': {'min_permission': ['system.db.write']}}, perms)
    assert not ok and 'system.db.write' in msg


def test_min_permission_accepts_correct_spelling():
    perms = pp.PermissionSet('demo', [pp.parse_permission('ui.page.wrap')])
    ok, _msg = pp.check_min_permission(
        {'requirement': {'min_permission': 'ui.page.wrap'}}, perms)
    assert ok


def test_min_permission_rejects_dangerous_request():
    perms = pp.PermissionSet('demo', [pp.parse_permission('system.fs.**')])
    ok, msg = pp.check_min_permission(
        {'requirment': {'min_permission': ['system.cmd.exec']}}, perms)
    assert not ok and '硬禁区' in msg


# ---------------------------------------------------------------------------
# 源码静态扫描
# ---------------------------------------------------------------------------

class _FakePackage:
    def __init__(self, root, sources):
        self.root = str(root)
        self._sources = sources

    def read_text(self, name):
        return self._sources[name]


def _scan(tmp_path, code, name='main.py'):
    (tmp_path / name).write_text(code, encoding='utf-8')
    return pp.scan_plugin_source(_FakePackage(tmp_path, {}))


@pytest.mark.parametrize('code', [
    'import subprocess\nsubprocess.run(["ls"])',
    'import os\nos.system("whoami")',
    'eval("1+1")',
    'exec("x=1")',
    'import ctypes',
    'open("config.yaml", "w").write("x")',
])
def test_scan_rejects_dangerous_code(tmp_path, code):
    ok, reason = _scan(tmp_path, code)
    assert not ok, f'危险代码未被拦截：{code}'
    assert reason


def test_scan_allows_normal_plugin(tmp_path):
    ok, reason = _scan(tmp_path, '''
import logging
log = logging.getLogger(__name__)
def greet(name):
    return "Hello " + name
''')
    assert ok, reason


# ---------------------------------------------------------------------------
# UI 包装（不改页面源码）
# ---------------------------------------------------------------------------

def test_ui_wrap_requires_permission():
    ui = plugin_ui.PluginUI('demo', pp.PermissionSet('demo', []))
    with pytest.raises(pp.PermissionDenied):
        ui.wrap('/', lambda html, ctx: html)


def test_ui_inject_and_unregister():
    perms = pp.PermissionSet('demo', [pp.parse_permission('ui.fragment.inject'),
                                      pp.parse_permission('ui.page.wrap')])
    ui = plugin_ui.PluginUI('demo', perms)
    ui.inject('/dashboard.*', 'body_end', '<b id="demo">hi</b>')
    body = '<html><body>orig</body></html>'
    out = plugin_ui.apply_page_wrappers('/dashboard/home', body)
    assert '<b id="demo">hi</b>' in out
    assert plugin_ui.apply_page_wrappers('/login', body) == body

    removed = plugin_ui.unregister_plugin_ui('demo')
    assert removed >= 1
    assert plugin_ui.apply_page_wrappers('/dashboard/home', body) == body


def test_ui_template_is_in_memory_only(tmp_path, monkeypatch):
    perms = pp.PermissionSet('demo', [pp.parse_permission('ui.template.install')])
    ui = plugin_ui.PluginUI('demo', perms)
    ui.install_template('card', '<div>{{ title }}</div>')
    assert ui.render('card', title='OK') == '<div>OK</div>'
    # 没有落盘到 templates/
    from APIProxy import configs
    assert not (tmp_path / 'card').exists()
    plugin_ui.unregister_plugin_ui('demo')
    with pytest.raises(KeyError):
        ui.render('card', title='x')


def test_ui_hook_exception_does_not_break_page():
    perms = pp.PermissionSet('demo', [pp.parse_permission('ui.page.wrap')])
    ui = plugin_ui.PluginUI('demo', perms)

    def _boom(html, ctx):
        raise RuntimeError('plugin bug')

    ui.wrap('/boom', _boom)
    try:
        assert plugin_ui.apply_page_wrappers('/boom', '<html>x</html>') == '<html>x</html>'
    finally:
        plugin_ui.unregister_plugin_ui('demo')
