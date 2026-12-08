"""插件权限模型：分层路径 + 批量 + Space 范围隔离 + 最小权限门槛。

权限写法与功能路径同源，例如::

    system.fs.file.read             只读文件
    system.fs.file.write[Space=/123] 只允许写 workspace/123/ 下
    system.fs.**                    文件系统全部能力（递归）
    ui.page.wrap                    包装页面 HTML
    ui.template.install             注册模板片段
    system.net.http                 发起出站 HTTP

批量语义与 `feature_registry` 完全一致：``*`` 一层、``**`` 一层及所有后代、
通配符只能在最后一段（``a.*.b`` 非法）。

硬禁区（配置了也不给）
----------------------
``system.cmd.*`` / ``system.shell.*`` / ``system.process.*`` /
``system.config.*`` / ``system.code.exec`` 一律拒绝：插件要能执行命令或改
本地配置文件，就等于把「装插件」变成了「把整机权限交出去」。加载时还会做
AST 静态扫描（见 `scan_plugin_source`），发现直接用 subprocess / eval / exec
等能力的插件直接拒绝加载，不给「绕过了权限检查」留下灰色地带。

Space 范围
----------
带 ``Space=<path>`` 的权限只作用于::

    <数据目录>/plugin/<plugin_id>/workspace/<path>/

默认 ``/`` = 整个 workspace。解析后必须仍在 workspace 内（用 realpath +
commonpath 校验），``..`` 逃逸、绝对路径越界一律拒绝。
路径写法与权限配置分开：``Space`` 只出现在方括号里，不是权限路径的一部分。

插件可见 API
------------
插件实例上拿到 ``self.permissions``（PermissionSet），可调用：

* ``has(path)`` / ``require(path)`` / ``list()`` —— 查询当前已有权限
* ``self.fs.read(rel)`` / ``write(rel, data)`` / ``list_dir(rel)`` —— 受 Space 约束的文件访问
* ``self.ui.wrap(...)`` —— 通过响应包装修改页面（见 `plugin_ui`），不碰模板源码
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

__all__ = [
    'PermissionDenied',
    'PermissionGrant',
    'PermissionSet',
    'parse_permission',
    'grants_from_config',
    'check_min_permission',
    'scan_plugin_source',
    'CAPABILITIES',
    'DENIED_PREFIXES',
    'workspace_root',
    'resolve_space_path',
    'PluginFS',
]


class PermissionDenied(Exception):
    """插件尝试执行没有授权的操作。"""


# ---------------------------------------------------------------------------
# 能力目录
# ---------------------------------------------------------------------------

CAPABILITIES: dict[str, str] = {
    'system.fs.file.read': '读取插件 workspace 内文件',
    'system.fs.file.write': '写入插件 workspace 内文件',
    'system.fs.dir.list': '列出插件 workspace 内目录',
    'system.net.http': '发起出站 HTTP 请求',
    'system.db.read': '读取应用数据库',
    'system.db.write': '写入应用数据库（高危）',
    'system.event.subscribe': '订阅应用内部事件',
    'system.memory.cache': '使用进程内缓存',
    'ui.page.wrap': '包装 HTML 响应以修改页面内容',
    'ui.template.install': '注册模板片段（不修改源文件）',
    'ui.fragment.inject': '在页面指定锚点注入片段',
}

# 硬禁区：即使配置里写了也一律拒绝，且在加载前静态扫描源码
DENIED_PREFIXES = (
    'system.cmd', 'system.shell', 'system.process',
    'system.config', 'system.code.exec',
)

# 静态扫描：命中即拒绝加载（不是运行时警告）
_BANNED_CALLS = {'system', 'popen', 'execv', 'execve', 'spawnl', 'spawnv',
                 'run', 'check_output', 'eval', 'exec', 'compile', '__import__'}
_BANNED_MODULES = {'subprocess', 'ctypes', 'multiprocessing', 'pty', 'commands'}


def _seg(p: str, t: str) -> bool:
    return p == '*' or p == t


def _matches(pattern: str, path: str) -> bool:
    pp, tp = pattern.split('.'), path.split('.')
    last = pp[-1]
    head = len(pp) - 1
    if last == '**':
        return len(tp) >= head and all(_seg(pp[i], tp[i]) for i in range(head))
    if last == '*':
        return len(tp) == len(pp) and all(_seg(pp[i], tp[i]) for i in range(head))
    return len(tp) == len(pp) and all(_seg(pp[i], tp[i]) for i in range(len(pp)))


def validate_permission_pattern(pattern: str) -> None:
    parts = pattern.split('.')
    for i, p in enumerate(parts):
        if not p:
            raise ValueError(f'权限路径含空段：{pattern!r}')
        if p in ('*', '**'):
            if i == len(parts) - 1:
                continue
            if p == '*' and i == len(parts) - 2 and all(x == '*' for x in parts[:i]):
                continue
            raise ValueError(f'通配符只能在最后一段（或 *.* 连续前缀）：{pattern!r}')
        elif '*' in p or '?' in p:
            raise ValueError(f'只支持独立的 * / **：{p!r}')


# ---------------------------------------------------------------------------
# 权限项
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PermissionGrant:
    """一条授权。``scope`` 目前支持 ``Space``（相对 workspace 的子目录）。"""
    path: str
    scope: dict[str, str] = field(default_factory=dict)
    expires_at: float | None = None

    @property
    def space(self) -> str:
        return self.scope.get('Space', '/')

    @property
    def specificity(self) -> int:
        """越具体越优先：精确路径 > 通配，带 Space > 不带。"""
        return len(self.path.replace('*', '')) + (20 if self.scope else 0)

    def to_dict(self) -> dict:
        return {'path': self.path, 'scope': dict(self.scope),
                'expires_at': self.expires_at}


_PERM_RE = re.compile(r'^\s*([^\[\]]+?)\s*(?:\[([^\[\]]*)\])?\s*$')


def parse_permission(text: str) -> PermissionGrant:
    """解析 ``system.fs.file.write[Space=/123;TTL=3600]`` 形式的授权串。"""
    raw = str(text or '').strip()
    m = _PERM_RE.match(raw)
    if not m:
        raise ValueError(f'非法权限表达式：{text!r}')
    path = m.group(1).strip()
    validate_permission_pattern(path)
    scope: dict[str, str] = {}
    if m.group(2):
        for kv in m.group(2).split(';'):
            if not kv.strip():
                continue
            if '=' not in kv:
                raise ValueError(f'非法 scope 项：{kv!r}')
            k, v = kv.split('=', 1)
            scope[k.strip()] = v.strip()

    for prefix in DENIED_PREFIXES:
        if path == prefix or path.startswith(prefix + '.') or path.startswith(prefix + '['):
            raise PermissionDenied(f'权限 {path} 属于硬禁区，任何插件都不可获得')

    expires = None
    if 'TTL' in scope:
        try:
            expires = time.time() + float(scope.pop('TTL'))
        except ValueError:
            raise ValueError(f'TTL 必须是数字：{text!r}')
    if 'Space' in scope:
        sp = scope['Space']
        if not sp or '..' in sp or '\\' in sp:
            raise ValueError(f'Space 非法：{sp!r}（不允许 .. 或反斜杠）')

    return PermissionGrant(path=path, scope=scope, expires_at=expires)


def grants_from_config(values: Iterable[str] | None) -> list[PermissionGrant]:
    """解析一组权限字符串，自动去重（同种 path+scope 保留最晚的）。"""
    out: dict[tuple, PermissionGrant] = {}
    for text in values or ():
        try:
            g = parse_permission(text)
        except (ValueError, PermissionDenied) as e:
            logger.warning(f'插件权限被拒绝：{text!r} -> {e}')
            continue
        out[(g.path, tuple(sorted(g.scope.items())))] = g
    return sorted(out.values(), key=lambda g: -g.specificity)


# ---------------------------------------------------------------------------
# Space 路径解析
# ---------------------------------------------------------------------------

def workspace_root(plugin_id: str) -> Path:
    """``<数据目录>/plugin/<plugin_id>/workspace``。"""
    from . import configs
    data_dir = Path(configs.DB_PATH).resolve().parent
    safe_id = re.sub(r'[^A-Za-z0-9_\-]', '_', str(plugin_id or 'unknown'))
    return data_dir / 'plugin' / safe_id / 'workspace'


def resolve_space_path(plugin_id: str, relative: str,
                       space: str = '/') -> Path:
    """把插件内的相对路径解析到 workspace 下的实际路径，并做越界校验。"""
    root = workspace_root(plugin_id).resolve()
    sp = str(space or '/').strip().lstrip('/')
    base = (root / sp).resolve() if sp else root
    # base 本身不能跑出 workspace
    if base != root and root not in base.parents:
        raise PermissionDenied(f'Space 越界：{space!r}')
    candidate = Path(relative or '')
    if candidate.is_absolute() or '..' in candidate.parts:
        raise PermissionDenied(f'插件路径不合法：{relative!r}')
    target = (base / candidate).resolve()
    if target != base and base not in target.parents:
        raise PermissionDenied(f'路径越界：{relative!r}')
    return target


# ---------------------------------------------------------------------------
# PermissionSet
# ---------------------------------------------------------------------------

class PermissionSet:
    """一个插件持有的权限集合。

    每一项授权带 ``scope``；检查时取**最具体**的命中项（精确路径优先于通配，
    带 Space 优先于不带），这样 ``system.fs.**`` 的宽授权不会盖掉
    ``system.fs.file.write[Space=/123]`` 的窄约束。
    """

    def __init__(self, plugin_id: str, grants: Iterable[PermissionGrant] = ()):
        self.plugin_id = str(plugin_id or '')
        self.grants: list[PermissionGrant] = sorted(
            grants, key=lambda g: -g.specificity)
        self._audit: list[dict] = []
        self._lock = threading.RLock()

    def has(self, path: str, *, space: str | None = None) -> bool:
        """是否有某项权限覆盖 ``path``（可选的 Space 约束）。"""
        now = time.time()
        for g in self.grants:
            if g.expires_at is not None and g.expires_at <= now:
                continue
            if not _matches(g.path, path):
                continue
            if space is not None and g.space != '/' and g.space != space:
                continue
            return True
        return False

    def require(self, path: str, *, space: str | None = None,
                operation: str = '') -> None:
        """权限不足时抛 `PermissionDenied`，并留一条拒绝审计。"""
        if self.has(path, space=space):
            self._record(path, operation or path, allowed=True)
            return
        self._record(path, operation or path, allowed=False)
        raise PermissionDenied(
            f'插件 {self.plugin_id} 缺少权限 {path}'
            + (f'（Space={space}）' if space else ''))

    def list(self) -> list[dict]:
        """插件可查询自己已有的权限（不暴露其它插件的授权）。"""
        now = time.time()
        return [g.to_dict() for g in self.grants
                if g.expires_at is None or g.expires_at > now]

    def effective_paths(self, prefix: str = '') -> list[str]:
        """展开成具体能力路径列表（便于 UI 展示与调试）。"""
        now = time.time()
        out = set()
        for g in self.grants:
            if g.expires_at is not None and g.expires_at <= now:
                continue
            if prefix and not g.path.startswith(prefix):
                continue
            if '*' in g.path:
                out.update(p for p in CAPABILITIES if _matches(g.path, p))
            else:
                out.add(g.path)
        return sorted(out)

    def space_for(self, path: str) -> str:
        """命中权限里最窄的 Space（默认 ``/``）。"""
        now = time.time()
        for g in self.grants:
            if g.expires_at is not None and g.expires_at <= now:
                continue
            if _matches(g.path, path):
                return g.space
        return '/'

    def resolve(self, relative: str, *, path: str = 'system.fs.file.read') -> Path:
        """带权限校验的路径解析。"""
        self.require(path, operation=f'resolve:{relative}')
        return resolve_space_path(self.plugin_id, relative, self.space_for(path))

    def _record(self, path: str, operation: str, allowed: bool) -> None:
        rec = {'plugin': self.plugin_id, 'permission': path,
               'operation': operation, 'allowed': allowed, 'ts': time.time()}
        with self._lock:
            self._audit.append(rec)
            if len(self._audit) > 200:
                del self._audit[:len(self._audit) - 200]
        try:
            from .audit_server import emit_audit  # 项目若提供统一审计出口
            emit_audit('plugin.permission', actor=self.plugin_id,
                       target=operation, detail=rec)
        except Exception:
            logger.debug('plugin permission audit: %s', rec)

    def audit_log(self) -> list[dict]:
        with self._lock:
            return list(self._audit)


class PluginFS:
    """受 Space 约束的插件文件访问门面（挂到 ``self.fs``）。"""

    def __init__(self, permissions: PermissionSet):
        self.permissions = permissions

    def _target(self, relative: str, perm: str) -> Path:
        self.permissions.require(perm, operation=f'fs:{relative}')
        return resolve_space_path(
            self.permissions.plugin_id, relative,
            self.permissions.space_for(perm))

    def read(self, relative: str, encoding: str = 'utf-8') -> str:
        return self._target(relative, 'system.fs.file.read').read_text(encoding=encoding)

    def read_bytes(self, relative: str) -> bytes:
        return self._target(relative, 'system.fs.file.read').read_bytes()

    def write(self, relative: str, data: str | bytes) -> int:
        target = self._target(relative, 'system.fs.file.write')
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            return target.write_bytes(data)
        return target.write_text(data, encoding='utf-8')

    def list_dir(self, relative: str = '') -> list[str]:
        target = self._target(relative, 'system.fs.dir.list')
        return sorted(p.name for p in target.iterdir()) if target.is_dir() else []


# ---------------------------------------------------------------------------
# 最小权限门槛
# ---------------------------------------------------------------------------

def check_min_permission(manifest: dict, granted: PermissionSet) -> tuple[bool, str]:
    """校验插件清单里的最低权限要求。不满足则**拒绝加载**。

    兼容两种写法（用户原词 ``requirment`` 与正确拼写 ``requirement``）：:

        "requirment": {"min_permission": ["system.fs.file.read", "ui.page.wrap"]}
        "requirement": {"min_permission": "system.**"}
    """
    node = manifest.get('requirment') or manifest.get('requirement') or {}
    if isinstance(node, str):
        node = {'min_permission': node}
    if not isinstance(node, dict):
        return False, 'requirment 必须是对象或字符串'
    minimum = node.get('min_permission') or []
    if isinstance(minimum, str):
        minimum = [x.strip() for x in minimum.split(',') if x.strip()]
    if not isinstance(minimum, list):
        return False, 'min_permission 必须是数组或逗号分隔字符串'

    missing = []
    for text in minimum:
        try:
            g = parse_permission(text)
        except (ValueError, PermissionDenied) as e:
            return False, f'min_permission 项 {text!r} 非法：{e}'
        if not granted.has(g.path):
            missing.append(g.path)
    if missing:
        return False, '插件要求的最低权限未满足：' + ', '.join(missing)
    return True, ''


# ---------------------------------------------------------------------------
# 源码静态扫描：严打命令执行 / 改配置文件
# ---------------------------------------------------------------------------

def scan_plugin_source(package) -> tuple[bool, str]:
    """扫描插件包内所有 .py，命中危险调用即拒绝加载。

    这是**加载前**的硬门禁，不依赖插件自觉。重点封：

    * subprocess / os.system / popen / spawn / execv 等命令执行
    * eval / exec / compile / __import__ 等动态代码执行
    * ctypes / multiprocessing / pty 等进程级逃逸通道
    * 对配置文件的写入（config.yaml / .env / configs.py 等）
    """
    import ast

    files: list[Path] = []
    try:
        root = Path(getattr(package, 'root', '') or '')
        if root.is_dir():
            files = [p for p in root.rglob('*.py')
                     if '__pycache__' not in p.parts]
        else:
            # zip 包：从包抽象里逐个成员读，避免落盘
            names = list(getattr(package, 'namelist', lambda: [])())
            files = [n for n in names if n.endswith('.py')]
    except Exception as e:  # pragma: no cover
        logger.debug(f'插件源码扫描跳过：{e}')
        return True, ''

    for src in files:
        try:
            if isinstance(src, Path):
                code = src.read_text(encoding='utf-8', errors='replace')
                label = src.name
            else:
                try:
                    code = package.read_text(str(src))
                except Exception:
                    continue
                label = str(src)
            tree = ast.parse(code, filename=label)
        except (SyntaxError, UnicodeDecodeError) as e:
            return False, f'{label} 语法错误：{e}'
        except Exception:
            continue

        for node in ast.walk(tree):
            # 1) 禁止 import 危险模块
            mods: list[str] = []
            if isinstance(node, ast.Import):
                mods = [a.name.split('.')[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module.split('.')[0]]
            for m in mods:
                if m in _BANNED_MODULES:
                    return False, f'{label} 禁止导入 {m}（命令执行/进程逃逸通道）'

            # 2) 禁止危险调用（os.system / subprocess.* / eval / exec …）
            if isinstance(node, ast.Call):
                fn = node.func
                name = ''
                if isinstance(fn, ast.Name):
                    name = fn.id
                elif isinstance(fn, ast.Attribute):
                    name = fn.attr
                    owner = fn.value
                    if isinstance(owner, ast.Name) and owner.id == 'os' \
                            and name in ('system', 'popen', 'execv', 'spawnl'):
                        return False, f'{label} 禁止调用 os.{name}'
                if name in ('eval', 'exec', 'compile', '__import__'):
                    return False, f'{label} 禁止调用 {name}()（动态代码执行）'
                if name in ('run', 'Popen', 'check_output', 'call') and \
                        isinstance(fn, ast.Attribute):
                    return False, f'{label} 疑似命令执行调用：{name}'

                if name == 'open' and isinstance(node.func, ast.Name) and node.args:
                    first = node.args[0]
                    writable = any(
                        isinstance(a, ast.Constant) and isinstance(a.value, str)
                        and any(flag in a.value for flag in ('w', 'a', '+'))
                        for a in node.args[1:])
                    if writable and isinstance(first, ast.Constant) \
                            and isinstance(first.value, str):
                        low = first.value.lower()
                        if any(x in low for x in ('config.yaml', '.env', 'configs.py')):
                            return False, f'{label} 禁止写本地配置文件：{first.value}'

            # 3) 禁止写本地配置文件（即使拿到了 fs 写权限也不许碰）
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ('write_text', 'write_bytes', 'writelines'):
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        low = arg.value.lower()
                        if any(x in low for x in ('config.yaml', '.env', 'configs.py')):
                            return False, f'{label} 禁止写本地配置文件：{arg.value}'

    return True, ''
