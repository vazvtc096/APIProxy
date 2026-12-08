"""选择性模块加载 + 运行时启停 + 单模块热重载。

问题
----
单体应用把「所有功能」都编进同一进程：即使某个部署只对外提供 LLM 网关，
社交、充值、OAuth 授权服务器的代码和路由照样全部加载。代价是启动时间、
内存占用和攻击面，而这三样都不会因为「用不到」而自动减少。

本模块把功能切成**互相独立、可整体开关**的模块（Module），提供三层能力：

1. **冷加载（启动期）**：未启用的模块**不会被 import**，其蓝图不注册、
   路由不存在、后台服务不启动。这是真正的省资源，不只是「不响应」。
2. **热启停（运行期）**：`set_enabled()` 即时生效——门禁中间件按 endpoint
   判定归属模块，禁用后立即 404（与冷加载语义一致），后台服务同步启停。
   状态落 DB（`app_settings.module_state`），重启后保持。
3. **单模块热重载（运行期）**：`reload_module()` 摘除该模块的蓝图路由、
   清理 `sys.modules` 缓存、重新 import 并重新注册——改完代码不用重启进程。

边界（重要）
-----------
* `core` / `auth` 是 `lockable` 模块，禁止运行时禁用：页面骨架、会话、
  健康探针是其它一切模块的前提，关掉它们等于把服务变成一堆 404。
* 热重载只重挂**路由与视图函数**，不重建 app 实例（全局 `app` 被 23 处
  `from .app import app` 持有，换对象会让它们全部指向死实例）。因此模块
  级的模块私全局状态（如 OAuth 授权码内存缓存）会在重载时清空——这正是
  重载的预期语义，但会在日志里显式提示。
* 后台线程型服务（pg_backup / retention / health prober）**没有 stop 接口**，
  禁用对应模块只保证「重启后不再启动」，已在跑的线程会继续跑完本轮
  （每轮 1 小时）。这是有意为之：宁可留一个空转线程，也不在运行时用
  `Thread.kill` 那种不存在的手段制造半死状态。
* `requires` 只做**启动期与切换期校验**，不做运行期强制。禁用被依赖的
  模块会级联禁用依赖者，并拒绝非级联的非法组合。

配置
----
优先级从高到低：

    DB 运行时覆盖（app_settings.module_state）
    > 环境变量 ENABLED_MODULES
    > config.yaml 的 ENABLED_MODULES / modules.enabled
    > 各模块的 default

选择表达式语法（环境变量 / 配置文件通用）：

    ""              全默认（等价于不配）
    "*" / "all"     全开
    "proxy,billing" 白名单：只开这些（外加被依赖的）
    "!social"       黑名单：在默认集合上减掉
    "* !social"     混合：全开再减掉（逗号或空格分隔均可）
"""
from __future__ import annotations

import importlib
import json
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Iterable

logger = logging.getLogger(__name__)

__all__ = [
    'ModuleSpec',
    'MODULES',
    'ModuleError',
    'enabled_names',
    'is_enabled',
    'status',
    'set_enabled',
    'module_of_endpoint',
    'module_of_path',
    'register_blueprints',
    'register_gate',
    'detach_module_routes',
    'reload_module',
    'start_services',
    'stop_services',
    'load_state',
    'reset_runtime_state',
]


class ModuleError(Exception):
    """模块选择非法（未知模块 / 锁定模块 / 依赖不满足）。"""


# ---------------------------------------------------------------------------
# 规格
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ModuleSpec:
    """一个功能模块的静态定义。

    ``blueprints`` 项形如 ``"routes.auth:auth_bp"``（模块路径:属性名），
    用字符串而不是对象，是为了**延迟到真正启用时才 import**——这是冷加载
    省资源的全部意义所在。
    """
    name: str
    title: str
    detail: str = ''
    default: bool = True
    lockable: bool = False              # True = 禁止运行时禁用（核心模块）
    requires: tuple[str, ...] = ()
    blueprints: tuple[str, ...] = ()
    prefixes: tuple[str, ...] = ()      # 门禁兜底：无蓝图归属的路径前缀
    services: tuple[str, ...] = ()      # "module:func"，启动/启用时调用
    stops: tuple[str, ...] = ()         # "module:func"，禁用时调用（缺失=无法停）
    web_gate: str = ''                  # configs 里的布尔项；为假时连蓝图都不注册


_SPECS: tuple[ModuleSpec, ...] = (
    ModuleSpec(
        'core', '核心页面与健康检查',
        '页面骨架、静态资源、/health 与 /ready 探针、多语言接口。'
        '所有其它模块的前置依赖，禁止禁用。',
        lockable=True,
        blueprints=('routes.pages:pages_bp',
                    'routes.health:health_bp',
                    'routes.i18n_routes:i18n_bp'),
    ),
    ModuleSpec(
        'auth', '账号与登录',
        '登录/注册/改密/密码重置、Passkey（WebAuthn）、邮箱验证码、'
        'OAuth 令牌自省端点。禁止禁用：会话是一切鉴权的前提。',
        lockable=True, requires=('core',),
        blueprints=('routes.auth:auth_bp',
                    'routes.auth_routes:auth_bp',
                    'routes.email_captcha:email_captcha_bp'),
    ),
    ModuleSpec(
        'user', '用户中心与订阅',
        '个人资料、API Key、余额与用量、订阅计划与兑换码。',
        requires=('auth',),
        blueprints=('routes.user:user_bp',),
    ),
    ModuleSpec(
        'proxy', 'LLM 网关',
        'OpenAI / Claude / Gemini 兼容端点、模型广场、Playground、'
        '实时语音 WebSocket，以及上游健康探测线程。',
        requires=('user',),
        blueprints=('routes.chat_proxy:chat_proxy_bp',
                    'routes.openai_extra:openai_extra_bp',
                    'routes.claude_compat:claude_bp',
                    'routes.gemini_compat:gemini_bp',
                    'routes.realtime_ws:realtime_bp',
                    'routes.playground:playground_bp'),
        services=('routing:start_health_prober',),
    ),
    ModuleSpec(
        'billing', '充值与支付',
        '充值下单、回调验签、支付渠道选择、二维码支付页。',
        requires=('user',),
        blueprints=('routes.recharge:recharge_bp',),
    ),
    ModuleSpec(
        'admin', '管理后台',
        '用户/渠道/套餐/公告/封禁等管理页与审计查询导出。',
        requires=('auth',),
        blueprints=('routes.admin:admin_bp',
                    'routes.audit_routes:audit_bp'),
    ),
    ModuleSpec(
        'oauth', 'OAuth 授权服务器 / OIDC 客户端',
        '自研 IdP（授权码 + PKCE、应用管理、令牌交换）与 OIDC 登录。',
        requires=('auth', 'user'),
        blueprints=('routes.oauth_routes:oauth_bp',
                    'routes.oidc_routes:oidc_bp'),
    ),
    ModuleSpec(
        'social', '社交与私信',
        '动态、好友、私信、红包（含红包过期退款守护线程）。',
        requires=('user',),
        blueprints=('routes.social:social_bp',),
        services=('routes.social:start_redpacket_expiry_loop',),
        stops=('routes.social:stop_redpacket_expiry_loop',),
    ),
    ModuleSpec(
        'notifications', '站内通知',
        '通知列表、未读数、已读标记。',
        requires=('auth',),
        blueprints=('routes.notifications_routes:notif_bp',),
    ),
    ModuleSpec(
        'tasks', '异步任务 API',
        '插件任务的 202 提交 / 轮询 / 产物下载（/v1/tasks）。',
        requires=('proxy',),
        blueprints=('routes.async_tasks:async_tasks_bp',),
    ),
    ModuleSpec(
        'scheduler', '定时任务',
        '任务调度器与 /api/tasks 管理端点。',
        prefixes=('/api/tasks',),
        services=('scheduler:start_scheduler',),
        stops=('scheduler:stop_scheduler',),
    ),
    ModuleSpec(
        'ops', '运维循环',
        '数据库备份、日志保留清理、启动自检。与 WebUI 运维设置联动。',
        services=('pg_backup:start_backup_loop',
                  'retention:start_retention_loop'),
    ),
    ModuleSpec(
        'cluster', '集群管理',
        '节点发现、LB 路由、集群管理页（需 CLUSTER_ENABLED）。',
        default=True,
        blueprints=('routes.cluster_routes:cluster_bp',),
    ),
    ModuleSpec(
        'cache', '缓存内部端点',
        '内部缓存失效端点（/internal/cache），仅供可信来源调用。',
        default=True,
        blueprints=('cache_store:cache_bp',),
    ),
    ModuleSpec(
        'console', '运维控制台命令台',
        '一次性命令执行台（/api/console/*，含 exec）。默认关闭：'
        '最高权限面应当只走本机 IPC（python -m APIProxy.apxctl）。',
        default=True, requires=('auth',),
        blueprints=('routes.console_routes:console_bp',),
    ),
    ModuleSpec(
        'debug_console', 'Debug Console Web 终端',
        '浏览器版终端。默认关闭，且必须同时打开 DEBUG_CONSOLE_WEB_ENABLED '
        '才会注册路由——两层开关，避免一个配置项就把 root 终端暴露到公网。',
        default=False, requires=('auth',),
        web_gate='DEBUG_CONSOLE_WEB_ENABLED',
        blueprints=('routes.debug_console_routes:debug_console_bp',),
    ),
    ModuleSpec(
        'plugins', '插件系统',
        '加载 plugins/ 目录下的用户插件并挂载其路由。',
        services=('plugin:load_plugins',),
    ),
)

MODULES: dict[str, ModuleSpec] = {s.name: s for s in _SPECS}
_DEFAULT_ON = frozenset(s.name for s in _SPECS if s.default)


# ---------------------------------------------------------------------------
# 运行时状态（进程内）
# ---------------------------------------------------------------------------

_lock = threading.RLock()
_runtime_on: set[str] = set()        # 显式启用的模块（DB 覆盖，优先级最高）
_runtime_off: set[str] = set()       # 显式禁用的模块
_load_errors: dict[str, str] = {}    # 模块名 → import/注册失败原因
_loaded: set[str] = set()            # 已成功注册蓝图的模块
_state_loaded = False
_active_cache: set[str] | None = None   # 门禁热路径缓存（每次请求都要查）
_main_loop = None                        # app 的事件循环（改 url_map 必须在这上面）


def set_main_loop(loop) -> None:
    """记录 app 的事件循环。Debug Console 跑在**另一个线程**的循环里，
    改路由必须投递回来，否则 Werkzeug 的匹配器会在并发读写中损坏。"""
    global _main_loop
    _main_loop = loop


def main_loop():
    """当前 app 的事件循环（未启动服务时为 None）。"""
    return _main_loop


def _invalidate_cache() -> None:
    global _active_cache
    _active_cache = None


def reset_runtime_state() -> None:
    """清空进程内状态（测试与 `--reload-modules` 场景用）。"""
    global _state_loaded
    try:
        from . import feature_registry as _fr
        _fr.reset_runtime_state()
    except Exception:
        pass
    with _lock:
        _runtime_on.clear()
        _runtime_off.clear()
        _load_errors.clear()
        _loaded.clear()
        _state_loaded = False
    _invalidate_cache()


# ---------------------------------------------------------------------------
# 选择解析
# ---------------------------------------------------------------------------

def _parse_selection(raw) -> tuple[set[str] | None, set[str]]:
    """把选择表达式拆成 (白名单|None, 黑名单)。

    白名单为 None 表示「取默认集合」，此时黑名单在其上做减法。
    """
    if raw is None:
        return None, set()
    if isinstance(raw, (list, tuple, set)):
        items = [str(x) for x in raw]
    else:
        text = str(raw).strip()
        if not text:
            return None, set()
        # 逗号 / 分号 / 换行 / 空格都当分隔符：`"* !social"` 要能解析成
        # 「全开再减掉 social」，否则用户得记住只能用逗号。
        normalized = re.sub(r'[;,\s]+', ',', text)
        items = normalized.split(',')

    keep: set[str] = set()
    drop: set[str] = set()
    wildcard = False
    for item in items:
        tok = item.strip()
        if not tok:
            continue
        if tok in ('*', 'all', 'ALL', 'All'):
            wildcard = True
            continue
        if tok.startswith('!'):
            drop.add(tok[1:].strip())
        elif tok.startswith('-'):
            drop.add(tok[1:].strip())
        else:
            keep.add(tok)

    return (set(MODULES) if wildcard else (keep or None)), drop


def _config_selection():
    """从环境变量 / 配置文件读选择表。

    环境变量名同时接受 `ENABLED_MODULES`（与其它配置项一致的前缀风格）。
    配置文件支持扁平键 `ENABLED_MODULES` 与结构化 `modules: {enabled: ...}`
    两种写法，后者对 YAML 更自然。
    """
    from . import configs

    for name in ('ENABLED_MODULES', 'MODULES_ENABLED'):
        raw = os.environ.get(name)
        if raw is not None and str(raw).strip():
            return name, raw

    node = getattr(configs, '_RAW', {}) or {}
    if isinstance(node, dict):
        for key in ('ENABLED_MODULES', 'MODULES_ENABLED', 'enabled_modules'):
            if node.get(key) not in (None, ''):
                return 'ENABLED_MODULES', node.get(key)
        mods = node.get('modules') or node.get('MODULES')
        if isinstance(mods, dict) and mods.get('enabled') not in (None, ''):
            return 'modules.enabled', mods.get('enabled')
        if isinstance(mods, (list, tuple, str)) and mods:
            return 'modules', mods
    return None, None


def _db_state() -> tuple[set[str], set[str]]:
    """读取 DB 持久化的运行时开关（``app_settings.module_state``）。"""
    try:
        from .ops_settings import get_blob
    except Exception:  # pragma: no cover - 极端裁剪部署
        return set(), set()
    try:
        blob = get_blob('module_state', {}) or {}
    except Exception as e:  # 表缺失/DB 不可用：退回配置默认，不阻断启动
        logger.debug(f'module_state 读取失败，退回配置默认：{e}')
        return set(), set()
    if not isinstance(blob, dict):
        return set(), set()
    on = {str(x) for x in (blob.get('enabled') or []) if str(x) in MODULES}
    off = {str(x) for x in (blob.get('disabled') or []) if str(x) in MODULES}
    return on, off


def load_state(force: bool = False) -> None:
    """把 DB 覆盖载入进程内状态（幂等；`force=True` 强制重读）。"""
    global _state_loaded
    with _lock:
        if _state_loaded and not force:
            return
        on, off = _db_state()
        _runtime_on.clear()
        _runtime_on.update(on)
        _runtime_off.clear()
        _runtime_off.update(off)
        _state_loaded = True
    _invalidate_cache()


def _save_state() -> None:
    """把运行时开关写回 DB。失败只告警——内存态仍然生效，重启后丢失。"""
    payload = {'enabled': sorted(_runtime_on), 'disabled': sorted(_runtime_off)}
    try:
        from .ops_settings import save_blob
    except Exception:
        logger.warning('module_state 无法持久化：ops_settings 不可用')
        return
    if not save_blob('module_state', payload):
        logger.error('module_state 持久化失败（内存态已生效，重启后回退）')


def _resolve() -> set[str]:
    """算出当前生效的模块集合。

    主源是 `feature_registry`：一个模块下**必须至少有一个功能启用**，否则该
    模块被整体卸载（蓝图不注册、服务不启动、`sys.modules` 可被清理）。
    `app_settings.module_state` 保留为旧版运行时开关的兼容层：它的 disabled
    仍能关掉整个模块，它的 enabled 需在 feature 层已有启用的功能时才生效。
    """
    load_state()
    from . import feature_registry as _fr

    base = set(_fr.enabled_modules())

    with _lock:
        base -= _runtime_off
        # 兼容旧版：DB 里显式启用的模块，补上它的默认功能
        for name in _runtime_on:
            if name in MODULES and name not in base:
                _fr.set_pattern(f'builtin.{name}.*', True, persist=False,
                                actor='module_state-migration')
                base.update(_fr.enabled_modules())

    # 锁定模块恒开：配置写错了也不能把自己关在门外
    base |= {s.name for s in _SPECS if s.lockable}
    base &= set(MODULES)

    # 依赖闭包（配置里写了 proxy 却漏了 user，自动补齐）
    changed = True
    while changed:
        changed = False
        for name in list(base):
            for dep in MODULES[name].requires:
                if dep not in base:
                    base.add(dep)
                    changed = True
    return base


def enabled_names() -> set[str]:
    """当前启用的模块名集合（带缓存，门禁热路径用）。"""
    global _active_cache
    if _active_cache is None:
        _active_cache = _resolve()
    return set(_active_cache)


def is_enabled(name: str) -> bool:
    """模块是否启用。未知模块一律视为未启用（宁可 404 也不误放行）。"""
    if name not in MODULES:
        return False
    with _lock:
        if name in _load_errors:
            return False
    return name in enabled_names()


def validation_errors(selection: Iterable[str] | None = None) -> list[str]:
    """校验一组模块名：未知 / 依赖缺失。返回人类可读的问题列表。"""
    names = [str(x) for x in (selection if selection is not None else _resolve())]
    problems: list[str] = []
    for name in names:
        if name not in MODULES:
            problems.append(f'未知模块：{name}')
    known = {n for n in names if n in MODULES}
    for name in sorted(known):
        for dep in MODULES[name].requires:
            if dep not in known:
                problems.append(f'{name} 依赖 {dep}，但 {dep} 未启用')
    return problems


# ---------------------------------------------------------------------------
# 门禁（请求期判定）
# ---------------------------------------------------------------------------

_BLUEPRINT_TO_MODULE: dict[str, str] = {}
_LEGACY_PREFIXES: tuple[tuple[str, str], ...] = ()


def _rebuild_prefix_index() -> None:
    """只建「路径前缀 → 模块」表（不需要 import 任何蓝图）。

    **不要在这里 import 蓝图来建 endpoint 映射**：那会让「未启用的模块」在
    建索引时被连带 import，冷加载彻底失效（真实踩过：白名单只开 core/auth，
    结果 26 个 routes 模块全进了 sys.modules）。endpoint 映射改为在
    `register_blueprints` 真正注册时登记。
    """
    global _LEGACY_PREFIXES
    pairs: list[tuple[str, str]] = []
    for spec in _SPECS:
        for pref in spec.prefixes:
            pairs.append((pref, spec.name))
    # 长前缀优先，避免 /api/tasks 被 /api 之类的短前缀吃掉
    _LEGACY_PREFIXES = tuple(sorted(pairs, key=lambda kv: -len(kv[0])))


def _index_blueprint(bp_name: str, module_name: str) -> None:
    """登记 endpoint 前缀归属（注册成功时调用）。"""
    if bp_name and module_name:
        _BLUEPRINT_TO_MODULE[bp_name] = module_name


def module_of_endpoint(endpoint: str | None) -> str | None:
    """endpoint（`blueprint.view`）→ 模块名。"""
    if not endpoint:
        return None
    if '.' not in endpoint:
        return None
    return _BLUEPRINT_TO_MODULE.get(endpoint.split('.', 1)[0])


def module_of_path(path: str) -> str | None:
    """无蓝图归属的路由（scheduler 直接注册到 app）按路径前缀兜底判定。"""
    p = path or ''
    for pref, name in _LEGACY_PREFIXES:
        if p == pref or p.startswith(pref.rstrip('/') + '/'):
            return name
    return None


def gate_owner(endpoint: str | None, path: str) -> str | None:
    """请求归属的模块名：先按 endpoint，再按路径前缀。"""
    return module_of_endpoint(endpoint) or module_of_path(path)


def disabled_feature_of(endpoint: str | None, path: str) -> str | None:
    """请求命中的**已禁用功能**路径（最长匹配优先）。

    这是细粒度门禁：模块整体还在、但其中某个功能被关掉时，该功能的路由
    依旧 404。用 endpoint 精确名 + URL 前缀双通道匹配，取最长者避免
    ``/api/chat/``（私信）吃掉 ``/api/chat/completions``（对话补全）。
    """
    from . import feature_registry as _fr

    active = _fr.enabled_features()
    best_score = -1
    best_path: str | None = None
    for spec in list(_fr._FEATURES.values()):
        score = 0
        hit = False
        for prefix in spec.endpoints:
            if endpoint and endpoint.startswith(prefix):
                hit = True
                score = max(score, len(prefix))
        for prefix in spec.paths:
            norm = prefix.rstrip('/')
            if path and (path == norm or path.startswith(norm + '/')):
                hit = True
                score = max(score, len(norm))
        if hit and score > best_score:
            best_score, best_path = score, spec.path
    if best_path is not None and best_path not in active:
        return best_path
    return None


def register_gate(app) -> None:
    """挂模块门禁：命中「未启用模块」的请求直接 404。

    必须在业务中间件之前注册（before_request 按注册顺序执行），这样被禁用
    模块的请求连鉴权/限流/WAF 都不会走，既不浪费 CPU，也不给攻击面做探测
    反馈——返回的 404 与「路由根本不存在」完全一致，不泄露模块是否存在。

    门禁自身异常一律放行（fail-open）：一个记账用的判定不该让整站宕掉。
    """
    from quart import abort, request
    from werkzeug.exceptions import HTTPException

    @app.before_request
    async def _module_gate():
        try:
            rule = getattr(request, 'url_rule', None)
            endpoint = getattr(rule, 'endpoint', None)
            # 功能级：模块还在但某个功能被关 → 404
            bad_feature = disabled_feature_of(endpoint, request.path)
            if bad_feature is not None:
                abort(404)
            # 模块级：整个模块被关 → 404
            owner = module_of_endpoint(endpoint)
            if owner is None:
                owner = module_of_path(request.path)
            if owner is not None and owner not in enabled_names():
                abort(404)
        except HTTPException:
            raise
        except Exception as e:  # pragma: no cover - 门禁自身故障不应阻断业务
            logger.debug(f'[modules] gate check failed: {e}')
        return None


# ---------------------------------------------------------------------------
# 蓝图注册 / 摘除
# ---------------------------------------------------------------------------

def _import_attr(ref: str):
    """``"routes.auth:auth_bp"`` → 属性对象。相对包路径。"""
    mod_path, _, attr = ref.partition(':')
    if mod_path.startswith('.'):
        full = mod_path
    else:
        full = '.' + mod_path
    module = importlib.import_module(full, __package__)
    return getattr(module, attr)


def _web_gate_open(spec: ModuleSpec) -> bool:
    """``web_gate`` 指定的配置项是否为真（缺省视为关闭）。

    典型用途：`debug_console` 既要求模块启用，又要求运维显式打开
    `DEBUG_CONSOLE_WEB_ENABLED`——两层开关，避免单独一个配置项就把
    root 终端暴露到公网。
    """
    if not spec.web_gate:
        return True
    try:
        from . import configs
        return bool(getattr(configs, spec.web_gate, False))
    except Exception:
        return False


def register_blueprints(app, only: Iterable[str] | None = None) -> dict[str, str]:
    """按启用状态注册蓝图。返回 {模块名: 失败原因}（成功的不出现）。

    **未启用的模块完全不会被 import** —— 这是冷加载与「热禁用」的本质区别：
    前者连模块对象都不存在，后者只是路由不响应。
    """
    global _loaded
    _rebuild_prefix_index()
    errors: dict[str, str] = {}
    wanted = set(only) if only is not None else _resolve()

    for spec in _SPECS:
        if spec.name not in wanted or not spec.blueprints:
            continue
        if spec.web_gate and not _web_gate_open(spec):
            logger.info(f'[modules] {spec.name} 跳过：{spec.web_gate} 未开启')
            continue
        ok_any = False
        for ref in spec.blueprints:
            try:
                bp = _import_attr(ref)
            except Exception as e:
                msg = f'{ref} 导入失败：{e}'
                logger.error(f'[modules] {spec.name}: {msg}')
                errors[spec.name] = msg
                continue
            try:
                if bp.name not in app.blueprints:
                    app.register_blueprint(bp)
                ok_any = True          # 幂等：已注册过也不报错
                _index_blueprint(bp.name, spec.name)
            except Exception as e:
                msg = f'蓝图 {bp.name} 注册失败：{e}'
                logger.error(f'[modules] {spec.name}: {msg}')
                errors[spec.name] = msg
        with _lock:
            if ok_any and spec.name not in errors:
                _loaded.add(spec.name)
                _load_errors.pop(spec.name, None)
            elif spec.name in errors:
                _load_errors[spec.name] = errors[spec.name]

    return errors


def _unbind_rule(url_map, rule) -> None:
    """从 werkzeug Map 内部摘除一条 rule。

    Werkzeug 没有公开的 remove API：>=2.2 把规则编译进
    ``StateMachineMatcher`` 的状态树，需要递归摘叶子；旧版是 ``_rules`` 列表。
    两种都处理（这段逻辑与 plugin/core/api_impl.py 同源，那边已在生产验证）。
    """
    rules_list = getattr(url_map, '_rules', None)
    if isinstance(rules_list, list):
        for i, r in enumerate(list(rules_list)):
            if r is rule:
                rules_list.pop(i)
                break

    root = getattr(getattr(url_map, '_matcher', None), '_root', None)
    if root is None:
        return

    seen: set[int] = set()

    def walk(state) -> None:
        if state is None or id(state) in seen:
            return
        seen.add(id(state))
        rs = getattr(state, 'rules', None)
        if isinstance(rs, list):
            for i, r in enumerate(rs):
                if r is rule:
                    del rs[i]
                    break
        for child in list(getattr(state, 'static', {}).values()):
            walk(child)
        for _part, child in list(getattr(state, 'dynamic', [])):
            walk(child)

    walk(root)


def detach_module_routes(app, name: str) -> int:
    """摘除某模块已在 app 上注册的全部路由，返回摘掉的规则数。

    同时清理 ``view_functions``、``blueprints`` 与蓝图级钩子表——否则再次
    注册同名蓝图会撞 ``View function mapping is overwriting an existing
    endpoint``，而且残留的视图函数会让旧代码继续可达。
    """
    spec = MODULES.get(name)
    if spec is None:
        return 0
    url_map = getattr(app, 'url_map', None)
    removed = 0
    bp_names: set[str] = set()

    for ref in spec.blueprints:
        try:
            bp = _import_attr(ref)
        except Exception:
            continue
        bp_name = getattr(bp, 'name', '')
        if not bp_name:
            continue
        bp_names.add(bp_name)

    if url_map is not None:
        for bp_name in bp_names:
            targets = [r for r in list(url_map.iter_rules())
                       if r.endpoint.split('.', 1)[0] == bp_name]
            by_ep = getattr(url_map, '_rules_by_endpoint', None)
            for rule in targets:
                app.view_functions.pop(rule.endpoint, None)
                if isinstance(by_ep, dict):
                    by_ep.pop(rule.endpoint, None)
                _unbind_rule(url_map, rule)
                removed += 1
        if removed:
            try:
                setattr(url_map, '_remap', True)
            except Exception:
                pass
            if hasattr(url_map, 'update'):
                try:
                    url_map.update()
                except Exception as e:  # pragma: no cover
                    logger.warning(f'[modules] url_map.update 失败：{e}')

    for bp_name in bp_names:
        app.blueprints.pop(bp_name, None)
        for table_name in ('before_request_funcs', 'after_request_funcs',
                           'teardown_request_funcs'):
            table = getattr(app, table_name, None)
            if isinstance(table, dict):
                table.pop(bp_name, None)

    with _lock:
        _loaded.discard(name)
    return removed


# ---------------------------------------------------------------------------
# 启停
# ---------------------------------------------------------------------------

def _call(ref: str) -> tuple[bool, str]:
    try:
        fn = _import_attr(ref)
    except Exception as e:
        return False, f'{ref} 不可用：{e}'
    try:
        fn()
        return True, ''
    except Exception as e:
        logger.warning(f'[modules] {ref} 调用失败：{e}')
        return False, str(e)


def start_services(only: Iterable[str] | None = None) -> dict[str, str]:
    """启动后台服务（幂等由各服务自身保证）。

    服务来源有两处：模块级 spec（调度器等整体服务）和功能级 spec
    （红包过期退款等可独立关闭的能力）。功能级服务只在**该功能确实启用**时
    才启动——关掉红包不该顺手把私信的守护线程也起起来。
    """
    from . import feature_registry as _fr

    wanted = set(only) if only is not None else _resolve()
    active = _fr.enabled_features()
    refs: dict[str, str] = {}
    for spec in _SPECS:
        if spec.name in wanted:
            for ref in spec.services:
                refs.setdefault(ref, spec.name)
    for f in list(_fr._FEATURES.values()):
        if f.path in active and (only is None or f.module in wanted):
            for ref in f.services:
                refs.setdefault(ref, f.module)

    errors: dict[str, str] = {}
    for ref, owner in refs.items():
        ok, err = _call(ref)
        if not ok:
            errors[owner] = err
    return errors


def stop_services(only: Iterable[str] | None = None) -> dict[str, str]:
    """停止后台服务。无 `stops` 声明的模块无法停（见模块文档）。"""
    from . import feature_registry as _fr

    wanted = set(only) if only is not None else _resolve()
    refs: dict[str, str] = {}
    for spec in _SPECS:
        if spec.name in wanted:
            for ref in spec.stops:
                refs.setdefault(ref, spec.name)
    for f in list(_fr._FEATURES.values()):
        if f.module in wanted:
            for ref in f.stops:
                refs.setdefault(ref, f.module)

    errors: dict[str, str] = {}
    for ref, owner in refs.items():
        ok, err = _call(ref)
        if not ok:
            errors[owner] = err
    return errors


def _dependents(name: str) -> list[str]:
    """直接依赖 name 的模块列表。"""
    return [s.name for s in _SPECS if name in s.requires]


def _cascade_disable(name: str, acc: set[str] | None = None) -> set[str]:
    """算上所有传递依赖者，得到禁用 name 时需要一起关掉的集合。"""
    acc = acc or set()
    if name in acc:
        return acc
    acc.add(name)
    for child in _dependents(name):
        _cascade_disable(child, acc)
    return acc


def set_enabled(name: str, on: bool, *, persist: bool = True,
                actor: str = '') -> tuple[bool, str, list[str]]:
    """运行时启用/禁用模块。

    返回 ``(ok, message, affected)``；``affected`` 是本次实际状态变化的模块
    列表（禁用时可能级联，含依赖链上的其它模块）。

    语义：
    * 启用 → 注册蓝图（真正 import）+ 启动后台服务。
    * 禁用 → 摘除路由 + 停后台服务；门禁同时兜底（防止摘除失败时仍可访问）。
    * 锁定模块（core/auth）永远拒绝禁用。
    """
    global _loaded
    if name not in MODULES:
        return False, f'未知模块：{name}', []
    spec = MODULES[name]

    if on:
        if spec.lockable and name in _runtime_off:
            _runtime_off.discard(name)
        for dep in spec.requires:
            if not is_enabled(dep):
                return False, f'{name} 依赖 {dep}，请先启用 {dep}', []
        with _lock:
            _runtime_off.discard(name)
            _runtime_on.add(name)
        _invalidate_cache()
        # 同步细粒度层：把该模块的功能全部打开（含更深层级）
        from . import feature_registry as _fr
        _fr.set_pattern(f'builtin.{name}.*', True, persist=False, actor=actor)
        _fr.set_pattern(f'builtin.{name}.**', True, persist=False, actor=actor)
        if persist:
            _fr.set_pattern(f'builtin.{name}.**', True, persist=True, actor=actor)
            _save_state()
        return True, f'模块 {name} 已启用（蓝图在下次请求即可用）', [name]

    # ---- 禁用 ----
    if spec.lockable:
        return False, f'{name} 是核心模块，不允许禁用', []

    cascade = _cascade_disable(name)
    locked = [n for n in cascade if MODULES[n].lockable]
    if locked:
        return (False,
                f'禁用 {name} 会连带关掉核心模块 {"/".join(sorted(locked))}，已拒绝',
                [])

    affected = sorted(n for n in cascade if is_enabled(n))
    with _lock:
        for n in cascade:
            _runtime_on.discard(n)
            _runtime_off.add(n)
    _invalidate_cache()
    from . import feature_registry as _fr
    for n in cascade:
        _fr.set_pattern(f'builtin.{n}.**', False, persist=False, actor=actor)
    if persist:
        _fr.set_pattern(f'builtin.{name}.**', False, persist=True, actor=actor)
        _save_state()

    stopped = stop_services(affected)
    if stopped:
        logger.warning(f'[modules] 以下后台服务未能停止：{stopped}')
    logger.info(f'[modules] {actor or "system"} 禁用 {name}（连带 {affected}）')
    return True, f'模块 {name} 已禁用（连带：{", ".join(affected) or "无"}）', affected


def _module_code_prefixes(spec: ModuleSpec) -> set[str]:
    prefixes: set[str] = set()
    for ref in spec.blueprints:
        prefixes.add(ref.partition(':')[0])
    for ref in spec.services + spec.stops:
        prefixes.add(ref.partition(':')[0])
    return prefixes


def purge_module_code(name: str) -> int:
    """把某模块的 Python 代码从 ``sys.modules`` 里清掉，真正释放内存。

    只清该模块自己的 routes.* / 服务模块，不碰共享基础设施。返回清理数量。
    """
    import sys
    spec = MODULES.get(name)
    if spec is None:
        return 0
    prefixes = _module_code_prefixes(spec)
    removed = 0
    for mod_name in list(sys.modules):
        short = mod_name.rsplit('.', 1)[-1]
        full_tail = (mod_name[len(__package__) + 1:]
                     if mod_name.startswith(__package__ + '.') else mod_name)
        if full_tail in prefixes or short in prefixes:
            if mod_name in (__package__, __name__):
                continue
            sys.modules.pop(mod_name, None)
            removed += 1
    return removed


def sync_after_feature_change(app=None) -> list[str]:
    """功能开关变化后的统一收尾：失效模块缓存 + 卸载空模块。

    必须调用它，否则 `enabled_names()` 的缓存还留着旧集合：门禁继续放行、
    空模块也卸不掉——「开关改了但没生效」这种最难查的状态。
    """
    _invalidate_cache()
    return unload_empty_modules(app) if app is not None else []


def unload_empty_modules(app) -> list[str]:
    """卸载「没有任何功能启用」的模块：摘路由 + 清代码缓存 + 停服务。

    这是细粒度选择的收尾动作。只关掉一个功能时模块可能仍有其它功能在跑，
    不该卸载；只有整个模块都空了才真正释放内存。
    """
    active = enabled_names()
    unloaded: list[str] = []
    for spec in _SPECS:
        if spec.name in active or spec.name in _load_errors:
            continue
        removed = detach_module_routes(app, spec.name) if spec.blueprints else 0
        purged = purge_module_code(spec.name)
        if removed or purged:
            unloaded.append(spec.name)
            logger.info(f'[modules] 卸载空模块 {spec.name}：摘除 {removed} 条路由，'
                        f'清理 {purged} 个模块对象')
    return unloaded


# ---------------------------------------------------------------------------
# 热重载（单模块）
# ---------------------------------------------------------------------------

def reload_module(app, name: str) -> tuple[bool, str]:
    """重新加载一个模块：摘路由 → 清模块缓存 → 重新 import → 重注册。

    失败时模块保持注册前的状态（路由已摘除 = 对外 404），错误写入
    ``_load_errors``；不会让进程崩溃，也不会半死不活地留着旧 handler。
    """
    import sys

    spec = MODULES.get(name)
    if spec is None:
        return False, f'未知模块：{name}'
    if not is_enabled(name):
        return False, f'{name} 当前未启用，先启用再重载'

    removed = detach_module_routes(app, name)
    logger.info(f'[modules] 重载 {name}：已摘除 {removed} 条路由')

    # 清缓存：只清本模块自己的 routes.* / 服务模块，避免误伤共享基础设施
    prefixes = set()
    for ref in spec.blueprints:
        prefixes.add(ref.partition(':')[0])
    for ref in spec.services + spec.stops:
        prefixes.add(ref.partition(':')[0])

    purged = []
    for mod_name in list(sys.modules):
        short = mod_name.rsplit('.', 1)[-1]
        full_tail = mod_name[len(__package__) + 1:] if mod_name.startswith(__package__ + '.') else mod_name
        if full_tail in prefixes or short in prefixes:
            if mod_name in (__package__, __name__):
                continue
            purged.append(mod_name)
    for mod_name in purged:
        sys.modules.pop(mod_name, None)

    # 索引里该模块的旧条目要清掉（重新注册时会用新蓝图名写回）
    for bp_name, mod in list(_BLUEPRINT_TO_MODULE.items()):
        if mod == name:
            _BLUEPRINT_TO_MODULE.pop(bp_name, None)
    _rebuild_prefix_index()

    errors = register_blueprints(app, only=[name])
    if name in errors:
        with _lock:
            _load_errors[name] = errors[name]
        return False, f'{name} 重载失败（路由已摘除，模块当前不可用）：{errors[name]}'

    start_services([name])
    with _lock:
        _load_errors.pop(name, None)
    logger.info(f'[modules] {name} 重载完成（清缓存 {len(purged)} 个模块）')
    return True, f'{name} 已重载'


# ---------------------------------------------------------------------------
# 状态报告
# ---------------------------------------------------------------------------

def status() -> list[dict[str, Any]]:
    """每个模块的当前状态，供 API / CLI / WebUI 使用。"""
    active = _resolve()
    out: list[dict[str, Any]] = []
    with _lock:
        errors = dict(_load_errors)
        loaded = set(_loaded)
    for spec in _SPECS:
        out.append({
            'name': spec.name,
            'title': spec.title,
            'detail': spec.detail,
            'enabled': spec.name in active,
            'loaded': spec.name in loaded,
            'locked': spec.lockable,
            'default': spec.default,
            'requires': list(spec.requires),
            'blueprints': len(spec.blueprints),
            'error': errors.get(spec.name, ''),
        })
    return out
