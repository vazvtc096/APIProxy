"""细粒度功能开关：``builtin.*`` / ``plugin.*`` 路径化启停与批量选择。

**为什么在 module_registry 之上再加一层**
模块是「加载单元」（蓝图、进程内全局、后台线程），粒度太粗：用户想要的是
「关掉社交里的红包，但保留私信」。本模块把每个可独立决策的能力注册成一个
``FeatureSpec``，路径形如::

    builtin.social.redpacket         内置功能
    builtin.proxy.chat               内置功能
    plugin.echouser.hello            插件功能

一个模块下**没有任何功能被启用**时，这个模块会被整体卸载（蓝图摘除、
`sys.modules` 清理、后台服务停止）——不留空壳进程占内存。

选择语法（``ENABLED_FEATURES``，环境变量 / config.yaml 均可）
----------------------------------------------------------
``*`` 匹配**一层**子项，``**`` 匹配**一层及其所有后代**。通配符只能出现在
最后一段；``a.*.b`` 这类「中间通配」语法**非法**，会被拒绝而不是静默匹配错误：

==================== ================================================
写法                  含义
==================== ================================================
``builtin.proxy.chat`` 精确命中一个功能
``builtin.proxy.*``    proxy 模块下的所有直接子功能
``builtin.proxy.**``   proxy 下的所有功能（含更深层级）
``*.*``                所有 domain 下的所有 module（两层）
``**``                 全部（默认）
``!builtin.social.*``  排除（在已选集合上做减法）
==================== ================================================

顺序无关：先算所有正向 pattern 的并集，再统一减去所有反向 pattern。
同一路径同时被正反命中时，**反向优先**（显式排除永远生效）。

权限与安全的对应
----------------
功能的「基础项」(``base=True``) 不可禁用：会话、健康探针、页面骨架是其它
一切的前提。插件功能必须经由插件权限校验才能加载（见 `plugin_permissions`）。
"""
from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass, field
from typing import Iterable

logger = logging.getLogger(__name__)

__all__ = [
    'FeatureSpec',
    'FEATURES',
    'FeatureError',
    'register_feature',
    'unregister_feature',
    'is_feature_enabled',
    'enabled_features',
    'enabled_modules',
    'features_of_module',
    'set_feature',
    'set_pattern',
    'status',
    'validate_pattern',
    'selection_report',
    'reset_runtime_state',
]


class FeatureError(ValueError):
    """非法路径 / 非法批量模式 / 试图禁用基础功能。"""


@dataclass(frozen=True)
class FeatureSpec:
    """一个可独立启停的能力。

    ``paths`` 是 HTTP 路径前缀（比 endpoint 更稳定，endpoint 名会随蓝图改名）。
    门禁用它做**最长前缀匹配**：命中「已禁用功能」时返回 404。
    """
    path: str
    title: str
    detail: str = ''
    base: bool = False                     # 基础功能：不可禁用
    endpoints: tuple[str, ...] = ()        # endpoint 精确名（优先于 paths）
    paths: tuple[str, ...] = ()            # URL 前缀
    services: tuple[str, ...] = ()         # "module:func"，启用时调用
    stops: tuple[str, ...] = ()            # 禁用时调用
    requires: tuple[str, ...] = ()         # 依赖的 feature 路径
    plugin_id: str = ''                    # 非空表示插件功能

    @property
    def domain(self) -> str:
        return self.path.split('.', 1)[0]

    @property
    def module(self) -> str:
        parts = self.path.split('.')
        return parts[1] if len(parts) > 1 else parts[0]


def _f(path: str, title: str, detail: str = '', *, base: bool = False,
       endpoints: tuple[str, ...] = (), paths: tuple[str, ...] = (),
       services: tuple[str, ...] = (), stops: tuple[str, ...] = (),
       requires: tuple[str, ...] = ()) -> FeatureSpec:
    return FeatureSpec(path=path, title=title, detail=detail, base=base,
                       endpoints=endpoints, paths=paths, services=services,
                       stops=stops, requires=requires)


# ---------------------------------------------------------------------------
# 内置功能清单
# ---------------------------------------------------------------------------
# `detail` 就是用户可见的功能说明（"每个功能以 module.detail 的形式命名"）。
# 路径格式统一 builtin.<module>.<feature>，更深层级用于模块内再分组。

_BUILTIN: tuple[FeatureSpec, ...] = (
    # ---- core（基础）----
    _f('builtin.core.pages', '页面骨架', '首页、登录页、仪表盘与静态资源', base=True,
       endpoints=('pages.', 'core.')),
    _f('builtin.core.health', '健康检查', '/health、/ready 探针', base=True,
       endpoints=('health.',), paths=('/health', '/ready')),
    _f('builtin.core.i18n', '多语言', '语言切换与整页词典', base=True,
       endpoints=('i18n.',), paths=('/api/locale',)),

    # ---- auth ----
    _f('builtin.auth.session', '登录与会话', '账号密码登录、注册、改密', base=True,
       endpoints=('auth.', 'auth_server.'), paths=('/login', '/register')),
    _f('builtin.auth.passkey', '通行密钥', 'WebAuthn / Passkey 登录',
       endpoints=('auth.passkey_',), paths=('/api/auth/passkey',)),
    _f('builtin.auth.captcha', '邮箱验证码', '验证码发送与滑块校验',
       endpoints=('email_captcha.',), paths=('/api/captcha', '/api/email/send-code')),

    # ---- user ----
    _f('builtin.user.profile', '个人资料', '昵称、邮箱、头像',
       endpoints=('user.profile_',), paths=('/api/user',)),
    _f('builtin.user.apikeys', 'API Key', '令牌创建、轮换、撤销',
       endpoints=('user.apikey_', 'user.token_'), paths=('/api/tokens', '/api/apikey')),
    _f('builtin.user.subscription', '订阅与兑换', '订阅计划、兑换码、额度',
       endpoints=('user.subscription_', 'user.plan_'),
       paths=('/api/plans', '/api/subscribe', '/api/redeem', '/api/my/subscriptions')),

    # ---- proxy ----
    _f('builtin.proxy.chat', '对话补全', 'OpenAI /v1/chat/completions 与兼容端点',
       endpoints=('chat_proxy.',), paths=('/api/chat/completions', '/v1/chat/completions')),
    _f('builtin.proxy.completions', '文本补全', '/v1/completions',
       endpoints=('openai_extra.completions',), paths=('/v1/completions',)),
    _f('builtin.proxy.embeddings', '向量嵌入', '/v1/embeddings 与 rerank',
       endpoints=('openai_extra.embeddings',), paths=('/v1/embeddings', '/v1/rerank')),
    _f('builtin.proxy.images', '图像生成', '/v1/images/*',
       endpoints=('openai_extra.images',), paths=('/v1/images',)),
    _f('builtin.proxy.audio', '语音与转写', '/v1/audio/*',
       endpoints=('openai_extra.audio',), paths=('/v1/audio',)),
    _f('builtin.proxy.models', '模型广场', '/models 与 /api/models/square',
       endpoints=('chat_proxy.models',), paths=('/models', '/api/models')),
    _f('builtin.proxy.usage', '用量查询', '/api/usage/token',
       endpoints=('chat_proxy.usage',), paths=('/api/usage',)),
    _f('builtin.proxy.realtime', '实时语音', '/v1/realtime WebSocket',
       endpoints=('realtime_ws.',), paths=('/v1/realtime',)),
    _f('builtin.proxy.playground', 'Playground', '网页调试台与会话管理',
       endpoints=('playground.',), paths=('/api/playground', '/playground')),

    # ---- billing ----
    _f('builtin.billing.recharge', '充值下单', '选择渠道、创建订单、查询状态',
       endpoints=('recharge.',), paths=('/api/recharge/request', '/api/recharge/pay',
                                       '/api/payment-methods')),
    _f('builtin.billing.callback', '支付回调', '各渠道回调验签入账',
       endpoints=('recharge.callback',), paths=('/api/recharge/callback',)),

    # ---- admin ----
    _f('builtin.admin.users', '用户管理', '封禁、改余额、改权限',
       endpoints=('admin.user_',), paths=('/api/admin/users', '/admin/users')),
    _f('builtin.admin.channels', '渠道管理', '上游渠道增删改与测速',
       endpoints=('admin.upstream_',), paths=('/api/admin/upstreams',)),
    _f('builtin.admin.plans', '套餐管理', '订阅计划与价格',
       endpoints=('admin.plan_',), paths=('/api/admin/plans', '/admin/plans')),
    _f('builtin.admin.audit', '审计查询', '审计日志检索与导出',
       endpoints=('audit.', 'admin.audit_'), paths=('/api/audit', '/admin/audit')),
    _f('builtin.admin.oidc', 'OIDC 提供方管理', '外部 IdP 配置',
       endpoints=('oidc.',), paths=('/api/admin/oidc', '/oidc/')),

    # ---- oauth ----
    _f('builtin.oauth.idp', 'OAuth 授权服务器', '授权码 + PKCE、令牌与客户端管理',
       endpoints=('oauth.',), paths=('/oauth/', '/api/oauth')),
    _f('builtin.oauth.oidc_client', 'OIDC 客户端', '使用外部 IdP 登录',
       endpoints=('oidc.',), paths=('/login/oidc', '/oidc/login/')),

    # ---- social ----
    _f('builtin.social.posts', '动态', '发布、点赞、评论',
       endpoints=('social.post_', 'social.feed'), paths=('/api/posts', '/social')),
    _f('builtin.social.chat', '私信', '会话、消息、已读回执',
       endpoints=('social.chat_', 'social.message_'), paths=('/api/chat/', '/social/chat')),
    _f('builtin.social.friends', '好友', '添加、删除、黑名单',
       endpoints=('social.friend_',), paths=('/api/friends',)),
    _f('builtin.social.redpacket', '红包', '收发红包与过期退款',
       endpoints=('social.redpacket_',), paths=('/api/chat/redpacket', '/social/redpacket'),
       services=('routes.social:start_redpacket_expiry_loop',),
       stops=('routes.social:stop_redpacket_expiry_loop',)),

    # ---- notifications ----
    _f('builtin.notifications.inbox', '站内通知', '通知列表、未读数、已读',
       endpoints=('notif.',), paths=('/api/notifications',)),

    # ---- tasks ----
    _f('builtin.tasks.async', '异步任务', '/v1/tasks 提交、轮询、产物下载',
       endpoints=('async_tasks.',), paths=('/v1/tasks', '/api/async-tasks')),

    # ---- scheduler ----
    _f('builtin.scheduler.jobs', '定时任务', '任务调度器与 /api/tasks',
       endpoints=('scheduler.',), paths=('/api/tasks',),
       services=('scheduler:start_scheduler',), stops=('scheduler:stop_scheduler',)),

    # ---- ops ----
    _f('builtin.ops.backup', '数据库备份', '每日定时备份（仅 PostgreSQL）',
       services=('pg_backup:start_backup_loop',)),
    _f('builtin.ops.retention', '日志清理', '用量与审计日志保留期清理',
       services=('retention:start_retention_loop',)),
    _f('builtin.ops.selftest', '启动自检', '枚举 GET 路由冒烟探测并缓存结果'),

    # ---- cluster / cache / console ----
    _f('builtin.cluster.nodes', '集群节点', '节点发现与路由（需 CLUSTER_ENABLED）',
       endpoints=('cluster.',), paths=('/cluster/',)),
    _f('builtin.cache.internal', '缓存内部端点', '/internal/cache 缓存失效',
       endpoints=('cache_internal.',), paths=('/internal/cache',)),
    _f('builtin.console.exec', '运维命令台', '/api/console/* 一次性命令执行',
       endpoints=('console.',), paths=('/api/console', '/internal/console')),
    _f('builtin.debug_console.web', 'Debug Console 网页端', '浏览器终端（需双重开关）',
       endpoints=('debug_console.',), paths=('/debug-console', '/api/debug-console')),
    _f('builtin.plugins.host', '插件宿主', '加载并挂载 plugins/ 下的插件'),
)


# ---------------------------------------------------------------------------
# 注册表
# ---------------------------------------------------------------------------

_lock = threading.RLock()
_FEATURES: dict[str, FeatureSpec] = {f.path: f for f in _BUILTIN}

# 运行时开关（DB 持久化，优先级高于配置）
_runtime_on: set[str] = set()
_runtime_off: set[str] = set()
_state_loaded = False
_cache: frozenset[str] | None = None


def _invalidate() -> None:
    global _cache
    _cache = None


def reset_runtime_state() -> None:
    """清空进程内状态（测试 / 热重载用）。"""
    global _state_loaded
    with _lock:
        _runtime_on.clear()
        _runtime_off.clear()
        _state_loaded = False
    _invalidate()


def register_feature(spec: FeatureSpec, *, replace: bool = False) -> None:
    """注册一个功能（插件加载时调用）。同路径重复注册默认报错。"""
    if not spec.path or len(spec.path.split('.')) < 2:
        raise FeatureError(f'功能路径至少两段：{spec.path!r}')
    with _lock:
        if spec.path in _FEATURES and not replace:
            raise FeatureError(f'功能已存在：{spec.path}')
        _FEATURES[spec.path] = spec
    _invalidate()


def unregister_feature(path: str) -> bool:
    with _lock:
        existed = _FEATURES.pop(path, None) is not None
    _invalidate()
    return existed


def features_of_module(module: str) -> list[FeatureSpec]:
    """某模块下的全部功能（按路径排序）。"""
    prefix = module + '.'
    with _lock:
        return sorted((f for f in _FEATURES.values()
                       if f.path == module or f.path.startswith(prefix)),
                      key=lambda f: f.path)


# ---------------------------------------------------------------------------
# 批量模式匹配
# ---------------------------------------------------------------------------

_WILDCARD_RE = re.compile(r'^[A-Za-z0-9_\-]+$')


def validate_pattern(pattern: str) -> None:
    """校验一个选择表达式，非法（尤其 ``a.*.b``）直接抛 FeatureError。"""
    raw = str(pattern or '').strip()
    if not raw:
        return
    if raw.startswith('!'):
        raw = raw[1:]
    if not raw:
        raise FeatureError('空的排除表达式')
    parts = raw.split('.')
    for idx, part in enumerate(parts):
        if not part:
            raise FeatureError(f'路径含空段：{pattern!r}')
        if part in ('*', '**'):
            # 最后一段通配总是合法；中间的通配只允许 "*.*" / "*.*.*" 这种
            # 「连续的纯星号前缀 + 最后一段通配」，绝不允许 a.*.b。
            if idx == len(parts) - 1:
                continue
            if (part == '*' and idx == len(parts) - 2
                    and all(x == '*' for x in parts[:idx])):
                continue
            raise FeatureError(
                f'通配符只能出现在最后一段（或 *.* 这种连续前缀），不支持 {pattern!r}')
        elif '*' in part or '?' in part:
            raise FeatureError(f'不支持部分通配：{part!r}（只接受独立的 * 或 **）')
        elif not _WILDCARD_RE.match(part):
            raise FeatureError(f'路径段非法：{part!r}')


def _seg(p: str, t: str) -> bool:
    """中间段的匹配：``*`` 匹配任意一段（只允许连续星号前缀）。"""
    return p == '*' or p == t


def _matches(pattern: str, path: str) -> bool:
    """模式是否命中路径。``*`` 一层，``**`` 一层或多层。"""
    pp, tp = pattern.split('.'), path.split('.')
    last = pp[-1]
    head_len = len(pp) - 1
    if last == '**':
        if len(tp) < head_len:
            return False
        return all(_seg(pp[i], tp[i]) for i in range(head_len))
    if last == '*':
        if len(tp) != len(pp):
            return False
        return all(_seg(pp[i], tp[i]) for i in range(head_len))
    if len(tp) != len(pp):
        return False
    return all(_seg(pp[i], tp[i]) for i in range(len(pp)))


def _legacy_token(tok: str) -> str:
    """把旧版 ``ENABLED_MODULES=core,auth`` 的模块名翻译成功能路径批量模式。

    旧格式与新格式共存，不能让老部署一升级就「所有功能全关」——那是最坏的
    升级体验。带点号的 token 已经是新语法，原样保留。
    """
    tok = str(tok).strip()
    if not tok:
        return tok
    if tok.startswith('!'):
        return '!' + _legacy_token(tok[1:])
    if tok in ('*', 'all', 'ALL'):
        return '**'
    if '.' in tok:
        return tok
    try:
        from . import module_registry as _mods
        if tok in _mods.MODULES:
            return f'builtin.{tok}.**'
    except Exception:
        pass
    return tok


def _parse_selection() -> tuple[list[str], list[str]]:
    """从环境变量 / config.yaml 读选择表，返回 (正向, 反向)。"""
    from . import configs

    raw = None
    legacy = False
    for name in ('ENABLED_FEATURES', 'FEATURES_ENABLED'):
        val = os_getenv(name)
        if val is not None and str(val).strip():
            raw = val
            break
    if raw is None:
        node = getattr(configs, '_RAW', {}) or {}
        if isinstance(node, dict):
            for key in ('ENABLED_FEATURES', 'features'):
                val = node.get(key)
                if val in (None, ''):
                    continue
                if isinstance(val, dict):
                    val = val.get('enabled') or val.get('include')
                if val:
                    raw = val
                    break
    if raw is None:
        # 旧版模块级开关（若存在）需要翻译成功能路径
        val = os_getenv('ENABLED_MODULES')
        if val is not None and str(val).strip():
            raw, legacy = val, True
        else:
            node = getattr(configs, '_RAW', {}) or {}
            if isinstance(node, dict):
                val = node.get('ENABLED_MODULES') or node.get('MODULES_ENABLED')
                if val in (None, ''):
                    mods = node.get('modules')
                    if isinstance(mods, dict):
                        val = mods.get('enabled')
                    elif isinstance(mods, (list, tuple, str)):
                        val = mods
                if val:
                    raw, legacy = val, True

    # 域名级功能选择：显式配置时**替代**全局表达式（用于按域收窄攻击面），
    # 而不是叠加——叠加会让 \"!builtin.social.**\" 被全局 '**' 抵消。
    try:
        from . import domains as _domains
        domain_expr = _domains.features()
        if domain_expr:
            raw, legacy = domain_expr, False
    except Exception:
        pass

    if raw is None or raw == '':
        return ['**'], []                      # 默认全部启用
    if isinstance(raw, (list, tuple, set)):
        tokens = [str(x) for x in raw]
    else:
        text = str(raw).replace(';', ',').replace('\n', ',')
        tokens = [t.strip() for t in text.split(',') if t.strip()]
        # 同时兼容空格分隔（"* !builtin.social.*"）
        expanded: list[str] = []
        for token in tokens:
            expanded.extend(t for t in re.split(r'\s+', token) if t)
        tokens = expanded

    positive: list[str] = []
    negative: list[str] = []
    for tok in tokens:
        if legacy:
            tok = _legacy_token(tok)
        if tok.startswith('!'):
            negative.append(tok[1:])
        else:
            positive.append(tok)
    for pat in positive + negative:
        validate_pattern(pat)
    return (positive or ['**']), negative


def os_getenv(name: str):
    import os
    return os.environ.get(name)


# ---------------------------------------------------------------------------
# 解析与状态
# ---------------------------------------------------------------------------

def _db_state() -> tuple[set[str], set[str]]:
    try:
        from .ops_settings import get_blob
        blob = get_blob('feature_state', {}) or {}
    except Exception as e:
        logger.debug(f'feature_state 读取失败，退回配置默认：{e}')
        return set(), set()
    if not isinstance(blob, dict):
        return set(), set()
    with _lock:
        on = {str(x) for x in (blob.get('enabled') or []) if str(x) in _FEATURES}
        off = {str(x) for x in (blob.get('disabled') or []) if str(x) in _FEATURES}
    return on, off


def _load_state() -> None:
    global _state_loaded
    with _lock:
        if _state_loaded:
            return
        on, off = _db_state()
        _runtime_on.clear()
        _runtime_on.update(on)
        _runtime_off.clear()
        _runtime_off.update(off)
        _state_loaded = True


def _save_state() -> None:
    try:
        from .ops_settings import save_blob
    except Exception:
        logger.warning('feature_state 无法持久化：ops_settings 不可用')
        return
    with _lock:
        payload = {'enabled': sorted(_runtime_on), 'disabled': sorted(_runtime_off)}
    if not save_blob('feature_state', payload):
        logger.error('feature_state 持久化失败（内存态已生效，重启后回退）')


def enabled_features() -> frozenset[str]:
    """当前启用的功能路径集合（带缓存，门禁热路径用）。"""
    global _cache
    if _cache is not None:
        return _cache

    _load_state()
    positive, negative = _parse_selection()
    with _lock:
        all_paths = set(_FEATURES)

    enabled: set[str] = set()
    for pat in positive:
        enabled |= {p for p in all_paths if _matches(pat, p)}
    for pat in negative:
        enabled -= {p for p in all_paths if _matches(pat, p)}

    # 基础功能恒开；运行时开关只作用于非基础功能
    with _lock:
        base = {p for p, f in _FEATURES.items() if f.base}
        enabled |= base
        enabled |= (_runtime_on & all_paths) - base
        enabled -= _runtime_off - base
    _cache = frozenset(enabled)
    return _cache


def is_feature_enabled(path: str) -> bool:
    """功能是否启用。

    未注册的路径也要能判定：插件加载前会先问「`plugin.<id>.main` 能不能开」，
    而那时 feature 还没注册——如果直接返回 False，所有插件都永远加载不了。
    对未注册路径按当前选择表达式推算「加载后是否会启用」。
    """
    if path not in _FEATURES:
        _load_state()
        positive, negative = _parse_selection()
        allowed = any(_matches(pat, path) for pat in positive)
        denied = any(_matches(pat, path) for pat in negative)
        with _lock:
            forced_off = any(_matches(p, path) for p in _runtime_off)
            forced_on = any(_matches(p, path) for p in _runtime_on)
        return (allowed or forced_on) and not denied and not forced_off
    return path in enabled_features()


def enabled_modules() -> set[str]:
    """至少有一个功能启用的模块集合（空模块会被整体卸载）。"""
    active = enabled_features()
    with _lock:
        return {f.module for p, f in _FEATURES.items() if p in active}


def is_feature_base(path: str) -> bool:
    spec = _FEATURES.get(path)
    return bool(spec and spec.base)


def set_feature(path: str, on: bool, *, persist: bool = True,
                actor: str = '') -> tuple[bool, str]:
    """运行时启用/禁用单个功能。基础功能拒绝禁用。"""
    _load_state()          # 必须先从 DB 载入已有覆盖，否则下一次解析会把本次写入冲掉
    if path not in _FEATURES:
        # 允许「预先禁用一个还没加载的插件」：plugin.foo.** 这类路径在插件
        # 装上之前就要能生效，否则用户没法用开关阻止插件被加载。
        with _lock:
            if on:
                _runtime_off.discard(path)
                _runtime_on.add(path)
            else:
                _runtime_on.discard(path)
                _runtime_off.add(path)
        _invalidate()
        if persist:
            _save_state()
        return True, f'{path} 已{"启用" if on else "禁用"}（尚未注册，预置开关）'

    spec = _FEATURES[path]
    if not on and spec.base:
        return False, f'{path} 是基础功能，不允许禁用'

    # 依赖检查：启用时依赖必须已开；禁用时连带关掉依赖它的功能
    if on:
        for dep in spec.requires:
            if dep not in enabled_features():
                return False, f'{path} 依赖 {dep}，请先启用它'

    with _lock:
        if on:
            _runtime_off.discard(path)
            _runtime_on.add(path)
        else:
            _runtime_on.discard(path)
            _runtime_off.add(path)
            for other, fs in _FEATURES.items():
                if path in fs.requires and other not in _runtime_off:
                    _runtime_off.add(other)
    _invalidate()
    if persist:
        _save_state()
    logger.info(f'[features] {actor or "system"} 设置 {path} -> {on}')
    return True, f'{path} 已{"启用" if on else "禁用"}'


def set_pattern(pattern: str, on: bool, *, persist: bool = True,
                actor: str = '') -> tuple[int, list[str]]:
    """批量设置。返回 (受影响数量, 路径列表)。

    批量只作用于**已注册**的功能路径——写 ``plugin.foo.**`` 但插件没装，
    不会凭空创建功能。基础功能在禁用时自动跳过（不报错，只跳过）。
    """
    validate_pattern(pattern)
    with _lock:
        targets = sorted(p for p in _FEATURES if _matches(pattern, p))
    changed = []
    for path in targets:
        if not on and is_feature_base(path):
            continue
        ok, _msg = set_feature(path, on, persist=False, actor=actor)
        if ok:
            changed.append(path)
    # 模式本身也记下来：这样「尚未安装的插件」预先禁用后才能继续生效
    with _lock:
        if on:
            _runtime_off.discard(pattern)
            _runtime_on.add(pattern)
        else:
            _runtime_on.discard(pattern)
            _runtime_off.add(pattern)
    _invalidate()
    if persist and changed:
        _save_state()
    return len(changed), changed


def status() -> list[dict]:
    """全部功能的状态，供 API / CLI 使用。"""
    active = enabled_features()
    with _lock:
        specs = sorted(_FEATURES.values(), key=lambda f: f.path)
    return [{
        'path': f.path,
        'title': f.title,
        'detail': f.detail,
        'module': f.module,
        'domain': f.domain,
        'enabled': f.path in active,
        'base': f.base,
        'requires': list(f.requires),
        'plugin_id': f.plugin_id,
    } for f in specs]


def selection_report() -> dict:
    """当前选择表达式与派生结果（排障用）。"""
    positive, negative = _parse_selection()
    active = enabled_features()
    with _lock:
        modules = sorted(enabled_modules())
        empty_modules = sorted({f.module for f in _FEATURES.values()} - set(modules))
    return {
        'positive': positive,
        'negative': negative,
        'enabled': sorted(active),
        'disabled': sorted(set(_FEATURES) - active),
        'enabled_modules': modules,
        'unloaded_modules': empty_modules,
    }
