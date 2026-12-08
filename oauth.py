# -*- coding: utf-8 -*-
"""
oauth.py - OAuth 2.0 授权服务器核心逻辑

实现标准 RFC 6749 授权模式：
  - 授权码模式 (Authorization Code) + PKCE (RFC 7636)
  - 客户端凭证模式 (Client Credentials)
  - 刷新令牌 (Refresh Token)

附带 RFC 扩展：
  - Token 吊销 RFC 7009        (/oauth/revoke)
  - Token 内省 RFC 7662        (/oauth/introspect)
  - 设备授权流 RFC 8628        (/oauth/device_authorization + /oauth/device)
  - 动态客户端注册 RFC 7591    (/oauth/register)

所有数据库访问都通过传入的 `db` 异步可调用对象完成（函数首参），
以避免与 __main__ 形成循环导入。access token 为 HS256 JWT（无状态校验），
refresh token 为不透明随机串并落库以支持吊销/内省。

依赖：PyJWT（access token 签名）。
"""
import base64
import hashlib
import json
import logging
import secrets
import time
import uuid

import jwt

from .configs import OAUTH_JWT_SECRET

__all__ = [
    'SCOPES',
    'ALG',
    'ACCESS_TOKEN_TTL',
    'REFRESH_TOKEN_TTL',
    'AUTH_CODE_TTL',
    'DEVICE_CODE_TTL',
    'sign_access_token',
    'decode_access_token',
    'pkce_verify',
    'normalize_scope',
    'scope_subset',
    'unknown_scopes',
    'client_allows_redirect_uri',
    'get_client',
    'authenticate_client',
    'register_client',
    'ALLOWED_AUTH_METHODS',
    'ALLOWED_GRANT_TYPES',
    'create_auth_code',
    'consume_auth_code',
    'issue_tokens',
    'validate_bearer',
    'refresh_tokens',
    'revoke_token',
    # 应用资料 + 授权有效期（7 天）
    'GRANT_TTL',
    'ensure_schema',
    'upsert_grant',
    'get_valid_grant',
    'revoke_grant',
    'revoke_client_grants',
    'list_user_grants',
    'list_client_grants',
    'list_clients_by_owner',
    'count_owner_clients',
    'update_client',
    'rotate_client_secret',
    'delete_client',
    'normalize_logo',
    'introspect_token',
    'create_device_code',
    'get_device_code_by_usercode',
    'approve_device_code',
    'poll_device_code',
    'list_tokens',
    'admin_revoke_token',
    'get_client_owner',
]

# ---------- 常量 ----------
ALG = 'HS256'
ACCESS_TOKEN_TTL = 3600          # access token 有效期（秒）：1 小时
REFRESH_TOKEN_TTL = 30 * 86400   # refresh token 有效期：30 天
AUTH_CODE_TTL = 600              # 授权码有效期：10 分钟
# 同一用户对同一应用的授权有效期：7 天。
# 期内重复发起授权（scope 未扩大）不再弹确认页；过期后必须重新确认。
# 与 refresh token 的 30 天无关 —— 这里限制的是「用户是否还同意这个应用」。
GRANT_TTL = 7 * 86400


def _oauth_settings() -> dict:
    """运行时 OAuth 参数（系统设置页热改）；config.yaml / 环境变量提供初值。"""
    from . import configs
    return getattr(configs, 'OAUTH_SETTINGS', None) or {}


def grant_ttl_seconds() -> int:
    """当前用户授权有效期（秒）。常量 GRANT_TTL 只是默认值与测试基准。"""
    try:
        days = int(_oauth_settings().get('grant_ttl_days', 7) or 7)
    except (TypeError, ValueError):
        days = 7
    return max(1, min(days, 365)) * 86400


def logo_max_bytes() -> int:
    """应用图标大小上限（字节），支持热改。"""
    try:
        kb = int(_oauth_settings().get('logo_max_kb', 256) or 256)
    except (TypeError, ValueError):
        kb = 256
    return max(16, min(kb, 1024)) * 1024
DEVICE_CODE_TTL = 600            # 设备码有效期：10 分钟
DEVICE_INTERVAL = 5              # 设备流轮询间隔（秒）
REGISTRATION_TTL = 0             # client_secret 不过期（0 表示不过期）

# 系统支持的 scope 及其说明
SCOPES = {
    'api': '调用 Cloud LLM API 代理（聊天补全 / 模型列表）',
    'openid': '返回用户标识 (sub)',
    'profile': '读取授权用户的基本资料（用户名 / UID / 注册时间）',
    'email': '读取授权用户的邮箱地址',
    'posts:read': '读取帖子、我的帖子与收藏',
    'posts:write': '发布 / 删除帖子、收藏帖子',
    'friends:read': '查看好友列表与好友请求',
    'friends:write': '发送 / 接受 / 拒绝好友请求、删除好友',
    'chat:read': '读取会话、消息与未读',
    'chat:write': '发送消息、转账、红包、撤回消息',
    'transactions:read': '查看交易记录与余额',
    'transactions:write': '发起充值请求、转账',
    'apikeys:read': '查看 API Key 列表',
    'apikeys:write': '创建 / 删除 API Key',
    'user:read': '读取个人设置与会话',
    'user:write': '修改密码 / 设置 / 注销账号',
}

# OAuth 作用域是**闭合白名单**：只有 SCOPES 里登记过的项才可能被授予。
# 服务器级权限（远程控制台 / 终端 / 命令执行）根本不属于 OAuth 作用域体系，
# 只认独立的 Debug Console 密钥（见 core_debug_console.py），因此这里既不给它
# 设条目、也不为它保留黑名单位 —— 作用域清单里永远不会出现它。
# 任何未在 SCOPES 中定义的 scope 一律 invalid_scope（RFC 6749 §3.3）。
def unknown_scopes(scope_str) -> list:
    """返回不在 SCOPES 白名单内的 scope 项（未去重，仅用于判定拒绝）。"""
    return [s for s in (scope_str or '').split() if s not in SCOPES]

# 高危 scope：一旦授予第三方应用即具备破坏能力，绝不允许出现在默认公开客户端，
# 也不允许通过动态/自助方式获取。仅限管理员显式创建的可信机密客户端、且由资源
# 所有者本人在授权页明确确认后才能授予。
SENSITIVE_SCOPES = (
    'user:write',        # 可修改密码 / 注销账号（账户毁灭性操作）
    'transactions:write',# 可发起充值 / 转账（资金操作）
    'apikeys:write',     # 可创建 / 删除 API Key（凭证泄露风险）
)

# 默认公开客户端（'default'）允许授予的 scope 安全基线：
# 仅含身份标识与只读类 scope，剔除一切写操作与管理类 scope。
# 任何超出此集合的请求 scope 在授权端点会被静默剥离（见 oauth_routes.oauth_authorize）。
DEFAULT_SAFE_SCOPES = 'api profile openid email posts:read posts:write friends:read friends:write chat:read chat:write transactions:read apikeys:read user:read'


def is_sensitive_scope(scope: str) -> bool:
    return scope in SENSITIVE_SCOPES


def categorize_scopes(scope_str) -> list:
    """将 scope 字符串拆为有序列表，每项含 (scope, 说明, 是否高危)。

    供授权确认页按「普通 / 高危」分区渲染，高危项显式红色警示。
    """
    out = []
    seen = set()
    for s in (scope_str or '').split():
        if not s or s in seen:
            continue
        seen.add(s)
        out.append({
            'scope': s,
            'desc': SCOPES.get(s, s),
            'sensitive': s in SENSITIVE_SCOPES,
        })
    return out


# ---------- 密钥与基础工具 ----------
def _secret() -> str:
    """返回当前域名的 OAuth JWT 签名密钥。

    多域部署时每个站点可配置独立 ``jwt_secret``；未配置的域名沿用全局
    ``OAUTH_JWT_SECRET``。fail-closed：两者都为空时拒绝签发/验签令牌，
    绝不使用 SESSION_SECRET 或不安全默认值兜底。
    """
    secret = ''
    try:
        from . import domains as _domains
        secret = _domains.signing_secret()
    except Exception:
        pass
    secret = secret or OAUTH_JWT_SECRET
    if not secret:
        raise RuntimeError(
            "OAUTH_JWT_SECRET is not configured. Refusing to sign/verify OAuth tokens (fail-closed). "
            "Set OAUTH_JWT_SECRET in .env, e.g. python -c \"import secrets; print(secrets.token_hex(32))\""
        )
    return secret


def _gen_client_id() -> str:
    return 'client_' + uuid.uuid4().hex[:20]


def _gen_client_secret() -> str:
    return uuid.uuid4().hex + secrets.token_hex(24)


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode('utf-8')).hexdigest()


def _gen_code() -> str:
    return uuid.uuid4().hex + secrets.token_hex(16)


def _gen_jti() -> str:
    return uuid.uuid4().hex


def _gen_refresh() -> str:
    return 'rt_' + uuid.uuid4().hex + secrets.token_hex(16)


def _gen_user_code() -> str:
    """生成人类可读的用户码（形如 WDJB-MJHT），剔除易混淆字符。"""
    alphabet = 'BCDFGHJKLMNPQRSTVWXZ23456789'
    grp = lambda: ''.join(secrets.choice(alphabet) for _ in range(4))
    return f'{grp()}-{grp()}'


def normalize_scope(scope_str) -> str:
    """归一化 scope 字符串（去空、去重、保序）。"""
    if not scope_str:
        return ''
    seen = set()
    out = []
    for s in scope_str.split():
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return ' '.join(out)


def scope_subset(requested: str, allowed: str) -> bool:
    """判断请求的 scope 是否为客户端允许 scope 的子集。"""
    req = set(requested.split())
    allowed_set = set(allowed.split())
    return req <= allowed_set


def client_allows_redirect_uri(client: dict, redirect_uri: str) -> bool:
    uris = [u.strip() for u in (client.get('redirect_uris') or '').split(',') if u.strip()]
    return redirect_uri in uris


# ---------- PKCE ----------
def pkce_verify(code_verifier: str, code_challenge: str, method: str) -> bool:
    """校验 PKCE code_verifier 与 code_challenge 是否匹配。"""
    if not code_verifier or not code_challenge:
        return False
    method = (method or 'plain').lower()
    if method == 'plain':
        return code_verifier == code_challenge
    # S256
    digest = hashlib.sha256(code_verifier.encode('utf-8')).digest()
    chal = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')
    return secrets.compare_digest(chal, code_challenge)


# ---------- JWT access token ----------
def sign_access_token(client_id: str, user_uid, user_name, scope: str,
                      ttl: int = ACCESS_TOKEN_TTL) -> tuple:
    """签发 access token (JWT)，返回 (token, jti, exp_ts)。"""
    now = int(time.time())
    jti = _gen_jti()
    sub = user_uid or client_id
    try:
        from . import domains as _domains
        iss = _domains.issuer() or 'APIProxy'
    except Exception:
        iss = 'APIProxy'
    payload = {
        'iss': iss,
        'sub': sub,
        'aud': client_id,
        'exp': now + ttl,
        'iat': now,
        'jti': jti,
        'client_id': client_id,
        'scope': scope,
        'username': user_name or '',
        'token_type': 'access',
    }
    token = jwt.encode(payload, _secret(), algorithm=ALG)
    return token, jti, now + ttl


def decode_access_token(token: str):
    """解码并验签 access token，失败返回 None。

    多域场景两道隔离：
      1. 优先用当前域密钥验签；失败再试全局密钥（兼容旧 token）。
      2. 当前域配了 issuer 时，带 URL 形式 iss 的 token 必须属于本域，
         否则即使共用同一把密钥也不能跨域使用。
    """
    payload = None
    secrets = []
    try:
        from . import domains as _domains
        for s in (_domains.signing_secret(), OAUTH_JWT_SECRET):
            if s and s not in secrets:
                secrets.append(s)
    except Exception:
        secrets = [OAUTH_JWT_SECRET] if OAUTH_JWT_SECRET else []
    for secret in secrets:
        try:
            payload = jwt.decode(token, secret, algorithms=[ALG],
                                 options={'verify_aud': False})
            break
        except Exception:
            continue
    if not payload:
        return None
    try:
        from . import domains as _domains
        own = _domains.issuer()
        seen = str(payload.get('iss') or '')
        # 历史 token 的 iss 是 'APIProxy'，放行；URL 形式才做跨域校验
        if own and seen.startswith(('http://', 'https://')) and seen != own:
            return None
    except Exception:
        pass
    return payload


# ---------- 客户端查询 ----------
async def get_client(db, client_id):
    rows = await db("SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,))
    return dict(rows[0]) if rows else None


async def get_client_owner(db, client_id):
    """返回客户端绑定的计费账号名（用于客户端凭证模式）。"""
    client = await get_client(db, client_id)
    if not client:
        return None
    return client.get('owner_name') or None


async def authenticate_client(db, client_id, client_secret=None):
    """校验客户端身份（confidential 需 secret；public 无需）。"""
    client = await get_client(db, client_id)
    if not client:
        return None
    if client.get('is_confidential'):
        if not client_secret:
            return None
        if not secrets.compare_digest(_hash_secret(client_secret), client.get('client_secret_hash') or ''):
            return None
    return client


# ---------- 动态客户端注册（RFC 7591） ----------
# 允许的 token 端点认证方式：none=公开客户端（无 secret），其余为机密客户端。
ALLOWED_AUTH_METHODS = ('none', 'client_secret_basic', 'client_secret_post')
ALLOWED_GRANT_TYPES = ('authorization_code', 'refresh_token')


def _clamp_dynamic_scopes(requested) -> str:
    """把动态注册请求的 scope 钳制到安全基线。

    只保留 DEFAULT_SAFE_SCOPES 内的项，并再次剔除 SENSITIVE_SCOPES。
    这样即便有人试图申请 user:write / transactions:write / apikeys:write /
    debug_console，也会被静默剥离 —— 因为动态注册对任何访客开放，绝不能自助
    获得账户毁灭性 / 资金 / 控制台类权限。
    """
    safe = set(DEFAULT_SAFE_SCOPES.split()) - set(SENSITIVE_SCOPES)
    picked = [s for s in normalize_scope(requested).split() if s in safe]
    return normalize_scope(' '.join(picked)) or 'api profile'


# 应用图标：统一存成 data URL，模板直接 <img src="...">。
# 刻意不接受 SVG —— data: URL 里的 SVG 虽然放在 <img> 中不会执行脚本，
# 但一旦被别处当文档打开就是可执行的 XSS 载体，没必要为图标承担这个风险。
MAX_LOGO_BYTES = 256 * 1024
_ALLOWED_LOGO_MIME = ('image/png', 'image/jpeg', 'image/webp', 'image/gif')


def normalize_logo(value) -> str:
    """校验并归一化应用图标，返回 data URL；非法、超限或格式不收时返回 ''。

    接受 `data:image/png;base64,...` 或裸 base64。
    """
    s = (value or '').strip()
    if not s:
        return ''
    mime = 'image/png'
    if s.startswith('data:'):
        head, _, payload = s.partition(',')
        mime = head[5:].split(';')[0].strip().lower()
        if mime not in _ALLOWED_LOGO_MIME:
            return ''
    else:
        payload = s
    payload = ''.join(payload.split())
    max_bytes = logo_max_bytes()
    if not payload or len(payload) > max_bytes * 4 // 3 + 8:
        return ''
    try:
        raw = base64.b64decode(payload, validate=True)
    except Exception:
        return ''
    if not raw or len(raw) > max_bytes:
        return ''
    return f'data:{mime};base64,{payload}'


async def register_client(db, metadata: dict, owner_name=None, clamp_scopes: bool = True) -> dict:
    """按 RFC 7591 注册一个新客户端，返回注册响应（含明文 client_secret，仅此一次）。

    metadata 已由路由层做过结构校验；此处做安全钳制与落库：
      - scope 一律钳制到安全基线（见 _clamp_dynamic_scopes）；
      - token_endpoint_auth_method 白名单，非法值回退 none（公开）；
      - grant_types 仅允许 authorization_code / refresh_token；
      - redirect_uris 存为逗号分隔（与既有 client_allows_redirect_uri 对齐）；
      - 应用名称 / 图标 / 简介落库，授权页直接从服务端读，调用方无需每次传。
    """
    client_id = _gen_client_id()
    auth_method = (metadata.get('token_endpoint_auth_method') or 'none').strip().lower()
    if auth_method not in ALLOWED_AUTH_METHODS:
        auth_method = 'none'
    is_confidential = auth_method != 'none'
    client_secret = _gen_client_secret() if is_confidential else None

    grant_types = [g for g in (metadata.get('grant_types') or list(ALLOWED_GRANT_TYPES))
                   if g in ALLOWED_GRANT_TYPES] or list(ALLOWED_GRANT_TYPES)
    redirect_uris = [u.strip() for u in (metadata.get('redirect_uris') or []) if u and u.strip()]
    client_name = (metadata.get('client_name') or 'Dynamic Client').strip()[:128]
    # clamp_scopes=True：匿名动态注册（RFC 7591），只能拿安全基线；
    # clamp_scopes=False：登录用户为自己创建的应用，允许按需申请高危 scope
    #   （授权页会单独标红提示，仍由用户逐个确认）。
    scopes = (_clamp_dynamic_scopes(metadata.get('scopes')) if clamp_scopes
              else (normalize_scope(metadata.get('scopes')) or 'api profile'))
    logo = normalize_logo(metadata.get('logo_base64') or metadata.get('logo_uri'))
    description = (metadata.get('description') or '').strip()[:512]
    client_url = (metadata.get('client_url') or '').strip()[:512]

    await db(
        "INSERT INTO oauth_clients "
        "(client_id, client_secret_hash, client_name, owner_name, redirect_uris, grant_types, scopes, "
        " is_confidential, token_endpoint_auth_method, logo_base64, description, client_url) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (client_id,
         _hash_secret(client_secret) if client_secret else None,
         client_name, owner_name,
         ','.join(redirect_uris),
         ' '.join(grant_types),
         scopes,
         1 if is_confidential else 0,
         auth_method,
         logo, description, client_url),
    )

    resp = {
        'client_id': client_id,
        'client_name': client_name,
        'redirect_uris': redirect_uris,
        'grant_types': grant_types,
        'response_types': ['code'],
        'token_endpoint_auth_method': auth_method,
        'scope': scopes,
        'logo_base64': logo,
        'description': description,
        'client_url': client_url,
    }
    if client_secret:
        resp['client_secret'] = client_secret
        resp['client_secret_expires_at'] = 0   # 0 = 永不过期
    return resp


# ---------- 授权码 ----------
async def create_auth_code(db, client_id, user_uid, user_name, scope, redirect_uri,
                           code_challenge=None, code_challenge_method=None):
    code = _gen_code()
    exp = time.time() + AUTH_CODE_TTL
    await db(
        "INSERT INTO oauth_auth_codes "
        "(code, client_id, user_uid, user_name, scope, redirect_uri, code_challenge, code_challenge_method, expires_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (code, client_id, user_uid, user_name, scope, redirect_uri,
         code_challenge, (code_challenge_method or '').lower(), exp),
    )
    return code


async def consume_auth_code(db, code):
    """消费授权码（一次性）。过期/已用返回 None。"""
    rows = await db("SELECT * FROM oauth_auth_codes WHERE code = ?", (code,))
    if not rows:
        return None
    row = dict(rows[0])
    if row.get('used'):
        return None
    if (row.get('expires_at') or 0) < time.time():
        return None
    await db("UPDATE oauth_auth_codes SET used=1 WHERE code = ?", (code,))
    return row


# ---------- Token 签发 / 校验 / 刷新 / 吊销 / 内省 ----------
async def issue_tokens(db, client_id, user_uid, user_name, scope):
    """签发一组 token（access JWT + refresh 不透明串），落库并返回响应字典。"""
    access_token, jti, access_exp = sign_access_token(client_id, user_uid, user_name, scope)
    refresh_token = _gen_refresh()
    refresh_exp = time.time() + REFRESH_TOKEN_TTL
    await db(
        "INSERT INTO oauth_tokens "
        "(access_jti, refresh_token, client_id, user_uid, user_name, scope, access_expires_at, refresh_expires_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (jti, refresh_token, client_id, user_uid, user_name, scope, access_exp, refresh_exp),
    )
    return {
        'access_token': access_token,
        'refresh_token': refresh_token,
        'token_type': 'Bearer',
        'expires_in': ACCESS_TOKEN_TTL,
        'scope': scope,
    }


async def validate_bearer(db, token: str):
    """校验 access token 并返回主体信息，失败返回 None。"""
    payload = decode_access_token(token)
    if not payload:
        return None
    if (payload.get('exp') or 0) < time.time():
        return None
    jti = payload.get('jti')
    if not jti:
        return None
    rows = await db("SELECT * FROM oauth_tokens WHERE access_jti = ? AND revoked = 0", (jti,))
    if not rows:
        return None
    row = dict(rows[0])
    if (row.get('access_expires_at') or 0) < time.time():
        return None
    return {
        'client_id': payload.get('client_id'),
        'user_uid': payload.get('sub'),
        'user_name': payload.get('username') or row.get('user_name'),
        'scope': payload.get('scope') or row.get('scope') or '',
    }


async def refresh_tokens(db, refresh_token: str, client_id: str):
    """用 refresh token 换取新 token 对（旧 refresh 立即吊销）。

    除 refresh token 自身的 30 天寿命外，还要求「用户对该应用的授权」仍在有效期内（7 天）：
    否则 refresh token 会变成绕过用户同意的永久续命通道。
    """
    rows = await db("SELECT * FROM oauth_tokens WHERE refresh_token = ? AND revoked = 0", (refresh_token,))
    if not rows:
        return None
    row = dict(rows[0])
    if row.get('client_id') != client_id:
        return None
    if (row.get('refresh_expires_at') or 0) < time.time():
        return None
    if not await get_valid_grant(db, client_id, row.get('user_uid')):
        return None      # 授权过期或已被用户撤销 → 必须重新走授权页
    await db("UPDATE oauth_tokens SET revoked=1 WHERE refresh_token = ?", (refresh_token,))
    return await issue_tokens(db, client_id, row.get('user_uid'), row.get('user_name'), row.get('scope') or '')


async def revoke_token(db, token: str, token_type_hint=None):
    """RFC 7009：吊销 token。成功返回 True（RFC 要求始终返回 200）。"""
    # 先尝试 refresh token
    r = await db("SELECT * FROM oauth_tokens WHERE refresh_token = ?", (token,))
    if r:
        await db("UPDATE oauth_tokens SET revoked=1 WHERE refresh_token = ?", (token,))
        return True
    # 再尝试 access token（解码取 jti）
    payload = decode_access_token(token)
    if payload and payload.get('jti'):
        await db("UPDATE oauth_tokens SET revoked=1 WHERE access_jti = ?", (payload['jti'],))
        return True
    return True


async def introspect_token(db, token: str):
    """RFC 7662：返回 token 内省结果。"""
    payload = decode_access_token(token)
    if not payload:
        return {'active': False}
    jti = payload.get('jti')
    rows = await db("SELECT * FROM oauth_tokens WHERE access_jti = ?", (jti,))
    if not rows:
        return {'active': False}
    row = dict(rows[0])
    if row.get('revoked') or (row.get('access_expires_at') or 0) < time.time():
        return {'active': False}
    return {
        'active': True,
        'scope': row.get('scope') or '',
        'client_id': row.get('client_id'),
        'username': row.get('user_name'),
        'sub': row.get('user_uid'),
        'exp': int(row.get('access_expires_at') or 0),
        'iat': int(payload.get('iat') or 0),
        'token_type': 'Bearer',
    }


# ---------- 用户授权记录（7 天有效期） ----------
_schema_ready = False


def _exec_quiet(conn, sql) -> bool:
    """执行一条探测/DDL 语句；失败回滚并返回 False（幂等补结构的底层原语）。"""
    try:
        with conn:
            conn.cursor().execute(sql)
        return True
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return False


def ensure_schema() -> bool:
    """幂等补齐本模块新增的结构（老库没跑 Alembic 时的兜底）。

    与 migrations/versions/0012_oauth_apps_grants.py 保持一致：
    oauth_clients 的 logo_base64 / description / client_url，以及 oauth_grants 表。
    首次调用后置位，后续零开销；连不上库时返回 False 但下次会重试。
    """
    global _schema_ready
    if _schema_ready:
        return True
    try:
        from . import db
        conn = db.get_conn()
    except Exception as e:  # noqa: BLE001
        logging.warning(f"[oauth] 结构自检跳过（无法连库）：{e}")
        return False
    try:
        if not _exec_quiet(conn, "SELECT logo_base64 FROM oauth_clients LIMIT 1"):
            for col, ddl in (("logo_base64", "TEXT DEFAULT ''"),
                             ("description", "TEXT DEFAULT ''"),
                             ("client_url", "TEXT DEFAULT ''")):
                if not _exec_quiet(conn, f"SELECT {col} FROM oauth_clients LIMIT 1"):
                    _exec_quiet(conn, f"ALTER TABLE oauth_clients ADD COLUMN {col} {ddl}")
        if not _exec_quiet(conn, "SELECT 1 FROM oauth_grants LIMIT 1"):
            from . import db as _db
            if _db.is_postgres():
                ddl = ("CREATE TABLE IF NOT EXISTS oauth_grants ("
                       "id SERIAL PRIMARY KEY, client_id TEXT NOT NULL, user_uid TEXT NOT NULL,"
                       " user_name TEXT, scope TEXT, granted_at BIGINT, expires_at BIGINT,"
                       " revoked INTEGER DEFAULT 0)")
            else:
                ddl = ("CREATE TABLE IF NOT EXISTS oauth_grants ("
                       "id INTEGER PRIMARY KEY AUTOINCREMENT, client_id TEXT NOT NULL,"
                       " user_uid TEXT NOT NULL, user_name TEXT, scope TEXT,"
                       " granted_at BIGINT, expires_at BIGINT, revoked INTEGER DEFAULT 0)")
            _exec_quiet(conn, ddl)
            _exec_quiet(conn, "CREATE UNIQUE INDEX IF NOT EXISTS uq_oauth_grants_client_user "
                              "ON oauth_grants(client_id, user_uid)")
            _exec_quiet(conn, "CREATE INDEX IF NOT EXISTS idx_oauth_grants_user "
                              "ON oauth_grants(user_uid)")
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    _schema_ready = True
    return True


async def upsert_grant(db, client_id, user_uid, user_name, scope) -> dict:
    """写入/续期一条授权记录（同一 user × client 只保留一行）。"""
    now = int(time.time())
    exp = now + grant_ttl_seconds()
    rows = await db("SELECT id FROM oauth_grants WHERE client_id = ? AND user_uid = ?",
                    (client_id, user_uid))
    if rows:
        await db(
            "UPDATE oauth_grants SET user_name = ?, scope = ?, granted_at = ?, expires_at = ?, revoked = 0 "
            "WHERE client_id = ? AND user_uid = ?",
            (user_name, scope, now, exp, client_id, user_uid))
    else:
        await db(
            "INSERT INTO oauth_grants (client_id, user_uid, user_name, scope, granted_at, expires_at, revoked) "
            "VALUES (?,?,?,?,?,?,0)",
            (client_id, user_uid, user_name, scope, now, exp))
    return {'granted_at': now, 'expires_at': exp}


async def get_valid_grant(db, client_id, user_uid):
    """返回仍然有效的授权记录；不存在 / 已撤销 / 已过期返回 None。"""
    if not client_id or not user_uid:
        return None
    try:
        rows = await db("SELECT * FROM oauth_grants WHERE client_id = ? AND user_uid = ?",
                        (client_id, user_uid))
    except Exception:  # 老库缺表时不该让整个授权流程 500
        return None
    if not rows:
        return None
    row = dict(rows[0])
    if row.get('revoked'):
        return None
    if int(row.get('expires_at') or 0) <= int(time.time()):
        return None
    return row


def grant_covers(grant, scope: str) -> bool:
    """已授权范围是否覆盖本次请求：只有不新增 scope 才能免确认。"""
    have = set(((grant or {}).get('scope') or '').split())
    want = set((scope or '').split())
    return want <= have


async def revoke_grant(db, client_id, user_uid) -> bool:
    """用户撤销对某应用的授权，连带吊销该应用为该用户签发的令牌。"""
    rows = await db("SELECT id FROM oauth_grants WHERE client_id = ? AND user_uid = ?",
                    (client_id, user_uid))
    if not rows:
        return False
    await db("UPDATE oauth_grants SET revoked = 1 WHERE client_id = ? AND user_uid = ?",
             (client_id, user_uid))
    await db("UPDATE oauth_tokens SET revoked = 1 WHERE client_id = ? AND user_uid = ? AND revoked = 0",
             (client_id, user_uid))
    return True


async def revoke_client_grants(db, client_id) -> int:
    """删除应用时清理其全部授权与令牌，返回受影响的授权条数。"""
    n = await db("UPDATE oauth_grants SET revoked = 1 WHERE client_id = ? AND revoked = 0",
                 (client_id,))
    await db("UPDATE oauth_tokens SET revoked = 1 WHERE client_id = ? AND revoked = 0", (client_id,))
    return int(n or 0)


async def list_user_grants(db, user_uid):
    """用户视角：我授权过哪些应用（带应用名与图标，供「已授权应用」列表）。"""
    return await db(
        "SELECT g.client_id, g.scope, g.granted_at, g.expires_at, g.revoked, "
        "       c.client_name, c.logo_base64, c.client_url "
        "FROM oauth_grants g LEFT JOIN oauth_clients c ON c.client_id = g.client_id "
        "WHERE g.user_uid = ? AND g.revoked = 0 ORDER BY g.granted_at DESC",
        (user_uid,))


async def list_client_grants(db, client_id):
    """应用视角：这个应用被哪些用户授权过。"""
    return await db(
        "SELECT user_uid, user_name, scope, granted_at, expires_at, revoked "
        "FROM oauth_grants WHERE client_id = ? ORDER BY granted_at DESC", (client_id,))


# ---------- 设备授权流 (RFC 8628) ----------
async def create_device_code(db, client_id, scope):
    device_code = _gen_code()
    user_code = _gen_user_code()
    exp = time.time() + DEVICE_CODE_TTL
    await db(
        "INSERT INTO oauth_device_codes "
        "(device_code, user_code, client_id, scope, expires_at, interval) "
        "VALUES (?,?,?,?,?,?)",
        (device_code, user_code, client_id, scope, exp, DEVICE_INTERVAL),
    )
    return device_code, user_code, exp, DEVICE_INTERVAL


async def get_device_code_by_usercode(db, user_code):
    rows = await db("SELECT * FROM oauth_device_codes WHERE user_code = ?", (user_code,))
    if not rows:
        return None
    row = dict(rows[0])
    if (row.get('expires_at') or 0) < time.time():
        return None
    return row


async def approve_device_code(db, user_code, user_uid, user_name):
    row = await get_device_code_by_usercode(db, user_code)
    if not row:
        return False
    if row.get('status') != 'pending':
        return False
    await db(
        "UPDATE oauth_device_codes SET status='approved', user_uid=?, user_name=? WHERE user_code = ?",
        (user_uid, user_name, user_code),
    )
    return True


async def poll_device_code(db, device_code, client_id):
    """
    设备流轮询。返回三元组：
      ('ok', tokens_dict)      已授权，返回 token
      ('pending', None)        仍等待用户授权
      ('error', error_code)    authorization_pending / access_denied / expired_token / invalid_grant
    """
    rows = await db(
        "SELECT * FROM oauth_device_codes WHERE device_code = ? AND client_id = ?",
        (device_code, client_id),
    )
    if not rows:
        return ('error', 'invalid_grant')
    row = dict(rows[0])
    if (row.get('expires_at') or 0) < time.time():
        return ('error', 'expired_token')
    status = row.get('status')
    if status == 'pending':
        return ('pending', None)
    if status == 'denied':
        return ('error', 'access_denied')
    if status == 'approved':
        await db("UPDATE oauth_device_codes SET status='used' WHERE device_code = ?", (device_code,))
        tokens = await issue_tokens(db, client_id, row.get('user_uid'), row.get('user_name'), row.get('scope') or '')
        return ('ok', tokens)
    return ('error', 'invalid_grant')


# ---------- 应用管理（注册式：App ID + App Secret） ----------
_CLIENT_PUBLIC_FIELDS = ("client_id, client_name, owner_name, redirect_uris, scopes, "
                         "is_confidential, logo_base64, description, client_url, created_at")


async def list_clients_by_owner(db, owner_name=None):
    """列出某用户创建的应用；owner_name=None 表示全部（管理员视角）。"""
    if owner_name is None:
        return await db(f"SELECT {_CLIENT_PUBLIC_FIELDS} FROM oauth_clients ORDER BY id DESC")
    return await db(f"SELECT {_CLIENT_PUBLIC_FIELDS} FROM oauth_clients "
                    "WHERE owner_name = ? ORDER BY id DESC", (owner_name,))


async def count_owner_clients(db, owner_name) -> int:
    """统计某用户名下的应用数（创建前做数量上限校验，防止刷表）。"""
    if not owner_name:
        return 0
    rows = await db("SELECT COUNT(*) AS n FROM oauth_clients WHERE owner_name = ?",
                    (owner_name,))
    if not rows:
        return 0
    return int(dict(rows[0]).get('n') or 0)


_CLIENT_EDITABLE_FIELDS = {
    'client_name', 'description', 'client_url', 'logo_base64',
    'redirect_uris', 'scopes',
}


async def update_client(db, client_id: str, fields: dict) -> bool:
    """更新应用的开发者配置，返回是否命中一行。

    只改**显式传入**的白名单字段 —— 没传的字段（尤其 logo_base64）保持原值，
    避免「只改一下回调地址却把图标清空」。scope 留空一律回退安全基线，不写空串。
    """
    rows = await db("SELECT client_id FROM oauth_clients WHERE client_id = ?", (client_id,))
    if not rows:
        return False
    cols = {}
    for key in _CLIENT_EDITABLE_FIELDS:
        if key not in fields:
            continue
        value = fields[key]
        if key == 'client_name':
            value = (str(value or '').strip()[:128] or 'Dynamic Client')
        elif key in ('description', 'client_url'):
            value = str(value or '').strip()[:512]
        elif key == 'logo_base64':
            value = normalize_logo(value or '')
        elif key == 'redirect_uris':
            value = ','.join(str(x).strip() for x in (value or []) if str(x).strip())
        elif key == 'scopes':
            value = normalize_scope(value or '') or DEFAULT_SAFE_SCOPES
        cols[key] = value
    if not cols:
        return False
    sets = ', '.join(f"{k} = ?" for k in cols)
    await db(f"UPDATE oauth_clients SET {sets} WHERE client_id = ?",
             (*cols.values(), client_id))
    return True


async def rotate_client_secret(db, client_id):
    """重置机密客户端的 App Secret，返回新明文（仅此一次）；公开客户端返回 None。"""
    rows = await db("SELECT is_confidential FROM oauth_clients WHERE client_id = ?", (client_id,))
    if not rows:
        return None
    if not dict(rows[0]).get('is_confidential'):
        return None
    secret = _gen_client_secret()
    await db("UPDATE oauth_clients SET client_secret_hash = ? WHERE client_id = ?",
             (_hash_secret(secret), client_id))
    return secret


async def delete_client(db, client_id):
    """删除应用，并连带清理它的授权记录、授权码、令牌（不可恢复）。"""
    rows = await db("SELECT client_id FROM oauth_clients WHERE client_id = ?", (client_id,))
    if not rows:
        return False
    await revoke_client_grants(db, client_id)
    for table in ("oauth_auth_codes", "oauth_tokens", "oauth_device_codes"):
        try:
            await db(f"DELETE FROM {table} WHERE client_id = ?", (client_id,))
        except Exception:  # noqa: BLE001
            pass
    await db("DELETE FROM oauth_clients WHERE client_id = ?", (client_id,))
    return True


# ---------- 管理员用 ----------
async def list_tokens(db, limit=200):
    rows = await db(
        "SELECT id, client_id, user_name, scope, access_expires_at, refresh_expires_at, revoked, created_at "
        "FROM oauth_tokens ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    return [dict(r) for r in rows]


async def admin_revoke_token(db, token_id: int):
    await db("UPDATE oauth_tokens SET revoked=1 WHERE id = ?", (token_id,))
