"""OAuth 2.0 路由"""
from quart import Blueprint, request, session, jsonify, Response, render_template, redirect, url_for
from ..app import app
from ..core import *
from .. import social, oauth, upstreams, pricing
from .. import hooks as _hooks
from .. import announcements as _ann
from ..apikey import APIKey, hash_password, verify_password, generate_uid, _get_user_by_name, _verify_user_password
from ..configs import BASEURL, APIKEY, DEBUG_CONSOLE_ENABLED, DEBUG_CONSOLE_SECRET, SSL_ENABLED, SESSION_SECRET, OAUTH_JWT_SECRET, SMTP_CONFIGURED
from .. import configs
from ..constants import CHAR_PRICE_LOOKUP, UNEXCEPT_CHAR, MONEY_PER_MILLION_TOKENS, UNEXCEPT_MODEL, MAX_OVERDRAFT
from ..cloudflare import get_client_ip as _cf_get_client_ip
from .. import waf as _waf
# OAUTH_API_RESOURCES 里的处理器需要在本模块 globals 中可见（末尾按名字分发）。
# 早期只写了 `from ..core import *`，而 core.__all__ 并不导出这些业务函数，
# 于是 globals()[handler_name] 直接 KeyError → 统一 500。此处显式引入。
from .user import (delete_apikey, list_apikeys, create_apikey,
                   get_user_settings, update_user_settings)
from .recharge import my_transactions, recharge_request
from .social import (list_posts, create_post, list_friends, send_friend_request,
                     list_conversations, send_message)

oauth_bp = Blueprint('oauth', __name__)


def _request_host() -> str:
    """当前请求对外的主机名（兼容反代 / 隧道）。"""
    host = (request.headers.get('X-Forwarded-Host')
            or request.headers.get('Host')
            or '')
    return host.split(',')[0].strip().split(':')[0].lower()


def _is_same_origin(uri: str) -> bool:
    """redirect_uri 是否指向本站（主机名相同）。"""
    try:
        from urllib.parse import urlparse as _urlparse
        host = (_urlparse(uri).hostname or '').lower()
    except Exception:  # noqa: BLE001
        return False
    own = _request_host()
    return bool(own) and host == own


def _is_loopback_uri(uri: str) -> bool:
    """redirect_uri 是否指向本机（localhost / 127.0.0.1 / ::1）。

    本地开发与原生应用（RFC 8252）都用回环回调：授权码只会被发起方自己的机器收到，
    不构成对第三方的攻击面，因此内置应用允许它；公网域名仍然必须走注册。
    """
    try:
        from urllib.parse import urlparse as _urlparse
        host = (_urlparse(uri).hostname or '').lower()
    except Exception:  # noqa: BLE001
        return False
    return host in ('localhost', '127.0.0.1', '::1')


def _max_apps_per_user() -> int:
    """单个用户可创建的应用数上限（系统设置页可热改）。"""
    cfg = getattr(configs, 'OAUTH_SETTINGS', None) or {}
    try:
        return max(1, min(int(cfg.get('max_apps_per_user', 20) or 20), 200))
    except (TypeError, ValueError):
        return 20


async def _app_quota_exceeded(owner: str) -> bool:
    return await oauth.count_owner_clients(async_db_query, owner) >= _max_apps_per_user()


def _validate_redirect_uris(raw) -> tuple[list, str]:
    """规整回调地址白名单，返回 (列表, 错误说明)。

    允许为空：创建应用时不强制填回调，创建后再到「配置」里补，避免把
    运行时的授权参数固化进注册表单。创建/编辑两个入口共用这一份校验。
    """
    if raw is None:
        raw = []                      # 创建时不传 = 白名单为空，之后到「配置」里补
    if isinstance(raw, str):
        raw = [x.strip() for x in raw.replace('\n', ',').split(',')]
    if not isinstance(raw, (list, tuple)):
        return [], '回调地址格式不正确'
    uris = []
    for u in raw:
        u = str(u or '').strip()
        if not u:
            continue
        if not (u.startswith('https://') or u.startswith('http://localhost')
                or u.startswith('http://127.0.0.1')):
            return [], ('回调地址必须是 https://（或 http://localhost、'
                        f'http://127.0.0.1）：{u}')
        if u not in uris:
            uris.append(u)
    return uris, ''


@oauth_bp.before_request
async def _oauth_rate_limit():
    """OAuth 写端点统一限流（机到机调用，按 IP 计数）。

    /oauth/* 全部是 POST 的 token / revoke / introspect / device_authorization /
    register，凭据校验前就要查 clients 表并做 JWT 验签，此前一点限流都没有，
    扫描器可以直接把 PG 连接池打满，进而让其它接口连带 500。
    /api/oauth（Bearer 业务命名空间）不在此限：那是正常业务调用，限流交给各业务端点。
    """
    if request.method in EXEMPT_CSRF_METHODS:
        return
    if request.path == '/api/oauth' or request.path.startswith('/api/oauth/'):
        return
    allowed, _remaining = _check_rate_limit('oauth')
    if not allowed:
        return jsonify({'error': 'too_many_requests',
                        'error_description': 'OAuth 请求过于频繁，请稍后再试'}), 429

@oauth_bp.route('/oauth/authorize', methods=['GET', 'POST'])
async def oauth_authorize():
    """授权端点：采用授权码 + PKCE（与 GitHub 公共客户端一致）。
    - client_id=default（或不传）走内置公开客户端：redirect_uri 可为任意 http(s) 绝对地址（支持第三方回调）、必须带 code_challenge（强制 PKCE）。
    - 已注册 client_id 走标准授权码流程。
    登录并确认授权后，重定向到 redirect_uri?code=...&state=...，由前端用 code_verifier 调 /oauth/token 换 token。
    """
    if request.method == 'GET':
        client_id = request.args.get('client_id', '')
        redirect_uri = request.args.get('redirect_uri', '')
        response_type = request.args.get('response_type', '')
        scope = request.args.get('scope', '')
        state = request.args.get('state', '')
        code_challenge = request.args.get('code_challenge', '')
        code_challenge_method = request.args.get('code_challenge_method', '')
        username = password = decision = ''
    else:
        form = await request.form
        client_id = form.get('client_id', '')
        redirect_uri = form.get('redirect_uri', '')
        response_type = form.get('response_type', '')
        scope = form.get('scope', '')
        state = form.get('state', '')
        code_challenge = form.get('code_challenge', '')
        code_challenge_method = form.get('code_challenge_method', '')
        decision = form.get('decision', '')
        username = form.get('username', '')
        password = form.get('password', '')

    client_id = (client_id or '').strip()
    redirect_uri = (redirect_uri or '').strip()
    # 无客户端语义：空 client_id 视为使用内置公开客户端 'default'
    if not client_id:
        client_id = 'default'
    is_default = (client_id == 'default')

    if is_default:
        # 内置应用（本站演示 / 同源回调用）：仍需 PKCE。redirect_uri 只允许**本站同源**
        # 地址 —— 第三方应用必须先在「我的应用」注册拿到 App ID / App Secret 并登记
        # 自己的回调白名单，不能再借 default 把授权码送到任意域名。
        client = await oauth.get_client(async_db_query, 'default')
        if not client:
            return jsonify({'error': 'server_error', 'error_description': '内置默认客户端未初始化'}), 500
        if not redirect_uri:
            return jsonify({'error': 'invalid_request', 'error_description': 'redirect_uri is required'}), 400
        if not _is_absolute_http_uri(redirect_uri):
            return jsonify({'error': 'invalid_redirect_uri', 'error_description': 'redirect_uri must be an absolute http(s) URL'}), 400
        if not (_is_same_origin(redirect_uri) or _is_loopback_uri(redirect_uri)):
            return jsonify({'error': 'invalid_redirect_uri',
                            'error_description': '内置客户端只接受本站同源或本机回环回调；'
                                                 '第三方应用请先在「我的应用」注册 App ID / App Secret'}), 400
        if not code_challenge:
            return jsonify({'error': 'invalid_request', 'error_description': 'code_challenge is required (PKCE mandatory)'}), 400
        if response_type and response_type != 'code':
            return _oauth_redirect_error(redirect_uri, 'unsupported_response_type', state)
        scope = oauth.normalize_scope(scope) or 'api'
        # 收紧：默认公开客户端只授予安全基线 scope，剥离任何高危写权限
        # （user:write / transactions:write / apikeys:write），避免第三方应用一键索取账户毁灭性权限。
        _req_scopes = set(scope.split())
        _blocked = set(oauth.SENSITIVE_SCOPES)
        _unsafe = _req_scopes & _blocked
        if _unsafe:
            _safe = _req_scopes - _blocked
            scope = oauth.normalize_scope(' '.join(sorted(_safe))) or 'api'
    else:
        client = await oauth.get_client(async_db_query, client_id)
        if not client:
            return jsonify({'error': 'invalid_client', 'error_description': 'unknown client_id'}), 400
        if not oauth.client_allows_redirect_uri(client, redirect_uri):
            _hint = ('该应用还没有登记回调地址，请到「我的应用」→ 配置里添加后重试'
                     if not (client.get('redirect_uris') or '').strip()
                     else '回调地址不在该应用的白名单中，请到「我的应用」→ 配置里核对')
            return jsonify({'error': 'invalid_redirect_uri',
                            'error_description': _hint}), 400
        if response_type and response_type != 'code':
            return _oauth_redirect_error(redirect_uri, 'unsupported_response_type', state)
        scope = oauth.normalize_scope(scope) or (client.get('scopes') or 'api')
        if not oauth.scope_subset(scope, client.get('scopes') or ''):
            return _oauth_redirect_error(redirect_uri, 'invalid_scope', state)

    # 作用域白名单：只认 oauth.SCOPES 里登记过的项。服务器级权限（远程控制台 /
    # 终端 / 命令执行）不在该目录内，因此不论默认公开客户端还是管理员手工建的
    # 机密客户端、其 scopes 列里写了什么，都无法把它带进授权流程 —— 直接 invalid_scope。
    if oauth.unknown_scopes(scope):
        return _oauth_redirect_error(redirect_uri, 'invalid_scope', state)

    # 尚未登录：展示登录表单
    if 'user' not in session:
        if request.method == 'POST' and username and password:
            users = await async_db_query("SELECT * FROM users WHERE user_name = ?", (username,))
            if users and verify_password(password, users[0]['user_password']):
                session['user'] = username
                # 登录成功，落到下方授权确认环节
            else:
                return await render_template('oauth_login.html', error='用户名或密码错误',
                                             client=client,
                                             client_id=client_id, redirect_uri=redirect_uri,
                                             response_type=response_type, scope=scope, state=state,
                                             code_challenge=code_challenge, code_challenge_method=code_challenge_method)
        else:
            return await render_template('oauth_login.html', error='',
                                         client=client,
                                         client_id=client_id, redirect_uri=redirect_uri, response_type=response_type,
                                         scope=scope, state=state, code_challenge=code_challenge,
                                         code_challenge_method=code_challenge_method)
        # 登录成功，继续向下进入授权确认

    # 已登录（或刚登录成功）：先确定身份
    urows = await async_db_query("SELECT uid, user_name FROM users WHERE user_name = ?", (session['user'],))
    uid = urows[0]['uid'] if urows else ''

    # 授权有效期 7 天：期内、且本次没有新增权限 → 不再打扰用户，直接发授权码。
    # 只在 GET 进入时生效（POST 是用户在确认页上的明确选择，必须尊重）。
    if request.method == 'GET' and uid:
        _grant = await oauth.get_valid_grant(async_db_query, client_id, uid)
        if _grant and oauth.grant_covers(_grant, scope):
            code = await oauth.create_auth_code(async_db_query, client_id, uid, session['user'], scope,
                                                redirect_uri, code_challenge, code_challenge_method)
            sep = '&' if '?' in redirect_uri else '?'
            return redirect(f"{redirect_uri}{sep}code={code}&state={state}")

    # 展示授权确认页，确认后才发授权码
    _scopes_categorized = oauth.categorize_scopes(scope)
    if request.method == 'POST' and decision:
        if decision == 'allow':
            try:
                if uid:
                    await oauth.upsert_grant(async_db_query, client_id, uid, session['user'], scope)
            except Exception as e:  # noqa: BLE001
                # 授权记录写不进去不该阻断本次授权（只是下次还得再确认一次）
                logging.warning(f"[oauth] 写入授权记录失败：{e}")
            code = await oauth.create_auth_code(async_db_query, client_id, uid, session['user'], scope,
                                                redirect_uri, code_challenge, code_challenge_method)
            sep = '&' if '?' in redirect_uri else '?'
            return redirect(f"{redirect_uri}{sep}code={code}&state={state}")
        return _oauth_redirect_error(redirect_uri, 'access_denied', state)

    return await render_template('oauth_consent.html', client=client, scope=scope,
                                 scopes_categorized=_scopes_categorized, state=state,
                                 client_id=client_id, redirect_uri=redirect_uri, response_type=response_type,
                                 code_challenge=code_challenge, code_challenge_method=code_challenge_method,
                                 user_name=session['user'])



@oauth_bp.route('/oauth/token', methods=['POST'])
async def oauth_token():
    """Token 端点：授权码 + PKCE / 刷新令牌 / 客户端凭证。"""
    form = await request.form
    grant_type = form.get('grant_type', '')
    client_id = form.get('client_id', '')
    client_secret = form.get('client_secret', '')

    auth_header = request.headers.get('Authorization', '')
    if auth_header.startswith('Basic '):
        import base64
        try:
            decoded = base64.b64decode(auth_header[6:]).decode('utf-8')
            cid, csec = decoded.split(':', 1)
            client_id = client_id or cid
            client_secret = client_secret or csec
        except Exception:
            pass

    if grant_type not in ('authorization_code', 'refresh_token', 'client_credentials'):
        return jsonify({'error': 'unsupported_grant_type'}), 400

    client = await oauth.authenticate_client(async_db_query, client_id, client_secret)
    if not client:
        return jsonify({'error': 'invalid_client'}), 401

    if grant_type == 'authorization_code':
        code = form.get('code', '')
        redirect_uri = form.get('redirect_uri', '')
        code_verifier = form.get('code_verifier', '')
        row = await oauth.consume_auth_code(async_db_query, code)
        if not row:
            return jsonify({'error': 'invalid_grant', 'error_description': 'authorization code invalid or expired'}), 400
        if row['client_id'] != client_id:
            return jsonify({'error': 'invalid_grant'}), 400
        if redirect_uri and row['redirect_uri'] != redirect_uri:
            return jsonify({'error': 'invalid_grant', 'error_description': 'redirect_uri mismatch'}), 400
        chal = row.get('code_challenge')
        if chal:
            method = row.get('code_challenge_method') or 'plain'
            if not oauth.pkce_verify(code_verifier, chal, method):
                return jsonify({'error': 'invalid_grant', 'error_description': 'PKCE verification failed'}), 400
        tokens = await oauth.issue_tokens(async_db_query, client_id, row['user_uid'], row['user_name'], row['scope'])
        return jsonify(tokens), 200

    if grant_type == 'refresh_token':
        refresh_token = form.get('refresh_token', '')
        tokens = await oauth.refresh_tokens(async_db_query, refresh_token, client_id)
        if not tokens:
            return jsonify({'error': 'invalid_grant', 'error_description': 'refresh token invalid or expired'}), 400
        return jsonify(tokens), 200

    if grant_type == 'client_credentials':
        scope = oauth.normalize_scope(form.get('scope', ''))
        if scope and not oauth.scope_subset(scope, client.get('scopes') or ''):
            return jsonify({'error': 'invalid_scope'}), 400
        scope = scope or (client.get('scopes') or 'api')
        # 客户端自己 scopes 列里若残留了未定义的权限，也不能凭此签发令牌
        if oauth.unknown_scopes(scope):
            return jsonify({'error': 'invalid_scope'}), 400
        owner = client.get('owner_name') or None
        if not owner:
            return jsonify({'error': 'invalid_grant', 'error_description': 'client has no bound owner account'}), 400
        urows = await async_db_query("SELECT uid, user_name FROM users WHERE user_name = ?", (owner,))
        if not urows:
            return jsonify({'error': 'invalid_grant', 'error_description': 'bound owner account not found'}), 400
        tokens = await oauth.issue_tokens(async_db_query, client_id, urows[0]['uid'], owner, scope)
        return jsonify(tokens), 200

    return jsonify({'error': 'unsupported_grant_type'}), 400



@oauth_bp.route('/oauth/revoke', methods=['POST'])
async def oauth_revoke():
    """RFC 7009 Token 吊销端点。"""
    form = await request.form
    token = form.get('token', '')
    token_type_hint = form.get('token_type_hint', '')
    client_id = form.get('client_id', '')
    client_secret = form.get('client_secret', '')
    auth_header = request.headers.get('Authorization', '')
    if auth_header.startswith('Basic '):
        import base64
        try:
            decoded = base64.b64decode(auth_header[6:]).decode('utf-8')
            cid, csec = decoded.split(':', 1)
            client_id = client_id or cid
            client_secret = client_secret or csec
        except Exception:
            pass
    if client_id:
        client = await oauth.authenticate_client(async_db_query, client_id, client_secret)
        if not client:
            return jsonify({'error': 'invalid_client'}), 401
    if not token:
        return jsonify({'error': 'invalid_request'}), 400
    await oauth.revoke_token(async_db_query, token, token_type_hint)
    return jsonify({}), 200



@oauth_bp.route('/oauth/introspect', methods=['POST'])
async def oauth_introspect():
    """RFC 7662 Token 内省端点。"""
    form = await request.form
    token = form.get('token', '')
    client_id = form.get('client_id', '')
    client_secret = form.get('client_secret', '')
    auth_header = request.headers.get('Authorization', '')
    if auth_header.startswith('Basic '):
        import base64
        try:
            decoded = base64.b64decode(auth_header[6:]).decode('utf-8')
            cid, csec = decoded.split(':', 1)
            client_id = client_id or cid
            client_secret = client_secret or csec
        except Exception:
            pass
    client = await oauth.authenticate_client(async_db_query, client_id, client_secret)
    if not client:
        return jsonify({'error': 'invalid_client'}), 401
    if not token:
        return jsonify({'error': 'invalid_request'}), 400
    result = await oauth.introspect_token(async_db_query, token)
    if result.get('active') and result.get('client_id') != client_id:
        return jsonify({'active': False}), 200
    return jsonify(result), 200



@oauth_bp.route('/oauth/device_authorization', methods=['POST'])
async def oauth_device_authorization():
    """RFC 8628 设备授权端点。"""
    form = await request.form
    client_id = form.get('client_id', '')
    client_secret = form.get('client_secret', '')
    scope = oauth.normalize_scope(form.get('scope', ''))
    client = await oauth.authenticate_client(async_db_query, client_id, client_secret)
    if not client:
        return jsonify({'error': 'invalid_client'}), 401
    if scope and not oauth.scope_subset(scope, client.get('scopes') or ''):
        return jsonify({'error': 'invalid_scope'}), 400
    scope = scope or (client.get('scopes') or 'api')
    if oauth.unknown_scopes(scope):
        return jsonify({'error': 'invalid_scope'}), 400
    device_code, user_code, exp, interval = await oauth.create_device_code(async_db_query, client_id, scope)
    return jsonify({
        'device_code': device_code,
        'user_code': user_code,
        'verification_uri': '/oauth/device',
        'verification_uri_complete': f'/oauth/device?user_code={user_code}',
        'interval': interval,
        'expires_in': int(exp - time.time()),
    }), 200



@oauth_bp.route('/oauth/device', methods=['GET', 'POST'])
async def oauth_device():
    """RFC 8628 用户验证页（GET 展示表单，POST 处理登录与授权决策）。"""
    if request.method == 'GET':
        user_code = request.args.get('user_code', '')
        if 'user' not in session:
            return await render_template('oauth_device.html', logged_in=False, user_code=user_code, error='')
        return await render_template('oauth_device.html', logged_in=True, user_code=user_code, error='', user_name=session['user'])

    form = await request.form
    user_code = form.get('user_code', '')
    decision = form.get('decision', '')
    username = form.get('username', '')
    password = form.get('password', '')

    if 'user' not in session:
        if username and password:
            users = await async_db_query("SELECT * FROM users WHERE user_name = ?", (username,))
            if users and verify_password(password, users[0]['user_password']):
                session['user'] = username
            else:
                return await render_template('oauth_device.html', logged_in=False, user_code=user_code, error='用户名或密码错误')
        else:
            return await render_template('oauth_device.html', logged_in=False, user_code=user_code, error='')

    if decision == 'allow' and user_code:
        ok = await oauth.approve_device_code(async_db_query, user_code, '', session['user'])
        if ok:
            return await render_template('oauth_device.html', logged_in=True, user_code='', error='', success=True, user_name=session['user'])
        return await render_template('oauth_device.html', logged_in=True, user_code=user_code, error='用户码无效或已处理', user_name=session['user'])
    if decision == 'deny' and user_code:
        row = await oauth.get_device_code_by_usercode(async_db_query, user_code)
        if row:
            await async_db_query("UPDATE oauth_device_codes SET status='denied' WHERE user_code = ?", (user_code,))
        return await render_template('oauth_device.html', logged_in=True, user_code='', error='', denied=True, user_name=session['user'])
    return await render_template('oauth_device.html', logged_in=True, user_code=user_code, error='', user_name=session['user'])



@oauth_bp.route('/oauth/register', methods=['POST'])
async def oauth_register():
    """RFC 7591 动态客户端注册（**不允许匿名**）。

    - 必须先登录：任何未登录请求一律 401，匿名写库通道已彻底关闭。
    - 默认关闭（`OAUTH_SETTINGS.registration_open=false`），需管理员在系统设置里显式开启。
    - 每个用户有应用数量上限，防止登录账号批量刷 `oauth_clients` 表。
    - 按 IP 限流（register 类别：60s / 3 次）作为额外一层。
    - 安全钳制：动态注册只能获得安全基线 scope，SENSITIVE_SCOPES
      （user:write / transactions:write / apikeys:write）一律剥离。
    """
    if 'user' not in session:
        return jsonify({'error': 'unauthorized',
                        'error_description': '注册应用必须先登录；匿名注册已禁用'}), 401
    owner = session['user']

    _oauth_cfg = getattr(configs, 'OAUTH_SETTINGS', None) or {}
    _registration_open = _oauth_cfg.get(
        'registration_open', getattr(configs, 'OAUTH_REGISTRATION_OPEN', False))
    if not _registration_open:
        return jsonify({'error': 'registration_not_supported',
                        'error_description': '动态客户端注册已关闭（可在系统设置中开启）'}), 403

    if await _app_quota_exceeded(owner):
        return jsonify({'error': 'app_limit_reached',
                        'error_description': f'每个用户最多创建 {_max_apps_per_user()} 个应用'}), 403

    _allowed, _remaining = _check_rate_limit('register')
    if not _allowed:
        return jsonify({'error': 'too_many_requests',
                        'error_description': '注册过于频繁，请稍后再试'}), 429

    metadata = await request.get_json(silent=True)
    if not isinstance(metadata, dict):
        form = await request.form
        metadata = {k: form.get(k) for k in
                    ('client_name', 'scope', 'redirect_uris', 'grant_types', 'token_endpoint_auth_method')}
        metadata = {k: v for k, v in metadata.items() if v}
        for k in ('redirect_uris', 'grant_types'):
            v = metadata.get(k)
            if isinstance(v, str):
                metadata[k] = [x.strip() for x in v.split(',') if x.strip()]

    redirect_uris = metadata.get('redirect_uris') or []
    if not isinstance(redirect_uris, list) or not redirect_uris:
        return jsonify({'error': 'invalid_redirect_uri',
                        'error_description': 'redirect_uris 至少需要一个回调地址（字符串数组）'}), 400
    for u in redirect_uris:
        _u = (u or '').strip()
        _ok = (_u.startswith('https://')
               or _u.startswith('http://localhost')
               or _u.startswith('http://127.0.0.1'))
        if not _ok:
            return jsonify({'error': 'invalid_redirect_uri',
                            'error_description': f'回调地址必须为 https://（或本机 http://localhost / http://127.0.0.1）：{u}'}), 400

    name = (metadata.get('client_name') or '').strip()
    if len(name) > 128:
        return jsonify({'error': 'invalid_client_metadata',
                        'error_description': 'client_name 过长（≤128 字符）'}), 400

    # 绑定归属，便于限额与清理；clamp_scopes=True 保持安全基线
    resp = await oauth.register_client(async_db_query, metadata,
                                       owner_name=owner, clamp_scopes=True)
    resp['registration_client_uri'] = '/oauth/register/' + resp['client_id']
    resp['client_id_issued_at'] = int(time.time())
    return jsonify(resp), 201



@oauth_bp.route('/oauth/callback')
async def oauth_callback():
    """无客户端模式下的同源回调页：展示 GitHub 风格的授权成功提示（token 在 URL 片段中，不在页面显示）。"""
    return await render_template('oauth_callback.html')



@oauth_bp.route('/oauth/userinfo', methods=['GET', 'POST'])
async def oauth_userinfo():
    """OAuth 用户信息端点（需 profile / openid scope）。"""
    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return jsonify({'error': 'invalid_token'}), 401
    token = auth.split(' ', 1)[1]
    info = await oauth.validate_bearer(async_db_query, token)
    if not info:
        return jsonify({'error': 'invalid_token'}), 401
    scopes = info['scope'].split()
    if 'profile' not in scopes and 'openid' not in scopes:
        return jsonify({'error': 'insufficient_scope', 'error_description': 'requires profile or openid scope'}), 403
    resp = {'sub': info['user_uid'], 'username': info['user_name']}
    if 'profile' in scopes or 'email' in scopes:
        urows = await async_db_query(
            "SELECT email, uid, created_at FROM users WHERE user_name = ?", (info['user_name'],))
        if urows:
            u = urows[0]
            if 'profile' in scopes:
                resp['uid'] = u.get('uid')
                resp['created_at'] = u.get('created_at')
            if 'email' in scopes:
                resp['email'] = u.get('email') or ''
    return jsonify(resp), 200



@oauth_bp.route('/api/oauth', methods=['GET'])
@oauth_bp.route('/api/oauth/', methods=['GET'])
@oauth_bp.route('/api/oauth/<resource>', methods=['GET', 'POST', 'DELETE'])
@oauth_bp.route('/api/oauth/<resource>/<path:sub>', methods=['GET', 'POST', 'DELETE'])
async def oauth_api(resource=None, sub=None):
    """OAuth 授权访问统一入口。

    - 只接受 `Authorization: Bearer <access_token>`，不接受 cookie 会话；
    - GET /api/oauth 返回资源目录（含每项所需 scope 与当前令牌是否已获授权）；
    - 其余请求按资源表校验 scope 后，转交给对应的业务处理函数。
    """
    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return jsonify({
            'error': 'invalid_token',
            'error_description': '/api/oauth 命名空间只接受 OAuth Bearer 令牌，不接受 cookie 会话'
        }), 401
    info = await oauth.validate_bearer(async_db_query, auth.split(' ', 1)[1])
    if not info:
        return jsonify({'error': 'invalid_token'}), 401
    granted = set(info['scope'].split())

    # 资源目录
    if not resource:
        catalog = {}
        for name, methods in OAUTH_API_RESOURCES.items():
            catalog[name] = {
                'path': f'/api/oauth/{name}',
                'methods': {
                    m: {'scope': ' '.join(req),
                        'granted': not _scope_satisfied(req, granted)}
                    for m, (req, _h) in methods.items()
                }
            }
        return jsonify({'base': '/api/oauth', 'scope': info['scope'], 'resources': catalog}), 200

    entry = OAUTH_API_RESOURCES.get(resource)
    if not entry:
        return jsonify({'error': 'unknown_resource',
                        'error_description': '可用资源：' + ' '.join(sorted(OAUTH_API_RESOURCES))}), 404
    spec = entry.get(request.method)
    if not spec:
        return jsonify({'error': 'method_not_allowed',
                        'error_description': f'{resource} 支持的方法：' + ' '.join(sorted(entry))}), 405

    required, handler_name = spec
    missing = _scope_satisfied(required, granted)
    if missing:
        return jsonify({'error': 'insufficient_scope',
                        'error_description': 'requires: ' + ' '.join(missing)}), 403

    # 业务处理函数复用仪表盘那套，靠 session['user'] 识别身份，这里注入即可。
    # 该 session 不会下发 cookie，见 _oauth_ns_no_cookie。
    session['user'] = info['user_name']

    if resource == 'apikeys' and request.method == 'DELETE':
        if not sub:
            return jsonify({'error': 'invalid_request',
                            'error_description': '用法：DELETE /api/oauth/apikeys/<key>'}), 400
        return await delete_apikey(sub)

    # 按名字分发到本模块已导入的业务处理函数。缺处理器时给明确错误，
    # 不要用 globals()[name] 裸取（KeyError 会被全局 errorhandler 吞成无信息的 500）。
    _handler = globals().get(handler_name)
    if _handler is None:
        logging.error(f"[oauth] resource={resource} 的处理器 {handler_name} 未在本模块注册")
        return jsonify({'error': 'server_error',
                        'error_description': f'资源 {resource} 的处理器未注册（{handler_name}）'}), 500
    return await _handler()


# ============================================================
# 应用管理（注册式）：App ID + App Secret
# ------------------------------------------------------------
# 改革要点：不再有「知道地址就能授权」的公开特例。第三方必须先创建应用，
# 拿到 App ID / App Secret 并登记回调白名单；应用名称与图标存在服务端，
# 授权页直接读取，调用方每次发起授权无需再传。
# ============================================================

def _login_required_json():
    """未登录时返回统一错误元组，已登录返回 None。"""
    if 'user' in session:
        return None
    return jsonify({'error': 'unauthorized', 'error_description': '请先登录'}), 401


async def _owned_client_or_error(client_id):
    """取得应用并校验归属：本人或管理员可管理，其余 403。"""
    rows = await async_db_query(
        "SELECT client_id, owner_name, is_confidential FROM oauth_clients WHERE client_id = ?",
        (client_id,))
    if not rows:
        return None, (jsonify({'error': 'not_found', 'error_description': '应用不存在'}), 404)
    row = dict(rows[0])
    if row.get('owner_name') != session.get('user') and not await _is_admin():
        return None, (jsonify({'error': 'forbidden', 'error_description': '无权管理该应用'}), 403)
    return row, None


@oauth_bp.route('/oauth/apps', methods=['GET'])
async def oauth_apps_page():
    """开发者控制台：我的应用 + 我授权过的应用。"""
    if 'user' not in session:
        return redirect('/login')
    return await render_template(
        'oauth_apps.html',
        user_name=session['user'],
        scope_catalog=[{'scope': k, 'desc': v,
                        'sensitive': k in oauth.SENSITIVE_SCOPES}
                       for k, v in oauth.SCOPES.items()],
    )


@oauth_bp.route('/api/oauth-apps', methods=['GET'])
async def oauth_apps_list():
    err = _login_required_json()
    if err:
        return err
    rows = await oauth.list_clients_by_owner(async_db_query, session['user'])
    return jsonify([dict(r) for r in rows])


@oauth_bp.route('/api/oauth-apps', methods=['POST'])
async def oauth_app_create():
    err = _login_required_json()
    if err:
        return err
    allowed, _remaining = _check_rate_limit('oauth')
    if not allowed:
        return jsonify({'error': 'too_many_requests',
                        'error_description': '创建过于频繁，请稍后再试'}), 429

    data = await request.get_json(silent=True) or {}
    name = str(data.get('client_name') or '').strip()
    if not name or len(name) > 64:
        return jsonify({'error': 'invalid_client_metadata',
                        'error_description': '应用名称必填，且不超过 64 字'}), 400

    # 创建只负责生成凭据与展示资料。回调白名单 / 权限上限属于创建之后的「配置」：
    # 授权时第三方在 /oauth/authorize 里声明 redirect_uri 与 scope，服务端按
    # 白名单/上限校验，授权页再把申请的权限交给用户确认。
    uris, uri_err = _validate_redirect_uris(data.get('redirect_uris'))
    if uri_err:
        return jsonify({'error': 'invalid_redirect_uri',
                        'error_description': uri_err}), 400

    scopes = [s for s in str(data.get('scopes') or '').split() if s]
    bad = [s for s in scopes if s not in oauth.SCOPES]
    if bad:
        return jsonify({'error': 'invalid_scope',
                        'error_description': '未知权限：' + ' '.join(bad)}), 400
    if not scopes:
        scopes = oauth.DEFAULT_SAFE_SCOPES.split()

    if await _app_quota_exceeded(session['user']):
        return jsonify({'error': 'app_limit_reached',
                        'error_description': f'每个用户最多创建 {_max_apps_per_user()} 个应用，'
                                             '请先删除不用的应用'}), 403

    confidential = True       # 注册式应用一律机密客户端，发放 App Secret
    resp = await oauth.register_client(
        async_db_query,
        {
            'client_name': name,
            'redirect_uris': uris,
            'scopes': ' '.join(scopes),
            'logo_base64': data.get('logo_base64') or '',
            'description': data.get('description') or '',
            'client_url': data.get('client_url') or '',
            'token_endpoint_auth_method': 'client_secret_basic' if confidential else 'none',
            'grant_types': ['authorization_code', 'refresh_token'],
        },
        owner_name=session['user'],
        clamp_scopes=False,      # 本人创建的应用可按需申请高危 scope（授权页会标红）
    )
    resp['owner_name'] = session['user']
    return jsonify(resp), 201


@oauth_bp.route('/api/oauth-apps/<client_id>/rotate', methods=['POST'])
async def oauth_app_rotate(client_id):
    err = _login_required_json()
    if err:
        return err
    if client_id == 'default':
        return jsonify({'error': 'forbidden', 'error_description': '内置应用不允许改密钥'}), 403
    _row, err = await _owned_client_or_error(client_id)
    if err:
        return err
    secret = await oauth.rotate_client_secret(async_db_query, client_id)
    if not secret:
        return jsonify({'error': 'invalid_client',
                        'error_description': '该应用是公开客户端，没有 App Secret'}), 400
    return jsonify({'client_id': client_id, 'client_secret': secret}), 200


@oauth_bp.route('/api/oauth-apps/<client_id>', methods=['PATCH'])
async def oauth_app_update(client_id):
    """创建之后的配置：回调地址白名单、权限上限、展示资料。

    创建表单不碰这些运行时参数；这里也只更新显式传入的字段，
    没传的（尤其 logo）保持原值。
    """
    err = _login_required_json()
    if err:
        return err
    if client_id == 'default':
        return jsonify({'error': 'forbidden', 'error_description': '内置应用不允许改配置'}), 403
    _row, err = await _owned_client_or_error(client_id)
    if err:
        return err

    data = await request.get_json(silent=True) or {}
    fields = {}
    if 'client_name' in data:
        name = str(data['client_name'] or '').strip()
        if not name or len(name) > 64:
            return jsonify({'error': 'invalid_client_metadata',
                            'error_description': '应用名称必填，且不超过 64 字'}), 400
        fields['client_name'] = name
    for key in ('description', 'client_url'):
        if key in data:
            fields[key] = str(data[key] or '').strip()[:512]
    if 'logo_base64' in data:
        fields['logo_base64'] = data['logo_base64'] or ''
    if 'redirect_uris' in data:
        uris, msg = _validate_redirect_uris(data['redirect_uris'])
        if msg:
            return jsonify({'error': 'invalid_redirect_uri',
                            'error_description': msg}), 400
        fields['redirect_uris'] = uris
    if 'scopes' in data:
        raw = data['scopes']
        if isinstance(raw, (list, tuple)):
            raw = ' '.join(str(x) for x in raw)
        scopes = [s for s in str(raw or '').split() if s]
        bad = [s for s in scopes if s not in oauth.SCOPES]
        if bad:
            return jsonify({'error': 'invalid_scope',
                            'error_description': '未知权限：' + ' '.join(bad)}), 400
        # 留空由 update_client 回退到安全基线，避免把应用锁死成零权限
        fields['scopes'] = ' '.join(scopes)
    if not fields:
        return jsonify({'error': 'invalid_request',
                        'error_description': '没有需要更新的字段'}), 400
    ok = await oauth.update_client(async_db_query, client_id, fields)
    if not ok:
        return jsonify({'error': 'not_found', 'error_description': '应用不存在'}), 404
    return jsonify({'ok': True, 'client_id': client_id}), 200


@oauth_bp.route('/api/oauth-apps/<client_id>', methods=['DELETE'])
async def oauth_app_delete(client_id):
    err = _login_required_json()
    if err:
        return err
    if client_id == 'default':
        return jsonify({'error': 'forbidden', 'error_description': '内置应用不可删除'}), 403
    _row, err = await _owned_client_or_error(client_id)
    if err:
        return err
    ok = await oauth.delete_client(async_db_query, client_id)
    return jsonify({'deleted': bool(ok)}), 200 if ok else 404


@oauth_bp.route('/api/oauth-apps/grants', methods=['GET'])
async def oauth_grants_list():
    """我授权过哪些应用（用于撤销）。"""
    err = _login_required_json()
    if err:
        return err
    urows = await async_db_query("SELECT uid FROM users WHERE user_name = ?", (session['user'],))
    uid = urows[0]['uid'] if urows else ''
    if not uid:
        return jsonify([])
    rows = await oauth.list_user_grants(async_db_query, uid)
    return jsonify([dict(r) for r in rows])


@oauth_bp.route('/api/oauth-apps/grants/<client_id>', methods=['DELETE'])
async def oauth_grant_revoke(client_id):
    """撤销我对某应用的授权（连带吊销它为我签发的令牌）。"""
    err = _login_required_json()
    if err:
        return err
    urows = await async_db_query("SELECT uid FROM users WHERE user_name = ?", (session['user'],))
    uid = urows[0]['uid'] if urows else ''
    if not uid:
        return jsonify({'revoked': False}), 200
    ok = await oauth.revoke_grant(async_db_query, client_id, uid)
    return jsonify({'revoked': bool(ok)}), 200



