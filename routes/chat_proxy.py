"""API 代理路由"""
from quart import Blueprint, request, session, jsonify, Response, render_template, redirect, url_for
from ..app import app
from ..core import *
from .. import social, oauth, upstreams, pricing
from .. import hooks as _hooks
from .. import announcements as _ann
from ..apikey import APIKey, hash_password, verify_password, generate_uid, _get_user_by_name, _verify_user_password, _hash_apikey
from ..configs import BASEURL, APIKEY, DEBUG_CONSOLE_ENABLED, DEBUG_CONSOLE_SECRET, SSL_ENABLED, SESSION_SECRET, OAUTH_JWT_SECRET, SMTP_CONFIGURED
from .. import configs
from ..constants import CHAR_PRICE_LOOKUP, UNEXCEPT_CHAR, MONEY_PER_MILLION_TOKENS, UNEXCEPT_MODEL, MAX_OVERDRAFT
from ..cloudflare import get_client_ip as _cf_get_client_ip
from .. import waf as _waf
from ..utils.errors import error_status, error_meta

chat_proxy_bp = Blueprint('chat_proxy', __name__)


def _token_policy_check(token_str: str, model: str):
    """令牌级策略校验（额度/过期/IP白名单/模型白名单/停用/RPM/TPM限速）。
    仅对 APIKey 生效（OAuth token 不在 apikeys 表）。返回 (error_response, key_hash)。"""
    try:
        from ..apikey import _hash_apikey
        from .. import tokenpolicy as _tp
        kh = _hash_apikey(token_str)
        ok, reason = _tp.check_policy(kh, _cf_get_client_ip(), model)
        if ok:
            return None, kh
        status = 429 if reason.startswith('token rate limit') else 403
        return (jsonify({'error': f'token policy rejected: {reason}'}), status), None
    except Exception as e:
        logging.error(f"token policy check failed: {e}")
        return None, None  # 策略层故障不阻断主链路


@chat_proxy_bp.route('/v1/models', methods=['GET'])
@chat_proxy_bp.route('/api/models', methods=['GET'])
async def list_models():
    # 1. 鉴权（保留调用者身份：owner + key_hash，用于可见性过滤）
    auth = request.headers.get('Authorization')
    owner = ''
    key_hash = ''
    authed = False
    if auth and auth.startswith('Bearer '):
        token = auth.split(' ', 1)[1]
        try:
            ak = APIKey.from_apikey(token)
            if ak is not None:
                authed = True
                owner = ak.owner or ''
                try:
                    from ..apikey import _hash_apikey
                    key_hash = _hash_apikey(token)
                except Exception:
                    key_hash = ''
        except Exception:
            ak = None
        if not authed:
            oauth_info = await oauth.validate_bearer(async_db_query, token)
            if oauth_info and 'api' in oauth_info['scope'].split():
                authed = True
                owner = oauth_info.get('user_name') or oauth_info.get('username') or ''
    if not authed and 'user' in session:
        authed = True
        owner = session.get('user', '') or ''
    if not authed:
        return jsonify({'error': 'unauthorized',
                        'error_description': '需要登录会话，或有效的 API Key / OAuth Bearer（api scope）'}), 401

    # 2. 缓存，避免每次请求都打上游（缓存全量列表，按调用者过滤后返回）
    now = time.time()
    if _MODELS_CACHE['data'] is not None and (now - _MODELS_CACHE['ts']) < MODELS_CACHE_TTL:
        return jsonify(_visible_models(_MODELS_CACHE['data'], owner, key_hash))

    # 3. 合并所有上游的模型目录（已缓存，失败不致命：返回已缓存/空列表）
    try:
        ids = await upstreams.refresh_models()
    except Exception as e:
        # 上游刷新失败：若仍有有效陈旧缓存，降级返回并标注 staleness，
        # 避免短暂上游抖动即把全站模型列表打挂成 502。
        if _MODELS_CACHE['data'] is not None:
            logging.warning(f"list_models: 上游刷新失败，降级返回陈旧缓存：{e}")
            stale = dict(_MODELS_CACHE['data'])
            stale['stale'] = True
            return jsonify(_visible_models(stale, owner, key_hash))
        return jsonify({'error': 'upstream_models_failed',
                        'error_description': str(e)}), 502

    # 自动扩展：把上游返回但价格表还没有的模型登记进去（priced=0，待管理员定价）
    try:
        from . import db
        _conn = db.get_conn()
        try:
            _conn.execute(
                "CREATE TABLE IF NOT EXISTS model_prices "
                "(model TEXT PRIMARY KEY, input REAL NOT NULL DEFAULT 0, "
                "output REAL NOT NULL DEFAULT 0, priced INTEGER NOT NULL DEFAULT 0)"
            )
            if ids:
                _conn.executemany(
                    "INSERT OR IGNORE INTO model_prices (model, input, output, priced) VALUES (?, 0, 0, 0)",
                    [(i,) for i in ids],
                )
            _conn.commit()
        finally:
            _conn.close()
    except Exception:
        pass

    out = {'object': 'list', 'data': [{'id': i} for i in ids], 'count': len(ids)}
    _MODELS_CACHE['data'] = out
    _MODELS_CACHE['ts'] = now
    return jsonify(_visible_models(out, owner, key_hash))


def _visible_models(out: dict, owner: str, key_hash: str) -> dict:
    """按调用者可见性过滤模型列表（不修改缓存的全量对象）。

    两组约束取交集：
    - 用户组 allowed_models（登录会话/APIKey 的 owner 都适用；空 = 不限）
    - 令牌级模型白名单（仅 APIKey，apikeys.allowed_models；空 = 不限）
    过滤层任何异常都放行全量（与鉴权链路「策略故障不阻断」一致）。
    """
    ids = [d.get('id') for d in (out.get('data') or []) if d.get('id')]
    try:
        if owner:
            from .. import user_groups
            g = user_groups.get_group(user_groups.get_user_group(owner))
            pats = (g or {}).get('allowed_models') or []
            if pats:
                ids = [m for m in ids if user_groups._match_any(m, pats)]
    except Exception as e:
        logging.warning(f"list_models group filter skipped: {e}")
    try:
        if key_hash:
            from .. import tokenpolicy as _tp
            p = _tp.get_policy(key_hash)
            am = (p or {}).get('allowed_models') or ''
            if str(am).strip():
                ids = [m for m in ids if _tp.model_allowed(m, am)]
    except Exception as e:
        logging.warning(f"list_models token filter skipped: {e}")
    res = dict(out)
    res['data'] = [{'id': m} for m in ids]
    res['count'] = len(ids)
    return res


async def _resolve_caller() -> tuple:
    """解析调用者身份，返回 (owner, key_hash, authed)。

    与 list_models 同一套鉴权顺序：APIKey -> OAuth Bearer(api scope) -> 登录会话。
    """
    owner, key_hash, authed = '', '', False
    auth = request.headers.get('Authorization')
    if auth and auth.startswith('Bearer '):
        token = auth.split(' ', 1)[1]
        try:
            ak = APIKey.from_apikey(token)
        except Exception:
            ak = None
        if ak is not None:
            authed = True
            owner = ak.owner or ''
            try:
                from ..apikey import _hash_apikey
                key_hash = _hash_apikey(token)
            except Exception:
                key_hash = ''
        else:
            oauth_info = await oauth.validate_bearer(async_db_query, token)
            if oauth_info and 'api' in oauth_info['scope'].split():
                authed = True
                owner = oauth_info.get('user_name') or oauth_info.get('username') or ''
    if not authed and 'user' in session:
        authed = True
        owner = session.get('user', '') or ''
    return owner, key_hash, authed


@chat_proxy_bp.route('/v1/models/<path:model_id>', methods=['GET'])
@chat_proxy_bp.route('/api/models/<path:model_id>', methods=['GET'])
async def retrieve_model(model_id):
    """单模型检索（OpenAI GET /v1/models/{model} 兼容）。

    模型目录来自各上游合并结果；返回前按用户组 + 令牌白名单做可见性过滤，
    不可见与不存在统一返回 404，避免通过探测泄露其他分组/令牌的模型清单。
    """
    owner, key_hash, authed = await _resolve_caller()
    if not authed:
        return jsonify({'error': 'unauthorized',
                        'error_description': '需要登录会话，或有效的 API Key / OAuth Bearer（api scope）'}), 401
    try:
        ids = await upstreams.refresh_models()
    except Exception as e:
        logging.warning(f"retrieve_model: 上游刷新失败：{e}")
        ids = upstreams.list_all_models()
    out = {'object': 'list', 'data': [{'id': i} for i in ids], 'count': len(ids)}
    visible = {d['id'] for d in _visible_models(out, owner, key_hash)['data']}
    if model_id not in visible:
        return jsonify({'error': f"The model '{model_id}' does not exist",
                        'type': 'invalid_request_error',
                        'code': 'model_not_found'}), 404
    ups = upstreams.model_upstreams(model_id)
    return jsonify({
        'id': model_id,
        'object': 'model',
        'created': int(_MODELS_CACHE.get('ts') or 0),
        'owned_by': ups[0] if ups else 'apiproxy',
    }), 200



@chat_proxy_bp.route('/api/pricing/current', methods=['GET'])
async def api_pricing_current():
    """当前时段计费档位（登录用户可见）。返回各模型当前命中的峰/谷价与档位。"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    import time
    now = time.localtime()
    pricing_cfg = configs.PRICING or {}
    models = pricing_cfg.get('models') or {}
    out = {}
    for m, entry in models.items():
        if not isinstance(entry, dict):
            continue
        inp, outp, tier = pricing.resolve_price_tier(m, None, now)
        out[m] = {'input': inp, 'output': outp, 'tier': tier}
    default = pricing_cfg.get('default') or {'input': 2, 'output': 4}
    return jsonify({
        'now': f"{now.tm_hour:02d}:{now.tm_min:02d}:{now.tm_sec:02d}",
        'models': out,
        'default': {'input': float(default.get('input', 2)), 'output': float(default.get('output', 4))}
    }), 200



def _extract_delta_text(chunk: dict) -> str:
    """从上游 chunk 里解包增量文本（兼容 delta / message / 非标准结构）。

    双向翻译层产出的 delta.tool_calls 没有正文，这里还原成动作 JSON 文本，
    供 playground 会话落库（否则工具调用轮次会存成空消息）。
    """
    try:
        choices = chunk.get('choices') or []
        if not choices:
            return ''
        c0 = choices[0] or {}
        delta = c0.get('delta')
        if isinstance(delta, dict):
            if delta.get('content'):
                return str(delta['content'])
            if delta.get('tool_calls'):
                from ..tool_translate import tool_calls_as_text
                return tool_calls_as_text(delta['tool_calls'])
        msg = c0.get('message')
        if isinstance(msg, dict):
            if msg.get('content'):
                return str(msg['content'])
            if msg.get('tool_calls'):
                from ..tool_translate import tool_calls_as_text
                return tool_calls_as_text(msg['tool_calls'])
        if isinstance(c0.get('text'), str):
            return c0['text']
    except Exception:
        pass
    return ''


def _extract_reasoning(chunk: dict) -> str:
    """提取思考内容（DeepSeek 风格 delta.reasoning_content），仅作空响应兜底。"""
    try:
        choices = chunk.get('choices') or []
        if not choices:
            return ''
        delta = choices[0].get('delta') or {}
        rc = delta.get('reasoning_content') or ''
        return str(rc) if rc else ''
    except Exception:
        return ''


async def _dispatch_chat(owner, req_data, apikey_obj, token_str=None, on_done=None,
                         on_cancel=None, cancel_event=None):
    """chat completions 统一调度核心。

    /v1/chat/completions 与 /api/playground/chat 共用此函数，确保封禁校验、模型白名单、
    令牌级策略、参数治理、计费下游走的是同一套逻辑（单一事实来源）。

    owner:        计费身份（用户名）
    req_data:     完整 OpenAI chat.completions 形状请求体（model/messages/stream/...）
    apikey_obj:   带 .owner / .oauth 的命名空间对象，传给 task_manager 做扣费
    token_str:    原始 Bearer token（仅 APIKey 路径用于令牌策略；OAuth/session 传 None）
    on_done:      流式结束时回调 (acc_text) -> 可选额外 SSE 字符串；用于 playground 落库
    on_cancel:    流式被打断时回调 (partial_text)；用于 playground 落库已生成的部分
    cancel_event: 可注入的中断事件（playground 的「停止」按钮用它主动置位）；
                  不传则内部新建，仅靠客户端断开触发

    返回 dict:
      stream=True  -> {'stream': True,  'status': 200, 'response': <SSE Response>, 'result': None, 'error': None}
      stream=False -> {'stream': False, 'status': int, 'response': None, 'result': dict|None, 'error': dict|None}
    """
    # 账号封禁校验
    users = await async_db_query("SELECT * FROM users WHERE user_name = ?", (owner,))
    if users:
        is_banned, ban_msg = await _is_user_banned(users[0])
        if is_banned:
            return {'stream': False, 'status': 403, 'response': None, 'result': None,
                    'error': {'error': f'Account banned: {ban_msg}'}}

    # 用户组：模型白名单 + 价格倍率
    from .. import user_groups as _ug
    _allowed, _reason, _mult = _ug.check_model_access(owner, req_data.get('model') or '')
    if not _allowed:
        return {'stream': False, 'status': 403, 'response': None, 'result': None, 'error': {'error': _reason}}

    # 令牌级策略（仅 APIKey；OAuth/session 无 apikeys 表记录，跳过）
    _key_hash = None
    if not getattr(apikey_obj, 'oauth', False) and token_str:
        _tok_err, _key_hash = _token_policy_check(token_str, req_data.get('model') or '')
        if _tok_err:
            return {'stream': False, 'status': _tok_err[1], 'response': None, 'result': None, 'error': _tok_err[0]}

    # 请求参数治理：max_tokens 上限 / temperature/top_p 范围（全部来自配置，无硬编码魔数）
    from .. import parampolicy as _pp
    _ok, _why = _pp.validate(req_data)
    if not _ok:
        return {'stream': False, 'status': 400, 'response': None, 'result': None,
                'error': {'error': f'invalid parameter: {_why}'}}

    _is_stream = req_data.get('stream', False)
    queue = await task_manager.get_queue(owner)

    if _is_stream:
        chunk_queue = asyncio.Queue()
        # 中断通道：调用方可注入（playground 的「停止」按钮）；否则内部新建，
        # 由「客户端断开 -> 响应生成器被关闭」触发，这就是 OpenAI/Anthropic
        # 兼容协议里中断流式生成的标准方式（没有独立的 cancel 端点）。
        if cancel_event is None:
            cancel_event = asyncio.Event()
        task_data = {'stream': True, 'chunk_queue': chunk_queue, 'apikey_obj': apikey_obj,
                     'req_data': req_data, 'price_multiplier': _mult, 'key_hash': _key_hash,
                     'cancel_event': cancel_event, 'on_cancel': on_cancel}
        await queue.put(task_data)

        async def generate():
            acc = ''
            reasoning = ''
            keepalive_timeout = 15
            finished = False
            try:
                while True:
                    try:
                        chunk_type, chunk_data = await asyncio.wait_for(chunk_queue.get(), timeout=keepalive_timeout)
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
                        continue
                    if chunk_type == 'done':
                        finished = True
                        if on_done:
                            try:
                                extra = await on_done(acc or reasoning)
                                if extra:
                                    yield extra
                            except Exception as e:
                                logging.error(f"_dispatch_chat on_done failed: {e}")
                        yield "data: [DONE]\n\n"
                        break
                    elif chunk_type == 'cancelled':
                        # 上游被主动打断（用户点「停止」）：仍按 OpenAI 规范补 [DONE]，
                        # 让客户端干净收尾（协议里没有「被用户中断」这个事件，
                        # 视觉上的「已停止」由调用方自己标记）。
                        finished = True
                        yield "data: [DONE]\n\n"
                        break
                    elif chunk_type == 'error':
                        finished = True
                        if isinstance(chunk_data, dict):
                            payload = {'error': chunk_data.get('message') or 'error'}
                            for k in ('code', 'type', 'status'):
                                if chunk_data.get(k):
                                    payload[k] = chunk_data[k]
                        else:
                            payload = {'error': chunk_data}
                        yield f"data: {json.dumps(payload)}\n\n"
                        break
                    elif chunk_type == 'data':
                        yield f"data: {json.dumps(chunk_data)}\n\n"
                        acc += _extract_delta_text(chunk_data)
                        reasoning += _extract_reasoning(chunk_data)
            finally:
                # 客户端断开 / 被取消：通知 worker 立刻关闭上游，停止计费增长。
                # 这里只做同步置位（生成器 close 时不能 await）。
                if not finished:
                    cancel_event.set()

        return {'stream': True, 'status': 200,
                'response': Response(generate(), mimetype='text/event-stream'),
                'result': None, 'error': None}

    future = asyncio.Future()
    task_data = {'stream': False, 'future': future, 'apikey_obj': apikey_obj,
                 'req_data': req_data, 'price_multiplier': _mult, 'key_hash': _key_hash}
    await queue.put(task_data)
    try:
        result = await future
        return {'stream': False, 'status': 200, 'response': None, 'result': result, 'error': None}
    except ValueError as e:
        # 业务错误：余额不足/预算超限按 402 返回，其余参数类错误仍为 400
        return {'stream': False, 'status': error_status(e), 'response': None, 'result': None,
                'error': {'error': str(e), **error_meta(e)}}
    except Exception as e:
        logging.error(f"Chat API error for user {owner}: {e}")
        return {'stream': False, 'status': 500, 'response': None, 'result': None,
                'error': {'error': 'Service temporarily unavailable, please try again later'}}


@chat_proxy_bp.route('/v1/chat/completions', methods=['POST'])
@chat_proxy_bp.route('/api/chat/completions', methods=['POST'])
async def chat_completions():
    # 限流检查（按 API Key 限流）
    auth = request.headers.get('Authorization')
    if not auth or not auth.startswith('Bearer '):
        return jsonify({'error': 'Missing or invalid Authorization header'}), 401
    token_str = auth.split(' ')[1]

    # 限流检查（token 维度）
    allowed, remaining = _check_rate_limit('chat')
    if not allowed:
        return jsonify({'error': 'Rate limit exceeded, please slow down'}), 429

    # 1. 优先尝试 API Key（trusted 模式）
    api_key_obj = None
    try:
        api_key_obj = APIKey.from_apikey(token_str)
    except Exception:
        api_key_obj = None

    # 2. 退而尝试 OAuth 2.0 Bearer access token (JWT)
    if api_key_obj is None:
        oauth_info = await oauth.validate_bearer(async_db_query, token_str)
        if oauth_info:
            if 'api' not in oauth_info['scope'].split():
                return jsonify({'error': 'Insufficient scope: api scope required for proxy access'}), 403
            owner = oauth_info['user_name']
            # 用轻量命名空间对象复用后续基于 apikey_obj.owner 的扣费逻辑
            api_key_obj = type('OAuthKey', (), {'owner': owner, 'oauth': True})()
        else:
            return jsonify({'error': 'Invalid API key or OAuth access token'}), 401

    req_data = await request.get_json() or {}
    if not req_data:
        return jsonify({'error': 'Invalid JSON body'}), 400

    # 委托给统一调度核心（与 /api/playground/chat 共用：封禁/模型白名单/令牌策略/参数治理/计费）
    dispatch = await _dispatch_chat(api_key_obj.owner, req_data, apikey_obj, token_str)
    if dispatch['stream']:
        return dispatch['response']
    return jsonify(dispatch['result']), dispatch['status']
# ========== OpenAI Responses API（/v1/responses） ==========
# 翻译层：把 Responses 的 input 转为 chat messages，复用 _process_task/_process_stream_task 完成
# 上游代理与计费，再把 chat.completions 结果/流翻译回 Responses 形状。支持流式 SSE。


@chat_proxy_bp.route('/v1/responses', methods=['POST'])
async def responses_api():
    # 1. 鉴权（与 chat completions 一致）
    auth = request.headers.get('Authorization')
    if not auth or not auth.startswith('Bearer '):
        return jsonify({'error': 'Missing or invalid Authorization header'}), 401
    token_str = auth.split(' ')[1]

    allowed, _ = _check_rate_limit('chat')
    if not allowed:
        return jsonify({'error': 'Rate limit exceeded, please slow down'}), 429

    api_key_obj = None
    try:
        api_key_obj = APIKey.from_apikey(token_str)
    except Exception:
        api_key_obj = None
    if api_key_obj is None:
        oauth_info = await oauth.validate_bearer(async_db_query, token_str)
        if oauth_info:
            if 'api' not in oauth_info['scope'].split():
                return jsonify({'error': 'Insufficient scope: api scope required'}), 403
            api_key_obj = type('OAuthKey', (), {'owner': oauth_info['user_name'], 'oauth': True})()
        else:
            return jsonify({'error': 'Invalid API key or OAuth access token'}), 401
    owner = api_key_obj.owner

    users = await async_db_query("SELECT * FROM users WHERE user_name = ?", (owner,))
    if users:
        is_banned, ban_msg = await _is_user_banned(users[0])
        if is_banned:
            return jsonify({'error': f'Account banned: {ban_msg}'}), 403

    # 2. 解析并转换为 chat messages
    body = await request.get_json() or {}
    if not body or not isinstance(body, dict):
        return jsonify({'error': 'Invalid JSON body'}), 400
    model = body.get('model')
    if not model:
        return jsonify({'error': 'model is required'}), 400
    # 用户组：模型白名单 + 价格倍率
    from .. import user_groups as _ug
    _allowed, _reason, _mult = _ug.check_model_access(owner, model)
    if not _allowed:
        return jsonify({'error': _reason}), 403

    # 令牌级策略（仅 APIKey）
    _key_hash = None
    if not getattr(api_key_obj, 'oauth', False):
        _tok_err, _key_hash = _token_policy_check(token_str, model)
        if _tok_err:
            return _tok_err

    # 请求参数治理：max_tokens 上限 / temperature/top_p 范围
    from .. import parampolicy as _pp
    _ok, _why = _pp.validate(body)
    if not _ok:
        return jsonify({'error': f'invalid parameter: {_why}'}), 400

    messages = _responses_input_to_messages(body)

    # 透传其余兼容参数（temperature / top_p / max_output_tokens / tools / ...）
    req_data = {
        'model': model,
        'messages': messages,
        'stream': bool(body.get('stream', False)),
    }
    for k_src, k_dst in (('temperature', 'temperature'), ('top_p', 'top_p'),
                         ('max_output_tokens', 'max_tokens'), ('tools', 'tools'),
                         ('tool_choice', 'tool_choice'), ('n', 'n'),
                         ('stop', 'stop'), ('seed', 'seed'),
                         ('presence_penalty', 'presence_penalty'),
                         ('frequency_penalty', 'frequency_penalty')):
        if k_src in body:
            req_data[k_dst] = body[k_src]

    is_stream = req_data['stream']
    queue = await task_manager.get_queue(owner)

    if is_stream:
        # 中断通道：客户端断开 SSE 即中断（标准语义），worker 据此关闭上游。
        cancel_event = asyncio.Event()
        chunk_queue = asyncio.Queue()
        task_data = {'stream': True, 'chunk_queue': chunk_queue,
                     'apikey_obj': api_key_obj, 'req_data': req_data,
                     'price_multiplier': _mult, 'key_hash': _key_hash,
                     'cancel_event': cancel_event}
        await queue.put(task_data)

        resp_id = 'resp_' + secrets.token_hex(12)
        msg_id = 'msg_' + secrets.token_hex(12)
        created = int(time.time())

        def _skeleton(status):
            return {'id': resp_id, 'object': 'response', 'created_at': created,
                    'status': status, 'model': model, 'output': [], 'usage': None}

        async def generate():
            keepalive_timeout = 15
            finished = False
            try:
                yield _sse_response_event('response.created', _skeleton('in_progress'))
                yield _sse_response_event('response.in_progress', _skeleton('in_progress'))
                yield _sse_response_event('response.output_item.added', {
                    'output_index': 0,
                    'item': {'id': msg_id, 'type': 'message', 'status': 'in_progress',
                             'role': 'assistant', 'content': []}})
                yield _sse_response_event('response.content_part.added', {
                    'item_id': msg_id, 'output_index': 0, 'content_index': 0,
                    'part': {'type': 'output_text', 'text': ''}})
                text = ''
                tool_items = []
                while True:
                    try:
                        ctype, cdata = await asyncio.wait_for(chunk_queue.get(), timeout=keepalive_timeout)
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
                        continue
                    if ctype == 'done':
                        break
                    if ctype == 'cancelled':
                        # 被打断：以 incomplete 收尾（Responses 协议内的「未完整」状态）
                        finished = True
                        yield _sse_response_event('response.incomplete', {
                            'response': _skeleton('incomplete')})
                        return
                    if ctype == 'error':
                        finished = True
                        yield _sse_response_event('response.failed', {'response': _skeleton('failed')})
                        return
                    # chat.completions chunk
                    chunk = cdata or {}
                    delta = ((chunk.get('choices') or [{}])[0] or {}).get('delta', {})
                    d = delta.get('content')
                    if d:
                        text += d
                        yield _sse_response_event('response.output_text.delta', {
                            'item_id': msg_id, 'output_index': 0, 'content_index': 0, 'delta': d})
                    # 双向翻译层产出的工具调用：映射为 Responses function_call 输出项
                    for tc in (delta.get('tool_calls') or []):
                        if not isinstance(tc, dict):
                            continue
                        fn = tc.get('function') or {}
                        item_id = 'fc_' + secrets.token_hex(8)
                        tool_items.append({
                            'id': item_id, 'type': 'function_call', 'status': 'completed',
                            'call_id': tc.get('id') or item_id,
                            'name': fn.get('name') or '',
                            'arguments': fn.get('arguments') or '{}'})
                        yield _sse_response_event('response.output_item.added', {
                            'output_index': len(tool_items), 'item': tool_items[-1]})
                final_item = {'id': msg_id, 'type': 'message', 'status': 'completed',
                              'role': 'assistant',
                              'content': [{'type': 'output_text', 'text': text, 'annotations': []}]}
                yield _sse_response_event('response.output_text.done', {
                    'item_id': msg_id, 'output_index': 0, 'content_index': 0, 'text': text})
                yield _sse_response_event('response.output_item.done',
                                         {'output_index': 0, 'item': final_item})
                yield _sse_response_event('response.completed', {
                    'response': {'id': resp_id, 'object': 'response', 'created_at': created,
                                 'status': 'completed', 'model': model,
                                 'output': [final_item] + tool_items,
                                 'usage': None}})
                finished = True
            finally:
                if not finished:
                    cancel_event.set()

        return Response(generate(), mimetype='text/event-stream')
    else:
        future = asyncio.Future()
        task_data = {'stream': False, 'future': future,
                     'apikey_obj': api_key_obj, 'req_data': req_data,
                     'price_multiplier': _mult, 'key_hash': _key_hash}
        await queue.put(task_data)
        try:
            result = await future
            return jsonify(_chat_to_responses(result, model)), 200
        except ValueError as e:
            return jsonify({'error': str(e), **error_meta(e)}), error_status(e)
        except Exception as e:
            logging.error(f"Responses API error for user {owner}: {e}")
            return jsonify({'error': 'Service temporarily unavailable, please try again later'}), 500


# ========== one-api / NewAPI 兼容额度查询端点 ==========
# ChatGPT-Next-Web / NextChat / LobeChat 等第三方客户端查 key 额度的事实标准。
# 口径：APIProxy 为货币计费体系（无 quota 点数换算），余额与用量直接以货币计；
# total_usage 按 OpenAI 原生口径返回「美分」（客户端普遍按 total_usage/100 展示美元）。


async def _billing_auth():
    """额度查询端点鉴权：Bearer APIKey 优先，OAuth(api scope) 兜底。
    返回 (owner, key_hash) 或 (None, None)。"""
    auth = request.headers.get('Authorization')
    if not auth or not auth.startswith('Bearer '):
        return None, None
    token_str = auth.split(' ', 1)[1]
    try:
        ak = APIKey.from_apikey(token_str)
        if ak is not None:
            try:
                key_hash = _hash_apikey(token_str)
            except Exception:
                key_hash = ''
            return ak.owner, key_hash
    except Exception:
        pass
    oauth_info = await oauth.validate_bearer(async_db_query, token_str)
    if oauth_info and 'api' in oauth_info['scope'].split():
        return (oauth_info.get('user_name') or oauth_info.get('username') or ''), ''
    return None, None


def _token_quota_remaining(key_hash: str):
    """令牌级额度（NewAPI 语义）：设置了 quota 的 key 返回 (remaining, used)，未设返回 None。"""
    if not key_hash:
        return None
    try:
        from .. import tokenpolicy as _tp
        p = _tp.get_policy(key_hash) or {}
        quota = p.get('quota')
        if quota is None:
            return None
        used = float(p.get('used') or 0.0)
        return max(0.0, float(quota) - used), used
    except Exception as e:
        logging.warning(f"billing token quota lookup failed: {e}")
        return None


@chat_proxy_bp.route('/v1/dashboard/billing/subscription', methods=['GET'])
@chat_proxy_bp.route('/dashboard/billing/subscription', methods=['GET'])
async def billing_subscription():
    """one-api/NewAPI 兼容：key 额度订阅信息。

    优先级：令牌级 quota（key 设了额度上限）→ 用户余额 + 超支限额。
    """
    owner, key_hash = await _billing_auth()
    if not owner:
        return jsonify({'error': 'Invalid API key or OAuth access token'}), 401

    tq = _token_quota_remaining(key_hash)
    if tq is not None:
        remaining, _used = tq
        return jsonify({
            'object': 'billing_subscription',
            'has_payment_method': True,
            'soft_limit_usd': round(remaining, 2),
            'hard_limit_usd': round(remaining, 2),
            'system_hard_limit_usd': round(remaining, 2),
            'access_until': None,
        }), 200

    rows = await async_db_query(
        "SELECT balence, max_overdraft FROM users WHERE user_name = ?", (owner,))
    if not rows:
        return jsonify({'error': 'user not found'}), 404
    balence = float(rows[0]['balence'] or 0.0)
    # 订阅额度（迁移 0011）：多套餐并存时按「总额度池」合计，
    # 否则第三方客户端会低估订阅用户的剩余额度（旧实现只取一条订阅）。
    sub_left = 0.0
    try:
        from .. import subscription as _sub
        _pool = await _sub.get_quota_pool(owner)
        sub_left = float(_pool.get('left') or 0.0)
    except Exception as e:
        logging.warning(f"billing subscription quota lookup failed: {e}")
    limit = balence + float(rows[0]['max_overdraft'] or 0.0) + sub_left
    return jsonify({
        'object': 'billing_subscription',
        'has_payment_method': True,
        'soft_limit_usd': round(balence, 2),
        'hard_limit_usd': round(limit, 2),
        'system_hard_limit_usd': round(limit, 2),
        'access_until': None,
    }), 200


@chat_proxy_bp.route('/v1/dashboard/billing/usage', methods=['GET'])
@chat_proxy_bp.route('/dashboard/billing/usage', methods=['GET'])
async def billing_usage():
    """one-api/NewAPI 兼容：已用量查询（total_usage 单位为美分）。

    令牌级 quota 模式返回该 key 累计消耗；否则按 start_date/end_date
    （默认最近 100 天）聚合 usage_logs.cost。
    """
    owner, key_hash = await _billing_auth()
    if not owner:
        return jsonify({'error': 'Invalid API key or OAuth access token'}), 401

    tq = _token_quota_remaining(key_hash)
    if tq is not None:
        _remaining, used = tq
        return jsonify({'object': 'list', 'total_usage': round(used * 100, 2),
                        'daily_costs': []}), 200

    import datetime as _dt
    end_date = (request.args.get('end_date') or '').strip()
    start_date = (request.args.get('start_date') or '').strip()
    try:
        _end = _dt.date.fromisoformat(end_date) if end_date else _dt.date.today() + _dt.timedelta(days=1)
        _start = _dt.date.fromisoformat(start_date) if start_date else _end - _dt.timedelta(days=100)
    except ValueError:
        return jsonify({'error': 'invalid start_date/end_date, expect YYYY-MM-DD'}), 400

    rows = await async_db_query(
        "SELECT COALESCE(SUM(cost), 0) AS total FROM usage_logs "
        "WHERE user_name = ? AND created_at >= ? AND created_at <= ?",
        (owner, f"{_start.isoformat()} 00:00:00", f"{_end.isoformat()} 23:59:59"))
    total = float((rows[0] or {}).get('total') or 0.0) if rows else 0.0
    return jsonify({'object': 'list', 'total_usage': round(total * 100, 2),
                    'daily_costs': []}), 200


@chat_proxy_bp.route('/v1/balance', methods=['GET'])
@chat_proxy_bp.route('/api/user/balance', methods=['GET'])
async def api_balance():
    """凭 API Key 查询账户余额（Authorization: Bearer sk-...）。

    与 OpenAI 的 billing 端点不同，这里直接返回「货币余额」语义，便于客户端/脚本
    直接用 key 自查余额。同时返回可用额度（余额 + 超支 + 订阅剩余）与令牌级额度。
    """
    owner, key_hash = await _billing_auth()
    if not owner:
        return jsonify({'error': 'Invalid API key or OAuth access token'}), 401

    rows = await async_db_query(
        "SELECT balence, max_overdraft FROM users WHERE user_name = ?", (owner,))
    if not rows:
        return jsonify({'error': 'user not found'}), 404
    balence = float(rows[0]['balence'] or 0.0)
    overdraft = float(rows[0]['max_overdraft'] or 0.0)

    sub_left = 0.0
    sub_count = 0
    try:
        from .. import subscription as _sub
        _pool = await _sub.get_quota_pool(owner)
        sub_left = float(_pool.get('left') or 0.0)
        sub_count = int(_pool.get('count') or 0)
    except Exception as e:
        logging.warning(f"balance subscription lookup failed: {e}")

    resp = {
        'object': 'balance',
        'currency': 'CNY',
        'balance': round(balence, 2),
        'max_overdraft': round(overdraft, 2),
        'subscription_remaining': round(sub_left, 2),
        'active_subscriptions': sub_count,
        'available': round(balence + overdraft + sub_left, 2),
    }
    tq = _token_quota_remaining(key_hash)
    if tq is not None:
        remaining, used = tq
        resp['token_quota'] = {'remaining': round(remaining, 2), 'used': round(used, 2)}
    return jsonify(resp), 200


@chat_proxy_bp.route('/api/usage/token', methods=['GET'])
async def api_usage_token():
    """NewAPI 兼容：凭 key 本身查询令牌额度（无需登录态，key 即凭证）。"""
    key = (request.args.get('key') or '').strip()
    if not key:
        auth = request.headers.get('Authorization')
        if auth and auth.startswith('Bearer '):
            key = auth.split(' ', 1)[1].strip()
    if not key:
        return jsonify({'success': False, 'message': 'key is required'}), 400
    try:
        ak = APIKey.from_apikey(key)
    except Exception:
        return jsonify({'success': False, 'message': '无效的令牌'}), 401
    key_hash = _hash_apikey(key)
    tq = _token_quota_remaining(key_hash)
    if tq is not None:
        remaining, used = tq
        return jsonify({'success': True, 'message': '', 'data': {
            'used': round(used, 6), 'quota': round(used + remaining, 6),
            'unlimited': False}}), 200
    rows = await async_db_query(
        "SELECT balence, max_overdraft FROM users WHERE user_name = ?", (ak.owner,))
    balence = float((rows[0] or {}).get('balence') or 0.0) if rows else 0.0
    overdraft = float((rows[0] or {}).get('max_overdraft') or 0.0) if rows else 0.0
    return jsonify({'success': True, 'message': '', 'data': {
        'used': round(max(0.0, -balence), 6),
        'quota': round(balence + overdraft, 6),
        'unlimited': False}}), 200


# ========== 模型广场（公开模型价格/可用性展示，对齐 NewAPI 模型广场） ==========

_SQUARE_CACHE = {'data': None, 'ts': 0.0}
_SQUARE_TTL = 60.0


@chat_proxy_bp.route('/api/models/square', methods=['GET'])
async def models_square_api():
    """公开模型广场数据：模型 + 输入/输出单价（每百万单位）+ 可服务渠道数。

    - 无需登录（价格公示是 to-C SaaS 标准做法；渠道只给数量不给名字）。
    - 单价口径与计费一致（config.yaml 定价 -> DB 定价 -> default 兜底）。
    - priced=False 表示尚未由管理员定价（展示「待定价」标签，计费走兜底价）。
    - 60s 进程内缓存，公开端点不逐请求查库。
    """
    now = time.time()
    if _SQUARE_CACHE['data'] is not None and (now - _SQUARE_CACHE['ts']) < _SQUARE_TTL:
        return jsonify(_SQUARE_CACHE['data'])

    ids = upstreams.list_all_models()
    db_prices = {}
    try:
        rows = await async_db_query("SELECT model, input, output, priced FROM model_prices")
        db_prices = {r['model']: r for r in (rows or [])}
    except Exception:
        db_prices = {}
    cfg_models = ((configs.PRICING or {}).get('models') or {})

    out = []
    for m in ids:
        in_price, out_price = pricing.resolve_price(m)
        dbp = db_prices.get(m) or {}
        cfg_entry = cfg_models.get(m)
        priced = bool(dbp.get('priced')) or (
            isinstance(cfg_entry, dict) and ('input' in cfg_entry or 'output' in cfg_entry))
        out.append({
            'model': m,
            'input': in_price,
            'output': out_price,
            'priced': priced,
            'upstream_count': len(upstreams.model_upstreams(m)),
        })
    data = {'models': out, 'count': len(out), 'unit': 'per_million',
            'currency': 'CNY', 'updated_at': int(now)}
    _SQUARE_CACHE['data'] = data
    _SQUARE_CACHE['ts'] = now
    return jsonify(data)


# ========== OAuth 2.0 授权服务器端点 ==========


