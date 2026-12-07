"""Anthropic Messages API 兼容层：/v1/messages。

把 Claude 原生请求（system / content blocks / image source.base64）翻译为
OpenAI chat/completions，复用既有任务管道（鉴权、限流、封禁、用户组、
令牌策略、模型映射、负载均衡、预扣费/退款、用量日志），再把响应/SSE 流
翻译回 Anthropic 事件格式。

暂不支持：tools/tool_use（Anthropic 工具调用语义与 OpenAI 差异大，按需再加）。
"""
import asyncio
import json
import logging
import secrets
import time

from quart import Blueprint, request, jsonify, Response

from ..app import app
from ..core import (task_manager, async_db_query, _check_rate_limit, _is_user_banned)
from .. import oauth
from ..apikey import APIKey
from .. import user_groups
from ..cloudflare import get_client_ip
from ..utils.errors import error_status, error_meta

claude_bp = Blueprint('claude_compat', __name__)


def _approx_tokens(text: str) -> int:
    return max(1, len(text or '') // 3)


def _anthropic_to_openai_messages(body: dict) -> list:
    """Anthropic messages (+system) → OpenAI messages。

    tool_use / tool_result 历史块映射成标准的 assistant.tool_calls 与 role=tool
    消息；若目标上游不支持 Function Calling，双向翻译层会再把它们转成纯文本。
    """
    import json as _j
    msgs = []
    sys = body.get('system')
    if sys:
        if isinstance(sys, list):
            sys_text = '\n'.join(
                b.get('text', '') for b in sys
                if isinstance(b, dict) and b.get('type') == 'text')
        else:
            sys_text = str(sys)
        if sys_text.strip():
            msgs.append({'role': 'system', 'content': sys_text})

    def _result_text(b):
        c = b.get('content')
        if isinstance(c, str):
            return c
        return '\n'.join(str(x.get('text') or '') for x in (c or [])
                         if isinstance(x, dict))

    for m in body.get('messages') or []:
        role = m.get('role')
        content = m.get('content')
        parts = []
        tool_calls = []
        tool_results = []
        blocks = ([{'type': 'text', 'text': content}] if isinstance(content, str)
                  else list(content or []))
        for b in blocks:
            btype = b.get('type') if isinstance(b, dict) else None
            if btype == 'text':
                parts.append({'type': 'text', 'text': b.get('text', '')})
            elif btype == 'image':
                src = b.get('source') or {}
                if src.get('type') == 'base64':
                    parts.append({'type': 'image_url', 'image_url': {
                        'url': f"data:{src.get('media_type', 'image/png')};base64,{src.get('data', '')}"
                    }})
                elif src.get('type') == 'url':
                    parts.append({'type': 'image_url', 'image_url': {'url': src.get('url', '')}})
            elif btype == 'tool_use':
                args = b.get('input') or {}
                tool_calls.append({
                    'id': b.get('id') or '', 'type': 'function',
                    'function': {'name': b.get('name') or '',
                                 'arguments': _j.dumps(args, ensure_ascii=False)
                                 if not isinstance(args, str) else args}})
            elif btype == 'tool_result':
                tool_results.append({'role': 'tool',
                                     'tool_call_id': b.get('tool_use_id') or '',
                                     'content': _result_text(b)})
            elif btype == 'thinking':
                # 思考块当作前一轮正文，避免上游不认该类型
                parts.append({'type': 'text', 'text': b.get('thinking') or ''})
        if tool_results:
            msgs.extend(tool_results)
            if parts:
                msgs.append({'role': 'user', 'content': parts})
            continue
        om = {'role': 'user' if role == 'user' else 'assistant',
              'content': parts or [{'type': 'text', 'text': ''}]}
        if tool_calls:
            om['content'] = parts or ''
            om['tool_calls'] = tool_calls
        msgs.append(om)
    return msgs


def _map_stop_reason(finish_reason: str) -> str:
    return {'stop': 'end_turn', 'length': 'max_tokens',
            'tool_calls': 'tool_use', 'content_filter': 'end_turn'}.get(finish_reason, 'end_turn')


def _openai_to_anthropic(result: dict, model: str, input_text_len: int) -> dict:
    ch = (result.get('choices') or [{}])[0]
    msg = ch.get('message') or {}
    text = msg.get('content') or ''
    fr = ch.get('finish_reason') or 'stop'
    u = result.get('usage') or {}
    content = []
    if text:
        content.append({'type': 'text', 'text': text})
    # 双向翻译层产出的 tool_calls -> Anthropic tool_use 块，否则 /v1/messages
    # 会把工具调用丢掉（客户端只看到一段空文本）。
    for tc in (msg.get('tool_calls') or []):
        if not isinstance(tc, dict):
            continue
        fn = tc.get('function') or {}
        args = fn.get('arguments') or '{}'
        if isinstance(args, str):
            try:
                import json as _j
                args = _j.loads(args)
            except Exception:
                args = {}
        content.append({'type': 'tool_use',
                        'id': tc.get('id') or ('toolu_' + secrets.token_hex(8)),
                        'name': fn.get('name') or '',
                        'input': args if isinstance(args, dict) else {}})
    if not content:
        content = [{'type': 'text', 'text': ''}]
    return {
        'id': 'msg_' + secrets.token_hex(12),
        'type': 'message',
        'role': 'assistant',
        'model': model,
        'content': content,
        'stop_reason': _map_stop_reason(fr),
        'stop_sequence': None,
        'usage': {
            'input_tokens': int(u.get('prompt_tokens') or _approx_tokens('x' * input_text_len)),
            'output_tokens': int(u.get('completion_tokens') or _approx_tokens(text)),
        },
    }


def _sse(event_type: str, data: dict) -> str:
    return f"event: {event_type}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@claude_bp.route('/v1/messages', methods=['POST'])
async def claude_messages():
    allowed, _ = _check_rate_limit('chat')
    if not allowed:
        return jsonify({'type': 'error',
                        'error': {'type': 'rate_limit_error', 'message': 'please slow down'}}), 429

    # ---- 鉴权（与 chat completions 一致）----
    auth = request.headers.get('Authorization') or ''
    # Anthropic SDK 默认头 x-api-key 也接受
    if not auth.startswith('Bearer '):
        xkey = request.headers.get('x-api-key')
        if xkey:
            auth = 'Bearer ' + xkey
    if not auth.startswith('Bearer '):
        return jsonify({'type': 'error',
                        'error': {'type': 'authentication_error',
                                  'message': 'Missing Authorization / x-api-key header'}}), 401
    token_str = auth.split(' ', 1)[1]

    api_key_obj = None
    try:
        api_key_obj = APIKey.from_apikey(token_str)
    except Exception:
        api_key_obj = None
    if api_key_obj is None:
        oauth_info = await oauth.validate_bearer(async_db_query, token_str)
        if oauth_info:
            if 'api' not in oauth_info['scope'].split():
                return jsonify({'type': 'error',
                                'error': {'type': 'permission_error',
                                          'message': 'api scope required'}}), 403
            api_key_obj = type('OAuthKey', (), {'owner': oauth_info['user_name'], 'oauth': True})()
        else:
            return jsonify({'type': 'error',
                            'error': {'type': 'authentication_error',
                                      'message': 'Invalid API key'}}), 401
    owner = api_key_obj.owner

    users = await async_db_query("SELECT * FROM users WHERE user_name = ?", (owner,))
    if users:
        is_banned, ban_msg = await _is_user_banned(users[0])
        if is_banned:
            return jsonify({'type': 'error',
                            'error': {'type': 'permission_error',
                                      'message': f'Account banned: {ban_msg}'}}), 403

    # ---- 解析与参数翻译 ----
    body = await request.get_json() or {}
    if not body.get('model'):
        return jsonify({'type': 'error',
                        'error': {'type': 'invalid_request_error',
                                  'message': 'model is required'}}), 400
    if body.get('max_tokens') is None:
        return jsonify({'type': 'error',
                        'error': {'type': 'invalid_request_error',
                                  'message': 'max_tokens is required'}}), 400
    model = body['model']

    # 用户组 + 令牌策略
    _allowed, _reason, _mult = user_groups.check_model_access(owner, model)
    if not _allowed:
        return jsonify({'type': 'error',
                        'error': {'type': 'permission_error', 'message': _reason}}), 403
    _key_hash = None
    if not getattr(api_key_obj, 'oauth', False):
        from .chat_proxy import _token_policy_check
        from ..apikey import _hash_apikey
        from .. import tokenpolicy as _tp
        _kh = _hash_apikey(token_str)
        _ok, _pr = _tp.check_policy(_kh, get_client_ip(), model)
        if not _ok:
            _status = 429 if _pr.startswith('token rate limit') else 403
            return jsonify({'type': 'error',
                            'error': {'type': 'permission_error',
                                      'message': f'token policy rejected: {_pr}'}}), _status
        _key_hash = _kh

    try:
        messages = _anthropic_to_openai_messages(body)
    except ValueError as e:
        return jsonify({'type': 'error',
                        'error': {'type': 'invalid_request_error', 'message': str(e)}}), 400

    input_text_len = sum(len(m.get('content') or '') if isinstance(m.get('content'), str)
                         else sum(len(p.get('text', '')) for p in m['content'] if isinstance(p, dict))
                         for m in messages)

    req_data = {'model': model, 'messages': messages,
                'stream': bool(body.get('stream', False)),
                'max_tokens': int(body['max_tokens'])}
    for k_src, k_dst in (('temperature', 'temperature'), ('top_p', 'top_p'),
                         ('stop_sequences', 'stop')):
        if body.get(k_src) is not None:
            req_data[k_dst] = body[k_src]
    # Anthropic tools -> OpenAI tools（双向翻译层据此生成结构化工具提示词）
    _atools = body.get('tools')
    if isinstance(_atools, list) and _atools:
        _otools = []
        for t in _atools:
            if not isinstance(t, dict):
                continue
            _otools.append({'type': 'function', 'function': {
                'name': t.get('name') or '',
                'description': t.get('description') or '',
                'parameters': t.get('input_schema') or {}}})
        if _otools:
            req_data['tools'] = _otools
    _achoice = body.get('tool_choice')
    if isinstance(_achoice, dict):
        _t = _achoice.get('type')
        if _t == 'any':
            req_data['tool_choice'] = 'required'
        elif _t == 'tool' and _achoice.get('name'):
            req_data['tool_choice'] = {'type': 'function',
                                       'function': {'name': _achoice['name']}}
        elif _t == 'auto':
            req_data['tool_choice'] = 'auto'

    # 请求参数治理：max_tokens 上限 / temperature/top_p 范围
    from .. import parampolicy as _pp
    _ok, _why = _pp.validate(body)
    if not _ok:
        return jsonify({'type': 'error',
                        'error': {'type': 'invalid_request_error',
                                  'message': f'invalid parameter: {_why}'}}), 400

    is_stream = req_data['stream']
    queue = await task_manager.get_queue(owner)

    # ---- 非流式 ----
    if not is_stream:
        future = asyncio.Future()
        task_data = {'stream': False, 'future': future, 'apikey_obj': api_key_obj,
                     'req_data': req_data, 'price_multiplier': _mult, 'key_hash': _key_hash}
        await queue.put(task_data)
        try:
            result = await future
        except ValueError as e:
            # 余额不足/预算超限 -> 402；参数类错误仍 400。
            # Anthropic 错误体只有固定几种 type，这里沿用 invalid_request_error，
            # 额外附 code 供客户端区分。
            _meta = error_meta(e)
            _err = {'type': 'invalid_request_error', 'message': str(e)}
            if _meta.get('code'):
                _err['code'] = _meta['code']
            return jsonify({'type': 'error', 'error': _err}), error_status(e)
        except Exception:
            logging.exception("claude messages error")
            return jsonify({'type': 'error',
                            'error': {'type': 'api_error',
                                      'message': 'Service temporarily unavailable'}}), 500
        return jsonify(_openai_to_anthropic(result, model, input_text_len)), 200

    # ---- 流式：OpenAI chunk 流 → Anthropic 事件流 ----
    # 客户端中断沿用标准语义（断开 SSE 连接），worker 侧据此立刻关闭上游。
    cancel_event = asyncio.Event()
    chunk_queue = asyncio.Queue()
    task_data = {'stream': True, 'chunk_queue': chunk_queue, 'apikey_obj': api_key_obj,
                 'req_data': req_data, 'price_multiplier': _mult, 'key_hash': _key_hash,
                 'cancel_event': cancel_event}
    await queue.put(task_data)

    msg_id = 'msg_' + secrets.token_hex(12)
    created = int(time.time())

    async def generate():
        keepalive_timeout = 15
        finished = False
        try:
            yield _sse('message_start', {
                'type': 'message_start',
                'message': {'id': msg_id, 'type': 'message', 'role': 'assistant',
                            'model': model, 'content': [], 'stop_reason': None,
                            'stop_sequence': None,
                            'usage': {'input_tokens': _approx_tokens('x' * input_text_len),
                                      'output_tokens': 0}}})
            yield _sse('content_block_start', {
                'type': 'content_block_start', 'index': 0,
                'content_block': {'type': 'text', 'text': ''}})
            out_text = ''
            out_tokens = 0
            tool_calls_seen = False
            while True:
                try:
                    ctype, cdata = await asyncio.wait_for(chunk_queue.get(), timeout=keepalive_timeout)
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                    continue
                if ctype == 'done':
                    break
                if ctype == 'cancelled':
                    # 被打断：按 Anthropic 事件序列正常收尾，客户端不会挂在半截
                    finished = True
                    yield _sse('content_block_stop', {'type': 'content_block_stop', 'index': 0})
                    yield _sse('message_delta', {
                        'type': 'message_delta',
                        'delta': {'stop_reason': 'end_turn', 'stop_sequence': None},
                        'usage': {'output_tokens': out_tokens}})
                    yield _sse('message_stop', {'type': 'message_stop'})
                    return
                if ctype == 'error':
                    finished = True
                    yield _sse('error', {'type': 'error',
                                         'error': {'type': 'api_error', 'message': str(cdata)}})
                    return
                chunk = cdata or {}
                c0 = (chunk.get('choices') or [{}])[0] or {}
                delta = c0.get('delta') or {}
                d = delta.get('content')
                if d:
                    out_text += d
                    out_tokens = _approx_tokens(out_text)
                    yield _sse('content_block_delta', {
                        'type': 'content_block_delta', 'index': 0,
                        'delta': {'type': 'text_delta', 'text': d}})
                # 双向翻译层把结构化动作 JSON 翻译成 OpenAI delta.tool_calls，
                # 这里再映射成 Anthropic tool_use 事件，否则流式工具调用会丢。
                for tc in (delta.get('tool_calls') or []):
                    if not isinstance(tc, dict):
                        continue
                    tool_calls_seen = True
                    fn = tc.get('function') or {}
                    idx = tc.get('index')
                    if idx is None:
                        idx = 1
                    else:
                        idx = int(idx) + 1
                    yield _sse('content_block_start', {
                        'type': 'content_block_start', 'index': idx,
                        'content_block': {'type': 'tool_use',
                                          'id': tc.get('id') or ('toolu_' + secrets.token_hex(8)),
                                          'name': fn.get('name') or '', 'input': {}}})
                    if fn.get('arguments'):
                        yield _sse('content_block_delta', {
                            'type': 'content_block_delta', 'index': idx,
                            'delta': {'type': 'input_json_delta',
                                      'partial_json': fn['arguments']}})
                        yield _sse('content_block_stop', {
                            'type': 'content_block_stop', 'index': idx})
            yield _sse('content_block_stop', {'type': 'content_block_stop', 'index': 0})
            _final_reason = 'tool_use' if tool_calls_seen else 'end_turn'
            yield _sse('message_delta', {
                'type': 'message_delta',
                'delta': {'stop_reason': _final_reason, 'stop_sequence': None},
                'usage': {'output_tokens': out_tokens}})
            yield _sse('message_stop', {'type': 'message_stop'})
            finished = True
        finally:
            if not finished:
                cancel_event.set()

    return Response(generate(), mimetype='text/event-stream')
