# -*- coding: utf-8 -*-
"""调用模型（Playground）：面向普通登录用户的对话式模型调试台。

- 页面 /playground（登录即可，非管理员接口）；
- 会话持久化在 playground_conversations / playground_messages（见 playground_chat.py）；
- 聊天端点把「系统提示词 + 持久上下文 + 本条输入」打包为 chat messages，
  提交到 task_manager 全链路队列（映射 / 负载均衡 / 计费 / 参数治理照常生效），
  并把上游流式响应解包为 SSE 转发，结束后回填 assistant 消息与计费明细。
"""
import asyncio
import json
import logging
import time

from quart import Blueprint, request, session, jsonify, Response, render_template, redirect, url_for

from ..core import task_manager, async_db_query, _is_user_banned
from ..core_rate_limit import _check_rate_limit
from .. import configs
from .. import playground_chat as pg

playground_bp = Blueprint('playground', __name__)
logger = logging.getLogger(__name__)


def compose_system_prompt(custom_prompt='', file_context='', env_prompt=None):
    """组合对话发送时的 system 内容：平台身份 + 会话自定义 + 本次附件。

    平台身份由服务端配置注入，客户端改不了；会话自定义提示词随后可覆盖/补充人设。
    附件仅本次注入、不落库。返回空串表示无需 system 消息。
    """
    if env_prompt is None:
        env_prompt = str((getattr(configs, 'PLAYGROUND', None) or {}).get('env_prompt') or '')
    env = str(env_prompt or '').strip()
    custom = str(custom_prompt or '').strip()
    parts = []
    if env:
        parts.append(env)
    if custom:
        parts.append(custom)
    out = "\n\n".join(parts)
    fc = str(file_context or '').strip()
    if fc:
        out = (out + "\n\n以下是用户随消息提供的附件内容：\n" + fc[:60000]).strip()
    return out.strip()


def _current_user():
    user = session.get('user')
    return str(user) if user else None


# 活跃流式请求的中断句柄：request_id -> (user, asyncio.Event, created_ts)。
# 说明：「停止生成」在协议层就是客户端断开 SSE（OpenAI/Anthropic 都是这个语义，
# 没有独立的 cancel 端点）。这里的注册表只为浏览器页面提供一条显式通道——
# 点停止时不必依赖服务端及时感知连接断开，直接置位即可立刻收手上游。
_STREAM_CANCELS = {}
_STREAM_CANCEL_TTL = 900.0


def _sweep_stream_cancels():
    """清理超时未注销的句柄（异常路径漏 pop 时兜底，避免字典无限增长）。"""
    now = time.time()
    for rid, ent in list(_STREAM_CANCELS.items()):
        if now - ent[2] > _STREAM_CANCEL_TTL:
            _STREAM_CANCELS.pop(rid, None)


# ============================================================================
# 页面
# ============================================================================
@playground_bp.route('/playground')
async def playground_page():
    if 'user' not in session:
        return redirect(url_for('login_page'))
    return await render_template('playground.html')


# ============================================================================
# 会话 CRUD
# ============================================================================
@playground_bp.route('/api/playground/models', methods=['GET'])
async def api_playground_models():
    """调用模型页的模型列表：附带每个模型的模态与思考能力。"""
    from .. import upstreams
    ids = list(getattr(upstreams, "_ALL_MODELS", []) or [])
    if not ids:
        try:
            ids = await upstreams.refresh_models()
        except Exception as e:
            logger.warning(f"playground models refresh failed: {e}")
            ids = []
    out = []
    for m in sorted(set(ids)):
        caps = upstreams.model_capabilities(m)
        out.append({
            "id": m,
            "modalities": caps.get("modalities") or ["text"],
            "thinking": bool(caps.get("thinking")),
            "thinking_efforts": caps.get("thinking_efforts") or [],
        })
    return jsonify({"data": out}), 200


@playground_bp.route('/api/playground/conversations', methods=['GET'])
async def api_list_conversations():
    user = _current_user()
    if not user:
        return jsonify({'error': 'Not logged in'}), 401
    rows = await asyncio.to_thread(pg.list_conversations, user)
    return jsonify({'conversations': rows})


@playground_bp.route('/api/playground/conversations', methods=['POST'])
async def api_create_conversation():
    user = _current_user()
    if not user:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json(silent=True) or {}
    conv_id = await asyncio.to_thread(
        pg.create_conversation,
        user,
        title=str(data.get('title') or '新对话'),
        model=str(data.get('model') or ''),
        system_prompt=str(data.get('system_prompt') or ''))
    conv = await asyncio.to_thread(pg.get_conversation, conv_id, user)
    return jsonify({'conversation': conv})


@playground_bp.route('/api/playground/conversations/<int:conv_id>', methods=['POST'])
async def api_update_conversation(conv_id: int):
    user = _current_user()
    if not user:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json(silent=True) or {}
    ok = await asyncio.to_thread(
        pg.update_conversation, conv_id, user,
        data.get('title'), data.get('model'), data.get('system_prompt'))
    if not ok:
        return jsonify({'error': 'Conversation not found'}), 404
    conv = await asyncio.to_thread(pg.get_conversation, conv_id, user)
    return jsonify({'conversation': conv})


@playground_bp.route('/api/playground/conversations/<int:conv_id>', methods=['DELETE'])
async def api_delete_conversation(conv_id: int):
    user = _current_user()
    if not user:
        return jsonify({'error': 'Not logged in'}), 401
    ok = await asyncio.to_thread(pg.delete_conversation, conv_id, user)
    if not ok:
        return jsonify({'error': 'Conversation not found'}), 404
    return jsonify({'ok': True})


@playground_bp.route('/api/playground/conversations/<int:conv_id>/messages', methods=['GET'])
async def api_list_messages(conv_id: int):
    user = _current_user()
    if not user:
        return jsonify({'error': 'Not logged in'}), 401
    conv = await asyncio.to_thread(pg.get_conversation, conv_id, user)
    if not conv:
        return jsonify({'error': 'Conversation not found'}), 404
    limit = request.args.get('limit', type=int) or 50
    before_id = request.args.get('before_id', type=int)
    # 多取一条用于判断是否还有更早的消息
    msgs = await asyncio.to_thread(pg.list_messages, conv_id, limit + 1, True, before_id)
    has_more = len(msgs) > limit
    if has_more:
        msgs = msgs[1:]
    total = await asyncio.to_thread(pg.count_messages, conv_id)
    return jsonify({'messages': msgs, 'has_more': has_more, 'total': total, 'conversation': conv})


@playground_bp.route('/api/playground/conversations/<int:conv_id>/clear', methods=['POST'])
async def api_clear_conversation(conv_id: int):
    user = _current_user()
    if not user:
        return jsonify({'error': 'Not logged in'}), 401
    ok = await asyncio.to_thread(pg.clear_messages, conv_id, user)
    if not ok:
        return jsonify({'error': 'Conversation not found'}), 404
    return jsonify({'ok': True})


# ============================================================================
# 聊天（打包上下文 -> 全链路队列 -> 解包流式响应）
# ============================================================================
def _extract_delta_text(chunk: dict) -> str:
    """从上游 chunk 里解包增量文本（兼容 delta / message / 非标准结构）。"""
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
        if isinstance(msg, dict) and msg.get('content'):
            return str(msg['content'])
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


def _extract_full_text(result: dict) -> str:
    try:
        choices = (result or {}).get('choices') or []
        if choices:
            msg = choices[0].get('message') or {}
            if msg.get('content'):
                return str(msg['content'])
            if msg.get('tool_calls'):
                from ..tool_translate import tool_calls_as_text
                return tool_calls_as_text(msg['tool_calls'])
    except Exception:
        pass
    return ''


async def _last_usage(user: str, retries: int = 10, interval: float = 0.2):
    """取最近一条用量日志。流式路径 done 标记先于计费落库，短暂重试规避竞态。"""
    for i in range(retries):
        log = await async_db_query(
            "SELECT model, input_tokens, output_tokens, cost, upstream FROM usage_logs "
            "WHERE user_name = ? ORDER BY id DESC LIMIT 1", (user,))
        if log:
            return dict(log[0])
        if i < retries - 1:
            await asyncio.sleep(interval)
    return None


@playground_bp.route('/api/playground/chat/stop', methods=['POST'])
async def api_chat_stop():
    """停止正在生成的回答（浏览器页面便利端点，等价于客户端断开连接）。

    只置位中断事件：worker 关闭上游、按已产生内容结算、把部分回答落库，
    与「客户端直接 abort」走完全相同的收尾路径。
    """
    user = _current_user()
    if not user:
        return jsonify({'error': 'Not logged in'}), 401
    allowed, _ = _check_rate_limit('chat')
    if not allowed:
        return jsonify({'error': 'Rate limit exceeded, please slow down'}), 429
    data = await request.get_json(silent=True) or {}
    rid = str(data.get('request_id') or '').strip()
    if not rid:
        return jsonify({'ok': False, 'error': 'request_id 必填'}), 400
    _sweep_stream_cancels()
    ent = _STREAM_CANCELS.get(rid)
    if not ent or ent[0] != user:
        # 会话归属校验：别人的 request_id 一律按不存在处理
        return jsonify({'ok': False, 'error': 'request not found'}), 404
    ent[1].set()
    return jsonify({'ok': True}), 200


@playground_bp.route('/api/playground/chat', methods=['POST'])
async def api_chat():
    user = _current_user()
    if not user:
        return jsonify({'error': 'Not logged in'}), 401

    # 限流（对齐 /v1/chat/completions）
    allowed, _ = _check_rate_limit('chat')
    if not allowed:
        return jsonify({'error': 'Rate limit exceeded, please slow down'}), 429

    data = await request.get_json(silent=True) or {}
    conv_id = data.get('conversation_id')
    raw_content = data.get('content')
    if isinstance(raw_content, list):
        content = raw_content          # 多模态：[{type:'text'}, {type:'image_url'}, ...]
    else:
        content = str(raw_content or '').strip()
    stream = bool(data.get('stream', True))
    if not conv_id:
        return jsonify({'error': 'conversation_id 必填'}), 400
    if not content:
        return jsonify({'error': '消息内容不能为空'}), 400

    # 会话归属校验
    conv = await asyncio.to_thread(pg.get_conversation, int(conv_id), user)
    if not conv:
        return jsonify({'error': 'Conversation not found'}), 404
    conv_id = int(conv['id'])

    model = str(data.get('model') or conv.get('model') or '').strip()
    if not model:
        return jsonify({'error': '请先选择模型'}), 400

    # 落库用户消息 + 组包上下文（系统提示词 + 持久历史，含本条）
    await asyncio.to_thread(pg.add_message, conv_id, 'user', content, model)
    if not (conv.get('title') or '').strip() or conv.get('title') == '新对话':
        _title_src = content if isinstance(content, str) else next(
            (str(p.get('text') or '') for p in content
             if isinstance(p, dict) and p.get('type') == 'text'), '')
        await asyncio.to_thread(pg.update_conversation, conv_id, user,
                                (_title_src.strip()[:40] or '[附件]'), None, None)
    if model != (conv.get('model') or ''):
        await asyncio.to_thread(pg.update_conversation, conv_id, user, None, model, None)
    # 平台身份 + 会话自定义 + 本次附件，统一组包（附件不落库）
    _sys_prompt = compose_system_prompt(
        conv.get('system_prompt'), data.get('file_context'))
    messages = await asyncio.to_thread(pg.build_context_messages, conv_id, _sys_prompt)

    # 组包为 OpenAI chat.completions 形状，委托标准 /v1 链路（session 身份复用，billing 记在 user 名下）
    req_data = {'model': model, 'stream': stream, 'messages': messages}
    for k in ('temperature', 'top_p', 'max_tokens', 'reasoning_effort', 'tools'):
        if data.get(k) is not None:
            req_data[k] = data[k]

    sess_key = type('SessKey', (), {'owner': user, 'oauth': True})()
    from .chat_proxy import _dispatch_chat

    if stream:
        # 中断句柄：前端「停止生成」带 request_id 调 /api/playground/chat/stop
        rid = str(data.get('request_id') or '').strip()
        cancel_event = asyncio.Event()
        if rid:
            _sweep_stream_cancels()
            _STREAM_CANCELS[rid] = (user, cancel_event, time.time())

        def _release():
            if rid:
                _STREAM_CANCELS.pop(rid, None)

        # 流式：透传上游 SSE，结束后落库 assistant 消息 + 计费明细（__pg_meta__ 事件）
        async def _on_done(text):
            _release()
            extra = None
            if text:
                try:
                    await asyncio.to_thread(pg.add_message, conv_id, 'assistant', text, model)
                except Exception as e:
                    logging.error(f"playground save assistant failed: {e}")
            try:
                meta = await _last_usage(user)
                if meta:
                    meta['conversation_id'] = conv_id
                    extra = f"data: {json.dumps({'__pg_meta__': meta}, default=str)}\n\n"
            except Exception:
                pass
            return extra

        async def _on_cancel(text):
            # 被打断：已生成的部分照常落库，避免「点了停止，回答就整段没了」。
            # 计费由 worker 按已产生内容结算，这里不重复处理。
            _release()
            if text:
                try:
                    await asyncio.to_thread(pg.add_message, conv_id, 'assistant', text, model)
                except Exception as e:
                    logging.error(f"playground save partial assistant failed: {e}")

        dispatch = await _dispatch_chat(user, req_data, sess_key, on_done=_on_done,
                                        on_cancel=_on_cancel, cancel_event=cancel_event)
        if not dispatch['stream']:
            # 前置校验（封禁/模型白名单/参数治理）在流建立前就失败：按普通错误返回
            _release()
            return jsonify(dispatch['error']), dispatch['status']
        return dispatch['response']

    # 非流式：状态码 + 错误体原样透传（对齐 /v1，不做 playground 私有魔数）
    dispatch = await _dispatch_chat(user, req_data, sess_key)
    if dispatch['status'] != 200:
        return jsonify(dispatch['error']), dispatch['status']

    result = dispatch['result']
    acc = _extract_full_text(result)
    if not acc:
        try:
            acc = str((((result or {}).get('choices') or [{}])[0].get('message') or {}).get('reasoning_content') or '')
        except Exception:
            acc = ''
    if acc:
        await asyncio.to_thread(pg.add_message, conv_id, 'assistant', acc, model)
    meta = await _last_usage(user)
    if meta:
        meta['conversation_id'] = conv_id
    return jsonify({'result': result, 'assistant_text': acc,
                    'conversation_id': conv_id, 'last_usage': meta})
