# -*- coding: utf-8 -*-
"""OpenAI Realtime API WebSocket 代理（/v1/realtime，对齐 NewAPI Realtime 转发）。

链路：客户端 WS --(网关认证/计费)--> 上游 wss://<upstream>/v1/realtime?model=...

- 认证：Authorization: Bearer <APIKey/OAuth>（非浏览器客户端）；浏览器 WS
  无法自定义 header，回退 query 参数 key / api_key（OpenAI 生态通行做法）。
- 渠道选择：复用 routing.build_chain（健康优先 + 优先级/权重），逐候选尝试
  建连，全部失败返回 4503。
- 计费：response.done 事件携带真实 usage（input/output/cached_tokens），
  按 token 口径计费（音频/工具流无字符口径可言）+ 记 usage_logs +
  令牌额度累计。余额跌破「余额 + 超支额度」时主动断开，防无限欠费。
- 双向泵：两个协程互转发，任一侧断开即清理另一侧。
"""
import asyncio
import json
import logging

from quart import Blueprint, websocket

from ..core import async_db_query, _check_rate_limit, _is_user_banned
from .. import oauth, routing, pricing, configs
from ..apikey import APIKey, _hash_apikey
from .. import user_groups, tokenpolicy
from ..core_billing import _atomic_force_deduct_balence, _record_usage_log
from ..cloudflare import get_client_ip_ws

realtime_bp = Blueprint('realtime_ws', __name__)

_CLOSE_UNAUTHORIZED = 4401
_CLOSE_FORBIDDEN = 4403
_CLOSE_BAD_REQUEST = 4400
_CLOSE_NO_UPSTREAM = 4503
_CLOSE_PAYMENT_REQUIRED = 4402


def _realtime_cost(model: str, upstream_name: str, in_tok, out_tok, cached_tok) -> float:
    """Realtime 按 token 计费（缓存命中输入按 cache_hit_ratio 折扣，复用定价链）。

    Realtime 不受 TOKEN_BILLING.enabled 开关约束（音频流没有字符口径可回退，
    token 是唯一可行口径）；只复用其 cache_hit_ratio 配置。
    """
    tb = getattr(configs, 'TOKEN_BILLING', None) or {}
    try:
        ratio = min(max(float(tb.get('cache_hit_ratio', 0.1) or 0.1), 0.0), 1.0)
    except (TypeError, ValueError):
        ratio = 0.1
    rin = max(0, int(in_tok or 0))
    rout = max(0, int(out_tok or 0))
    chit = min(max(0, int(cached_tok or 0)), rin)
    eff_in = (rin - chit) + chit * ratio
    in_price, out_price = pricing.resolve_price(model, upstream_name)
    return round((eff_in * in_price + rout * out_price) / 1_000_000.0, 6)


def _extract_realtime_usage(event: dict):
    """从 response.done 事件提取 (input_tokens, output_tokens, cached_tokens)。"""
    try:
        usage = ((event or {}).get('response') or {}).get('usage') or {}
        details = usage.get('input_token_details') or {}
        return (usage.get('input_tokens'), usage.get('output_tokens'),
                details.get('cached_tokens') or 0)
    except Exception:
        return (None, None, 0)


async def _realtime_auth():
    """WS 握手认证：Bearer header 优先，query key/api_key 兜底。
    返回 (api_key_obj, token_str) 或 (None, None)。"""
    token_str = None
    auth = websocket.headers.get('Authorization')
    if auth and auth.startswith('Bearer '):
        token_str = auth.split(' ', 1)[1].strip()
    if not token_str:
        from urllib.parse import parse_qs
        qs = parse_qs(websocket.query_string.decode('utf-8', 'replace') or '')
        token_str = (qs.get('key') or qs.get('api_key') or [''])[0].strip()
    if not token_str:
        return None, None
    try:
        return APIKey.from_apikey(token_str), token_str
    except Exception:
        pass
    oauth_info = await oauth.validate_bearer(async_db_query, token_str)
    if oauth_info and 'api' in oauth_info['scope'].split():
        return (type('OAuthKey', (), {'owner': oauth_info['user_name'], 'oauth': True})(),
                token_str)
    return None, None


async def _precheck(api_key_obj, model: str, token_str: str):
    """连接前校验：封禁 / 用户组白名单 / 令牌策略 / 余额。
    返回 (price_multiplier, key_hash, error_close_code, error_reason)。"""
    owner = api_key_obj.owner
    users = await async_db_query("SELECT * FROM users WHERE user_name = ?", (owner,))
    if not users:
        return None, None, _CLOSE_UNAUTHORIZED, 'user not found'
    is_banned, ban_msg = await _is_user_banned(users[0])
    if is_banned:
        return None, None, _CLOSE_FORBIDDEN, f'Account banned: {ban_msg}'
    allowed, reason, mult = user_groups.check_model_access(owner, model)
    if not allowed:
        return None, None, _CLOSE_FORBIDDEN, reason
    key_hash = None
    if not getattr(api_key_obj, 'oauth', False) and token_str:
        # 仅 APIKey 路径查令牌策略（OAuth token 不在 apikeys 表）
        key_hash = _hash_apikey(token_str)
        ok, tp_reason = tokenpolicy.check_policy(key_hash, get_client_ip_ws(), model)
        if not ok:
            return None, None, _CLOSE_FORBIDDEN, f'token policy rejected: {tp_reason}'
    # 余额预检：realtime 长连接无预扣点，按「余额 + 超支额度」判定能否接入
    balence = float(users[0].get('balence') or 0.0)
    allow_od = bool(users[0].get('allow_overdraft'))
    allowance = float(users[0].get('max_overdraft') or 0.0) if allow_od else 0.0
    if balence < -max(0.0, allowance) - 1e-9:
        return None, None, _CLOSE_PAYMENT_REQUIRED, 'Insufficient balance'
    return mult, key_hash, None, None


def _upstream_ws_url(base_url: str, mapped_model: str) -> str:
    """base_url(http/https) -> ws(s)://<host>/v1/realtime?model=<mapped>"""
    ws_base = (base_url or '').strip().rstrip('/')
    if ws_base.startswith('https://'):
        ws_base = 'wss://' + ws_base[len('https://'):]
    elif ws_base.startswith('http://'):
        ws_base = 'ws://' + ws_base[len('http://'):]
    elif ws_base.startswith(('ws://', 'wss://')):
        pass
    else:
        ws_base = 'wss://' + ws_base
    from urllib.parse import quote
    return f"{ws_base}/v1/realtime?model={quote(mapped_model or '')}"


@realtime_bp.websocket('/v1/realtime')
async def realtime_proxy():
    api_key_obj, token_str = await _realtime_auth()
    if api_key_obj is None:
        await websocket.accept()
        await websocket.close(_CLOSE_UNAUTHORIZED, 'Invalid API key or OAuth access token')
        return
    owner = api_key_obj.owner

    # 地域限制：WS 不经过 before_request，需在握手阶段单独判定
    try:
        from .. import geo_restriction as _geo
        if _geo.is_enabled():
            _ip = get_client_ip_ws()
            _remote = str(getattr(websocket, 'remote_addr', '') or '')
            _loc = _geo.resolve_location_ws(websocket.headers, _remote, _ip)
            _verdict = _geo.check(_ip, '/v1/realtime', location=_loc)
            if _verdict.get('reason') == 'unknown' and _geo.online_enabled():
                _loc = await _geo.resolve_location_for_check(
                    _ip, headers=websocket.headers, remote=_remote)
                _verdict = _geo.check(_ip, '/v1/realtime', location=_loc)
            if not _verdict.get('allowed'):
                logging.warning(f"地域限制拒绝 WS：country={_loc.get('country') or 'unknown'} "
                                f"region={_loc.get('region') or '-'} "
                                f"reason={_verdict.get('reason')} client_ip={_ip}")
                await websocket.accept()
                await websocket.close(_CLOSE_FORBIDDEN, 'Not available in your region')
                return
    except Exception as e:
        logging.error(f"realtime geo restriction check failed: {e}")

    # WS 路由无 request 上下文，认证后按用户标识限流（复用 chat 配额档）
    allowed, _ = _check_rate_limit('chat', key=f"user:{owner}")
    if not allowed:
        await websocket.accept()
        await websocket.close(4429, 'Rate limit exceeded')
        return

    from urllib.parse import parse_qs
    qs = parse_qs(websocket.query_string.decode('utf-8', 'replace') or '')
    model = (qs.get('model') or [''])[0].strip()
    if not model:
        await websocket.accept()
        await websocket.close(_CLOSE_BAD_REQUEST, 'model query parameter is required')
        return

    mult, key_hash, err_code, err_reason = await _precheck(api_key_obj, model, token_str)
    if err_code:
        await websocket.accept()
        await websocket.close(err_code, err_reason)
        return

    chain = routing.build_chain(model)
    if not chain:
        await websocket.accept()
        await websocket.close(_CLOSE_NO_UPSTREAM,
                              f"No available upstream for model '{model}'")
        return

    try:
        from websockets.asyncio.client import connect as _ws_connect
    except ImportError:
        await websocket.accept()
        await websocket.close(1011, 'realtime proxy disabled: websockets library missing')
        return

    upstream_ws = None
    upstream_name = None
    last_err = None
    for client, cand_name, mapped_model in chain:
        cand_cfg = {}
        for u in configs.UPSTREAMS:
            if u.get('name') == cand_name:
                cand_cfg = u
                break
        cand_url = _upstream_ws_url(cand_cfg.get('base_url') or '', mapped_model)
        try:
            upstream_ws = await asyncio.wait_for(
                _ws_connect(cand_url,
                            additional_headers={'Authorization': f'Bearer {cand_cfg.get("api_key") or ""}'}),
                timeout=20)
            upstream_name = cand_name
            routing.record_success(cand_name, 0.0)   # 建连成功即清除该渠道失败计数
            break
        except Exception as e:
            routing.record_failure(cand_name)
            last_err = e
            continue
    if upstream_ws is None:
        await websocket.accept()
        await websocket.close(_CLOSE_NO_UPSTREAM, f'Upstream realtime connect failed: {last_err}')
        return

    await websocket.accept()
    logging.info(f"realtime ws open: user={owner} model={model} upstream={upstream_name}")

    async def _bill_response_done(event: dict):
        """response.done 事件计费：真实 usage 扣费 + 日志 + 令牌额度累计。"""
        try:
            real_in, real_out, cached = _extract_realtime_usage(event)
            if real_in is None and real_out is None:
                return
            cost = _realtime_cost(model, upstream_name, real_in, real_out, cached)
            _mult = float(mult or 1.0)
            if _mult != 1.0:
                cost = round(cost * _mult, 6)
            if cost > 0:
                await asyncio.to_thread(_atomic_force_deduct_balence, owner, cost)
            if key_hash:
                try:
                    await asyncio.to_thread(tokenpolicy.accrue_usage, key_hash, cost)
                except Exception:
                    pass
            await _record_usage_log(
                owner, model, '', '', cost, True, upstream_name,
                endpoint='realtime',
                real_prompt_tokens=real_in, real_completion_tokens=real_out,
                real_cache_hit_tokens=cached)
            # 欠费保护：跌破「余额 + 超支额度」才断开（防长连接无限欠费）
            rows = await async_db_query(
                "SELECT balence, allow_overdraft, max_overdraft FROM users WHERE user_name = ?",
                (owner,))
            bal = float((rows[0] or {}).get('balence') or 0.0) if rows else 0.0
            allow_od = bool((rows[0] or {}).get('allow_overdraft')) if rows else False
            allowance = (float((rows[0] or {}).get('max_overdraft') or 0.0)
                         if allow_od else 0.0)
            if bal < -max(0.0, allowance) - 1e-9:
                await websocket.close(_CLOSE_PAYMENT_REQUIRED, 'Insufficient balance')
                raise asyncio.CancelledError()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logging.error(f"realtime billing failed for {owner}: {e}")

    async def _pump_upstream_to_client():
        async for raw in upstream_ws:
            if isinstance(raw, bytes):
                await websocket.send(raw)
                continue
            await websocket.send(str(raw))
            # 计费钩子：解析 response.done（透传原文不受影响）
            try:
                event = json.loads(raw)
                if isinstance(event, dict) and event.get('type') == 'response.done':
                    await _bill_response_done(event)
            except (ValueError, TypeError):
                pass

    async def _pump_client_to_upstream():
        async for msg in websocket:
            await upstream_ws.send(msg)   # str/bytes 均原样转发

    tasks = [asyncio.create_task(_pump_upstream_to_client()),
             asyncio.create_task(_pump_client_to_upstream())]
    try:
        _done, _pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in _pending:
            t.cancel()
        # 传播首个完成任务的异常（若有），让日志可见
        for t in _done:
            exc = t.exception()
            if exc and not isinstance(exc, (asyncio.CancelledError, ConnectionError)):
                logging.warning(f"realtime pump error ({owner}): {exc}")
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        try:
            await upstream_ws.close()
        except Exception:
            pass
        logging.info(f"realtime ws closed: user={owner} model={model} upstream={upstream_name}")
