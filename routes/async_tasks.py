# -*- coding: utf-8 -*-
"""统一异步任务 API（对齐 NewAPI `/v1/tasks/{pluginKey}` + `/v1/tasks/{taskId}`）。

背景：本网关原有 `openai_extra` 的媒体端点全部是**同步阻塞**的——HTTP 连接
必须挂住直到上游返回。视频生成等任务动辄数十秒到分钟级，会：
  1. 撞客户端 / 反代 / 网关自身的超时；
  2. 期间无法查询进度、断线即丢失结果且无法取回。

本模块把这类请求改成「提交即返回 task_id → 轮询状态 → 取产物」的任务制，
但**不重复实现业务**：仍然投递到 `core_tasks.UserTaskManager` 的同一 per-user
串行队列执行（`_process_raw_task`），因此鉴权、模型映射、渠道故障转移、
计费与用量日志完全复用原链路，行为与同步调用等价。

任务记录落在 `async_tasks` 表（迁移 0009_async_tasks）。注意：本网关设计为
**单实例**（instance_lock.py），任务状态可安全放在进程内 Future + 库表；
多实例部署时需另行共享任务存储。

接口形态（与 NewAPI 对齐）：
  POST /v1/tasks/{plugin_key}          -> 202 {"id", "object":"task", "status", ...}
  GET  /v1/tasks/{task_id}             -> {"id","status","progress","result"|"error",...}
  GET  /v1/tasks/{task_id}/artifact    -> 产物原文（成功时 200，未完成时 409）
  GET  /v1/tasks                       -> 自己最近的任务列表
"""
import asyncio
import json
import logging
import uuid

from quart import Blueprint, request, jsonify, session, redirect, render_template

from ..core import async_db_query, _check_rate_limit, _get_conn
from ..core_tasks import task_manager
from .. import tokenpolicy, user_groups
from ..apikey import _hash_apikey
from ..core_auth import _is_admin
from ..cloudflare import get_client_ip
from .openai_extra import _authenticate

async_tasks_bp = Blueprint('async_tasks', __name__)

# plugin_key（可以有 . 或 _，统一规范化为下划线）-> 内部 kind
_TASK_KINDS = {
    'images_generations': 'images',
    'images_edits': 'images_edits',
    'videos_generations': 'videos',
    'audio_speech': 'audio_speech',
    'audio_transcriptions': 'audio_transcriptions',
    'audio_translations': 'audio_translations',
    'completions': 'completions',
    'embeddings': 'embeddings',
    'moderations': 'moderations',
    'rerank': 'rerank',
}

# 停留在待处理/处理中超过该秒数的任务：查询时判定为卡死（进程重启等）并标记失败
_STUCK_AFTER_SECONDS = 1800
_MAX_LIST = 50


def ensure_async_tasks_table():
    """建 async_tasks 表（幂等）。

    Alembic 迁移 0009 负责正式环境的 schema；此处兜底保证 SQLite / 测试环境
    及 smart_init 回退路径下表一定存在（与 apikey.init_apikeys_table 同模式）。
    """
    conn = _get_conn()
    try:
        with conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS async_tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id VARCHAR NOT NULL UNIQUE,
                    owner VARCHAR NOT NULL,
                    plugin_key VARCHAR NOT NULL,
                    kind VARCHAR NOT NULL,
                    model VARCHAR,
                    status VARCHAR DEFAULT 'pending',
                    progress INTEGER DEFAULT 0,
                    result_json TEXT,
                    error VARCHAR,
                    poll_count INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    finished_at TIMESTAMP
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_async_tasks_owner ON async_tasks(owner)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_async_tasks_status ON async_tasks(status)")
    finally:
        try:
            conn.close()
        except Exception:
            pass


ensure_async_tasks_table()


# ---------- 持久化辅助 ----------

def _row_to_dict(row) -> dict:
    d = dict(row)
    result = None
    if d.get('result_json'):
        try:
            result = json.loads(d['result_json'])
        except (ValueError, TypeError):
            result = None
    return {
        'id': d['task_id'],
        'object': 'task',
        'plugin_key': d['plugin_key'],
        'model': d['model'],
        'status': d['status'],
        'progress': int(d['progress'] or 0),
        'result': result,
        'error': d['error'],
        'created_at': d['created_at'],
        'updated_at': d['updated_at'],
        'finished_at': d['finished_at'],
    }


_NOW = object()      # 哨兵：该字段写 SQL 的 CURRENT_TIMESTAMP（由 DB 统一取时间，避免本机时钟偏移）


async def _update_task(task_id: str, **fields):
    """更新任务字段（列白名单，防注入）。"""
    allowed = {'status', 'progress', 'result_json', 'error', 'finished_at'}
    keys = [k for k in fields if k in allowed and fields[k] is not None]
    if not keys:
        return
    now_keys = [k for k in keys if fields[k] is _NOW]
    literal = ', '.join(f"{k} = CURRENT_TIMESTAMP" for k in now_keys)
    binds = [k for k in keys if k not in now_keys]
    parts = ([f"{k} = ?" for k in binds] + ([literal] if literal else [])
             + ["updated_at = CURRENT_TIMESTAMP"])
    params = tuple(fields[k] for k in binds) + (task_id,)
    await async_db_query(f"UPDATE async_tasks SET {', '.join(parts)} WHERE task_id = ?", params)


async def _task_age_seconds(task_id: str) -> float:
    """任务存活秒数（由**数据库**计算，避免时区错判）。

    不能用「本机 time.time() 减 created_at」判定：SQLite 的 CURRENT_TIMESTAMP 是
    **UTC** 文本而 Python 默认按本地时区解析，本机 UTC+8 下刚创建的任务会被算成
    8 小时前，直接被误判为「任务丢失」。故统一由 DB 求差（PG / SQLite 表达式不同）。
    """
    try:
        from .. import db as _db
        if _db.is_postgres():
            sql = ("SELECT EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - created_at)) AS age "
                   "FROM async_tasks WHERE task_id = ?")
        else:
            sql = ("SELECT (julianday(CURRENT_TIMESTAMP) - julianday(created_at)) * 86400.0 AS age "
                   "FROM async_tasks WHERE task_id = ?")
        rows = await async_db_query(sql, (task_id,))
        age = rows[0].get('age') if rows else None
        return float(age) if age is not None else -1.0
    except Exception as e:
        logging.warning(f"async task age check failed: {e}")
        return -1.0     # 无法判定时宁可不触发丢失判定


# ---------- 端点 ----------

@async_tasks_bp.route('/v1/tasks/<plugin_key>', methods=['POST'])
async def submit_async_task(plugin_key):
    """提交异步任务，立即返回 task_id（202）。"""
    allowed, _ = _check_rate_limit('chat')
    if not allowed:
        return jsonify({'error': 'Rate limit exceeded, please slow down'}), 429

    api_key_obj, err = await _authenticate()
    if err:
        return err

    _nkey = (plugin_key or '').strip().replace('.', '_').replace('-', '_')
    kind = _TASK_KINDS.get(_nkey)
    if not kind:
        supported = sorted(_TASK_KINDS)
        return jsonify({'error': f'unsupported task type: {plugin_key}',
                        'supported': supported}), 404

    payload = await request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'error': 'request body must be a JSON object'}), 400
    model = (payload.get('model') or '').strip()
    if not model:
        return jsonify({'error': 'model is required'}), 400

    owner = api_key_obj.owner
    # 用户组模型白名单 + 令牌策略（与同步链路一致的前置校验）
    ok, reason, mult = user_groups.check_model_access(owner, model)
    if not ok:
        return jsonify({'error': reason}), 403
    key_hash = None
    if not getattr(api_key_obj, 'oauth', False):
        # 与同步链路一致：APIKey 路径才查令牌策略（OAuth token 不在 apikeys 表）
        key_hash = _hash_apikey(request.headers.get('Authorization').split(' ', 1)[1])
        tp_ok, tp_reason = tokenpolicy.check_policy(key_hash, get_client_ip(), model)
        if not tp_ok:
            status = 429 if tp_reason.startswith('token rate limit') else 403
            return jsonify({'error': f'token policy rejected: {tp_reason}'}), status

    task_id = 'task_' + uuid.uuid4().hex[:24]
    await async_db_query(
        "INSERT INTO async_tasks (task_id, owner, plugin_key, kind, model, status) "
        "VALUES (?, ?, ?, ?, ?, 'pending')",
        (task_id, owner, _nkey, kind, model))

    # 投递到同一 per-user 串行队列：业务执行与计费完全复用同步链路
    future = asyncio.Future()
    task_data = {
        'kind': kind,
        'stream': False,
        'future': future,
        'apikey_obj': api_key_obj,
        'payload': payload,
        'price_multiplier': mult,
        'key_hash': key_hash,
    }
    queue = await task_manager.get_queue(owner)
    await queue.put(task_data)
    await _update_task(task_id, status='processing', progress=1)

    async def _watch():
        """等待 worker 完成并落库结果 / 错误。"""
        try:
            result = await future
            try:
                blob = json.dumps(result, ensure_ascii=False)
            except (TypeError, ValueError):
                blob = json.dumps({'raw': str(result)})
            await _update_task(task_id, status='success', progress=100,
                               result_json=blob, finished_at=_NOW)
        except Exception as e:
            msg = str(e) or e.__class__.__name__
            # 业务错误（余额不足等）保留原文；系统错误已在 worker 侧脱敏
            await _update_task(task_id, status='failed', error=msg[:500],
                               finished_at=_NOW)

    asyncio.create_task(_watch())

    return jsonify({
        'id': task_id,
        'object': 'task',
        'plugin_key': _nkey,
        'model': model,
        'status': 'processing',
        'progress': 0,
        'poll_url': f'/v1/tasks/{task_id}',
    }), 202


@async_tasks_bp.route('/v1/tasks', methods=['GET'])
async def list_async_tasks():
    """列出自己的最近任务（管理员可全量查看）。"""
    _allow, _ = _check_rate_limit('chat')
    api_key_obj, err = await _authenticate()
    if err:
        return err
    owner = api_key_obj.owner
    is_admin = False
    try:
        is_admin = bool(await _is_admin())
    except Exception:
        is_admin = False
    try:
        limit = min(int(request.args.get('limit') or 20), _MAX_LIST)
    except ValueError:
        limit = 20
    if is_admin:
        rows = await async_db_query(
            "SELECT * FROM async_tasks ORDER BY id DESC LIMIT ?", (limit,))
    else:
        rows = await async_db_query(
            "SELECT * FROM async_tasks WHERE owner = ? ORDER BY id DESC LIMIT ?",
            (owner, limit))
    return jsonify({'object': 'list', 'count': len(rows or []),
                    'data': [_row_to_dict(r) for r in (rows or [])]}), 200


@async_tasks_bp.route('/v1/tasks/<task_id>', methods=['GET'])
async def get_async_task(task_id):
    """轮询任务状态与结果。"""
    api_key_obj, err = await _authenticate()
    if err:
        return err
    rows = await async_db_query("SELECT * FROM async_tasks WHERE task_id = ?", (task_id,))
    if not rows:
        return jsonify({'error': 'task not found'}), 404
    row = dict(rows[0])
    if row['owner'] != api_key_obj.owner:
        try:
            if not await _is_admin():
                return jsonify({'error': 'task not found'}), 404
        except Exception:
            return jsonify({'error': 'task not found'}), 404

    await async_db_query(
        "UPDATE async_tasks SET poll_count = poll_count + 1, "
        "updated_at = CURRENT_TIMESTAMP WHERE task_id = ?", (task_id,))

    data = _row_to_dict(row)
    # 卡死自愈：任务长期停留在 pending/processing（进程重启、Future 丢失）
    if data['status'] in ('pending', 'processing'):
        age = await _task_age_seconds(task_id)
        if age > _STUCK_AFTER_SECONDS:
            _msg = 'task lost: result not available (worker restarted)'
            await _update_task(task_id, status='failed', error=_msg, finished_at=_NOW)
            data['status'] = 'failed'
            data['error'] = _msg
    return jsonify(data), 200


@async_tasks_bp.route('/v1/tasks/<task_id>/artifact', methods=['GET'])
async def get_async_task_artifact(task_id):
    """取回产物原文（成功才可取；未完成返回 409）。"""
    api_key_obj, err = await _authenticate()
    if err:
        return err
    rows = await async_db_query("SELECT * FROM async_tasks WHERE task_id = ?", (task_id,))
    if not rows:
        return jsonify({'error': 'task not found'}), 404
    row = dict(rows[0])
    if row['owner'] != api_key_obj.owner:
        try:
            if not await _is_admin():
                return jsonify({'error': 'task not found'}), 404
        except Exception:
            return jsonify({'error': 'task not found'}), 404
    if row['status'] != 'success' or not row['result_json']:
        return jsonify({'error': f"task not finished: {row['status']}",
                        'status': row['status'],
                        'error_detail': row['error']}), 409
    try:
        return jsonify(json.loads(row['result_json'])), 200
    except (ValueError, TypeError):
        return jsonify({'error': 'artifact is not valid JSON'}), 500


# --------------------------------------------------------------------------
# Web 控制台（session 鉴权，只读）
# --------------------------------------------------------------------------
# /v1/tasks 是给第三方客户端的开放 API，只认 Bearer（API Key / OAuth token）；
# 浏览器登录用 session cookie。给开放 API 加 session 回退会扩大 CSRF 面，
# 所以单独做一层只读包装，仅站内页面使用。后续其它 Bearer-only 功能补页面时
# 沿用这个模式即可。
def _web_task_owner():
    return session.get('user')


@async_tasks_bp.route('/tasks', methods=['GET'])
async def async_tasks_page():
    """异步任务台：查看自己提交的长任务状态与产物。"""
    if not _web_task_owner():
        from ..web_urls import login_redirect_url
        return redirect(login_redirect_url(request))
    return await render_template('tasks.html', user_name=_web_task_owner())


@async_tasks_bp.route('/api/async-tasks', methods=['GET'])
async def web_list_tasks():
    owner = _web_task_owner()
    if not owner:
        return jsonify({'error': 'unauthorized'}), 401
    try:
        limit = min(int(request.args.get('limit') or 20), _MAX_LIST)
    except ValueError:
        limit = 20
    rows = await async_db_query(
        "SELECT * FROM async_tasks WHERE owner = ? ORDER BY id DESC LIMIT ?",
        (owner, limit))
    return jsonify({'object': 'list', 'count': len(rows or []),
                    'data': [_row_to_dict(r) for r in (rows or [])]}), 200


async def _web_task_row(task_id, owner):
    return await async_db_query(
        "SELECT * FROM async_tasks WHERE task_id = ? AND owner = ?",
        (task_id, owner))


@async_tasks_bp.route('/api/async-tasks/<task_id>', methods=['GET'])
async def web_get_task(task_id):
    owner = _web_task_owner()
    if not owner:
        return jsonify({'error': 'unauthorized'}), 401
    rows = await _web_task_row(task_id, owner)
    if not rows:
        return jsonify({'error': 'task not found'}), 404
    return jsonify(_row_to_dict(rows[0])), 200


@async_tasks_bp.route('/api/async-tasks/<task_id>/artifact', methods=['GET'])
async def web_task_artifact(task_id):
    owner = _web_task_owner()
    if not owner:
        return jsonify({'error': 'unauthorized'}), 401
    rows = await _web_task_row(task_id, owner)
    if not rows:
        return jsonify({'error': 'task not found'}), 404
    row = dict(rows[0])
    if row.get('status') != 'success' or not row.get('result_json'):
        return jsonify({'error': f"task not finished: {row.get('status')}"}), 409
    try:
        return jsonify(json.loads(row['result_json'])), 200
    except (ValueError, TypeError):
        return jsonify({'error': 'artifact is not valid JSON'}), 500
