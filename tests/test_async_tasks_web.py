"""异步任务台（Web 包装层）：登录、归属隔离、产物状态。

/v1/tasks 是 Bearer-only 开放 API；/api/async-tasks 是给站内页面的 session 只读包装。
"""
import uuid

import pytest
from conftest import ADMIN_USER

from APIProxy import db
from APIProxy.routes.async_tasks import ensure_async_tasks_table


def _insert(owner, status='success', result_json=None):
    task_id = 'task_' + uuid.uuid4().hex[:12]
    conn = db.get_conn()
    try:
        with conn:
            conn.execute(
                "INSERT INTO async_tasks "
                "(task_id, owner, plugin_key, kind, model, status, progress, result_json, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)",
                (task_id, owner, 'videos_generations', 'videos', 'demo-model',
                 status, 100, result_json))
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return task_id


def _cleanup(*task_ids):
    conn = db.get_conn()
    try:
        with conn:
            for tid in task_ids:
                conn.execute("DELETE FROM async_tasks WHERE task_id = ?", (tid,))
    finally:
        try:
            conn.close()
        except Exception:
            pass


@pytest.mark.asyncio
async def test_tasks_page_requires_login(client):
    resp = await client.get('/tasks')
    assert resp.status_code in (302, 303)
    assert '/login' in resp.headers.get('Location', '')


@pytest.mark.asyncio
async def test_web_api_requires_login(client):
    for url in ('/api/async-tasks', '/api/async-tasks/task_x',
                '/api/async-tasks/task_x/artifact'):
        resp = await client.get(url)
        assert resp.status_code == 401, url


@pytest.mark.asyncio
async def test_list_returns_only_own_tasks(admin_client):
    ensure_async_tasks_table()
    mine = _insert(ADMIN_USER, status='success', result_json='{"url":"demo"}')
    other = _insert('somebody_else')
    try:
        resp = await admin_client.get('/api/async-tasks')
        assert resp.status_code == 200
        data = await resp.get_json()
        ids = [t['id'] for t in data['data']]
        assert mine in ids
        assert other not in ids
    finally:
        _cleanup(mine, other)


@pytest.mark.asyncio
async def test_detail_and_artifact(admin_client):
    ensure_async_tasks_table()
    tid = _insert(ADMIN_USER, status='success', result_json='{"url":"https://example.com/a.mp4"}')
    try:
        detail = await admin_client.get('/api/async-tasks/' + tid)
        assert detail.status_code == 200
        body = await detail.get_json()
        assert body['id'] == tid and body['status'] == 'success'

        artifact = await admin_client.get('/api/async-tasks/' + tid + '/artifact')
        assert artifact.status_code == 200
        assert (await artifact.get_json())['url'].endswith('a.mp4')
    finally:
        _cleanup(tid)


@pytest.mark.asyncio
async def test_cannot_read_others_task(admin_client):
    ensure_async_tasks_table()
    other = _insert('somebody_else')
    try:
        for suffix in ('', '/artifact'):
            resp = await admin_client.get('/api/async-tasks/' + other + suffix)
            assert resp.status_code == 404, suffix
    finally:
        _cleanup(other)


@pytest.mark.asyncio
async def test_artifact_conflict_when_unfinished(admin_client):
    ensure_async_tasks_table()
    tid = _insert(ADMIN_USER, status='processing')
    try:
        resp = await admin_client.get('/api/async-tasks/' + tid + '/artifact')
        assert resp.status_code == 409
    finally:
        _cleanup(tid)
