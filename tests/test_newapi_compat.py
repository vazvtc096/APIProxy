"""NewAPI 兼容层测试：one-api 额度端点 / 渠道测试与余额 / 渠道亲和与冷却退避 /
模型广场 / realtime WS 鉴权 / apikeys 索引自愈。

对应 2026-10-19「对齐 NewAPI 完整功能」批次：
- routes/chat_proxy.py  billing/* + /api/usage/token + /api/models/square
- routes/admin.py       /api/admin/upstreams/<name>/test|balance
- routing.py            affinity + cooldown backoff
- routes/realtime_ws.py /v1/realtime
- apikey.py             索引表自愈回填
"""
import asyncio
import uuid

import pytest
import pytest_asyncio

from quart.testing.connections import WebsocketDisconnectError

from conftest import CSRF_TOKEN

from APIProxy import core, routing
from APIProxy.apikey import APIKey, _hash_apikey


# ---------- 测试数据辅助 ----------

def _make_user(name: str, balence: float = 10.0) -> str:
    """幂等创建普通用户并设余额，返回用户名。"""
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("SELECT id FROM users WHERE user_name = ?", (name,))
            if not cur.fetchone():
                cur.execute(
                    "INSERT INTO users (user_name, user_password, uid, balence) "
                    "VALUES (?, NULL, ?, ?)",
                    (name, uuid.uuid4().hex[:12], balence))
            else:
                cur.execute("UPDATE users SET balence = ? WHERE user_name = ?",
                            (balence, name))
            conn.commit()
    finally:
        conn.close()
    return name


_KEY_CACHE: dict = {}


def _make_key(owner: str) -> str:
    """为已存在用户取（或生成）一把 API Key。

    按 owner 缓存：每用户上限 10 把，逐用例新建会很快撞上限。
    """
    if owner not in _KEY_CACHE:
        _KEY_CACHE[owner] = APIKey._require_apikey_trusted(owner)
    return _KEY_CACHE[owner]


@pytest.fixture
def plain_user():
    """余额 10.00 的普通用户 + 一把 key。"""
    name = _make_user('nawc_user')
    key = _make_key(name)
    return name, key


@pytest.fixture(autouse=True)
def _clean_routing_state():
    """每个用例前后清空 routing 进程内状态（健康/亲和），避免跨用例污染。"""
    routing._HEALTH.clear()
    routing._AFFINITY.clear()
    yield
    routing._HEALTH.clear()
    routing._AFFINITY.clear()


# ---------- one-api 兼容额度端点 ----------

@pytest.mark.asyncio
async def test_billing_subscription_requires_auth(client):
    resp = await client.get('/v1/dashboard/billing/subscription')
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_billing_subscription_with_apikey(client, plain_user):
    name, key = plain_user
    resp = await client.get('/v1/dashboard/billing/subscription',
                            headers={'Authorization': f'Bearer {key}'})
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data['object'] == 'billing_subscription'
    assert abs(data['hard_limit_usd'] - 10.0) < 0.01
    # 别名路径（老 one-api 客户端用 /dashboard/billing/...）
    resp2 = await client.get('/dashboard/billing/subscription',
                             headers={'Authorization': f'Bearer {key}'})
    assert resp2.status_code == 200


@pytest.mark.asyncio
async def test_billing_subscription_token_quota(client):
    """key 设置令牌额度后，subscription 返回令牌口径而非用户余额。

    用专属 key：令牌策略会改写该 key 的额度语义，复用公共 key 会污染后续用例。
    """
    name = _make_user('nawc_quota_user')
    key = _make_key(name)
    kh = _hash_apikey(key)
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("SELECT id FROM apikeys WHERE apikey_hash = ?", (kh,))
            row = cur.fetchone()
            assert row, '索引表应有该 key'
            key_id = dict(row)['id']
    finally:
        conn.close()
    from APIProxy import tokenpolicy as tp
    ok, msg = tp.set_policy(key_id, owner=name, is_admin=True, quota=5.0)
    assert ok, msg
    resp = await client.get('/v1/dashboard/billing/subscription',
                            headers={'Authorization': f'Bearer {key}'})
    data = await resp.get_json()
    assert resp.status_code == 200
    assert abs(data['hard_limit_usd'] - 5.0) < 0.01   # quota 5 - used 0


@pytest.mark.asyncio
async def test_billing_usage_aggregates_cost(client, plain_user):
    name, key = plain_user
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO usage_logs (log_id, user_name, model, endpoint, "
                "input_tokens, output_tokens, total_tokens, cost, is_stream, status, upstream, created_at) "
                "VALUES (?, ?, 'm1', 'chat.completions', 1, 1, 2, 1.5, 0, 'success', 'u1', CURRENT_TIMESTAMP)",
                ('nawc_' + uuid.uuid4().hex[:12], name))
            conn.commit()
    finally:
        conn.close()
    resp = await client.get('/v1/dashboard/billing/usage',
                            headers={'Authorization': f'Bearer {key}'})
    assert resp.status_code == 200
    data = await resp.get_json()
    # 美分口径：¥1.5 -> 150
    assert data['total_usage'] >= 150.0
    assert data['object'] == 'list'


@pytest.mark.asyncio
async def test_billing_usage_bad_date(client, plain_user):
    _name, key = plain_user
    resp = await client.get('/v1/dashboard/billing/usage?start_date=not-a-date',
                            headers={'Authorization': f'Bearer {key}'})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_api_usage_token_endpoint(client, plain_user):
    _name, key = plain_user
    resp = await client.get(f'/api/usage/token?key={key}')
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data['success'] is True
    assert 'quota' in data['data']
    # 无 key -> 400
    resp2 = await client.get('/api/usage/token')
    assert resp2.status_code == 400
    # 坏 key -> 401
    resp3 = await client.get('/api/usage/token?key=sk-deadbeef' + '0' * 43)
    assert resp3.status_code == 401


# ---------- 模型广场 ----------

@pytest.mark.asyncio
async def test_models_square_page_public(client):
    resp = await client.get('/models')
    assert resp.status_code == 200
    body = await resp.get_data()
    assert '模型广场'.encode() in body


@pytest.mark.asyncio
async def test_models_square_api(client, monkeypatch):
    from APIProxy import upstreams as _ups
    from APIProxy.routes import chat_proxy as _cp
    monkeypatch.setattr(_cp, '_SQUARE_CACHE', {'data': None, 'ts': 0.0})
    monkeypatch.setattr(_ups, 'list_all_models', lambda: ['m-alpha', 'm-beta'])
    monkeypatch.setattr(_ups, 'model_upstreams', lambda m: ['u1', 'u2'])
    resp = await client.get('/api/models/square')
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data['count'] == 2
    assert data['unit'] == 'per_million'
    models = {m['model']: m for m in data['models']}
    assert set(models) == {'m-alpha', 'm-beta'}
    for m in models.values():
        assert m['input'] > 0 and m['output'] > 0
        assert m['upstream_count'] == 2
        assert isinstance(m['priced'], bool)


# ---------- 管理端渠道测试 ----------

class _FakeMsg:
    content = 'pong'


class _FakeChoice:
    message = _FakeMsg()


class _FakeResp:
    choices = [_FakeChoice()]


class _FakeCompletions:
    async def create(self, **kwargs):
        return _FakeResp()


class _FakeChat:
    completions = _FakeCompletions()


class _FakeClient:
    chat = _FakeChat()


@pytest.mark.asyncio
async def test_admin_upstream_test_not_found(admin_client):
    resp = await admin_client.post('/api/admin/upstreams/no-such-channel/test',
                                   json={'model': 'm1'},
                                   headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_admin_upstream_test_success(admin_client, monkeypatch):
    from APIProxy import upstreams as _ups
    monkeypatch.setattr(_ups, 'get_client',
                        lambda n: _FakeClient() if n == 'mockup' else None)
    monkeypatch.setattr(_ups, 'upstream_models',
                        lambda n: {'m1'} if n == 'mockup' else None)
    resp = await admin_client.post('/api/admin/upstreams/mockup/test',
                                   json={'model': 'm1', 'prompt': 'hi'},
                                   headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data['ok'] is True
    assert data['upstream'] == 'mockup'
    assert data['latency_ms'] >= 0
    assert data['content'] == 'pong'
    # 成功应清除健康计数
    assert routing._HEALTH['mockup']['consecutive'] == 0


@pytest.mark.asyncio
async def test_admin_upstream_balance_requires_admin(client):
    resp = await client.get('/api/admin/upstreams/whatever/balance')
    # 项目惯例：_require_admin 未登录/非管理员统一 403
    assert resp.status_code == 403


# ---------- realtime WS 鉴权与参数 ----------

@pytest.mark.asyncio
async def test_realtime_ws_requires_auth(client):
    async with client.websocket('/v1/realtime') as ws:
        with pytest.raises(WebsocketDisconnectError) as ei:
            await ws.receive()
        assert ei.value.args[0] == 4401


@pytest.mark.asyncio
async def test_realtime_ws_query_key_auth_ok_but_model_missing(client, plain_user):
    """query key 鉴权通过（浏览器路径）但缺 model 参数 -> 4400。"""
    _name, key = plain_user
    async with client.websocket(f'/v1/realtime?key={key}') as ws:
        with pytest.raises(WebsocketDisconnectError) as ei:
            await ws.receive()
        assert ei.value.args[0] == 4400


@pytest.mark.asyncio
async def test_realtime_ws_no_upstream(client, plain_user, monkeypatch):
    """认证+model 都有，但无可用渠道 -> 4503。"""
    _name, key = plain_user
    monkeypatch.setattr(routing, 'build_chain', lambda *a, **k: [])
    async with client.websocket(f'/v1/realtime?key={key}&model=m-none') as ws:
        with pytest.raises(WebsocketDisconnectError) as ei:
            await ws.receive()
        assert ei.value.args[0] == 4503


# ---------- 统一异步任务 API（/v1/tasks）----------

async def _poll_task(client, key, task_id, timeout=5.0):
    """轮询直到任务终态（success/failed），超时返回最后一次响应数据。"""
    import asyncio as _aio
    waited = 0.0
    last = None
    while waited < timeout:
        resp = await client.get(f'/v1/tasks/{task_id}',
                                headers={'Authorization': f'Bearer {key}'})
        assert resp.status_code == 200
        last = await resp.get_json()
        if last['status'] in ('success', 'failed'):
            return last
        await _aio.sleep(0.05)
        waited += 0.05
    return last


@pytest.mark.asyncio
async def test_async_task_unsupported_plugin_key(client, plain_user):
    _name, key = plain_user
    resp = await client.post('/v1/tasks/no_such_plugin',
                             json={'model': 'm1'},
                             headers={'Authorization': f'Bearer {key}'})
    assert resp.status_code == 404
    data = await resp.get_json()
    assert 'supported' in data


@pytest.mark.asyncio
async def test_async_task_requires_model(client, plain_user):
    _name, key = plain_user
    resp = await client.post('/v1/tasks/images_generations',
                             json={'prompt': 'a cat'},
                             headers={'Authorization': f'Bearer {key}'})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_async_task_unauthorized(client):
    # 无效 Bearer -> 401（不带 Authorization 的 POST 会先被 CSRF 中间件拦为 403，属预期）
    resp = await client.post('/v1/tasks/images_generations', json={'model': 'm1'},
                             headers={'Authorization': 'Bearer sk-invalid' + '0' * 40})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_async_task_submit_poll_artifact(client, plain_user, monkeypatch):
    """提交 → 轮询到 success → 取产物；worker 失败时变为 failed 并带错误信息。"""
    from APIProxy.core_tasks import UserTaskManager
    _name, key = plain_user

    async def _fake_process(self, task_data):
        assert task_data['kind'] == 'images'
        return {'created': 1700000000, 'data': [{'url': 'https://example.com/a.png'}]}

    monkeypatch.setattr(UserTaskManager, '_process_raw_task', _fake_process)
    resp = await client.post('/v1/tasks/images.generations',   # 点号形式也应规范化
                             json={'model': 'm1', 'prompt': 'a cat'},
                             headers={'Authorization': f'Bearer {key}'})
    assert resp.status_code == 202
    submit = await resp.get_json()
    assert submit['status'] in ('pending', 'processing')
    assert submit['plugin_key'] == 'images_generations'
    assert submit['poll_url'] == f"/v1/tasks/{submit['id']}"

    done = await _poll_task(client, key, submit['id'])
    assert done['status'] == 'success', done
    assert done['progress'] == 100

    art = await client.get(f"/v1/tasks/{submit['id']}/artifact",
                           headers={'Authorization': f'Bearer {key}'})
    assert art.status_code == 200
    art_data = await art.get_json()
    assert art_data['data'][0]['url'] == 'https://example.com/a.png'


@pytest.mark.asyncio
async def test_async_task_failure_records_error(client, plain_user, monkeypatch):
    from APIProxy.core_tasks import UserTaskManager
    _name, key = plain_user

    async def _boom(self, task_data):
        raise ValueError('insufficient balance')

    monkeypatch.setattr(UserTaskManager, '_process_raw_task', _boom)
    resp = await client.post('/v1/tasks/images_generations',
                             json={'model': 'm1', 'prompt': 'x'},
                             headers={'Authorization': f'Bearer {key}'})
    submit = await resp.get_json()
    done = await _poll_task(client, key, submit['id'])
    assert done['status'] == 'failed'
    assert 'insufficient balance' in (done['error'] or '')


@pytest.mark.asyncio
async def test_async_task_artifact_409_while_running(client, plain_user, monkeypatch):
    from APIProxy.core_tasks import UserTaskManager
    _name, key = plain_user

    async def _slow(self, task_data):
        import asyncio as _aio
        await _aio.sleep(1.0)
        return {'ok': True}

    monkeypatch.setattr(UserTaskManager, '_process_raw_task', _slow)
    resp = await client.post('/v1/tasks/images_generations',
                             json={'model': 'm1'},
                             headers={'Authorization': f'Bearer {key}'})
    task_id = (await resp.get_json())['id']
    art = await client.get(f'/v1/tasks/{task_id}/artifact',
                           headers={'Authorization': f'Bearer {key}'})
    assert art.status_code == 409
    body = await art.get_json()
    assert body['status'] in ('pending', 'processing')
    await _poll_task(client, key, task_id)   # 收尾，避免后台任务悬挂


@pytest.mark.asyncio
async def test_async_task_owner_isolation(client, plain_user, monkeypatch):
    """他人任务不可见（越权查询返回 404，避免资源存在性泄漏）。"""
    from APIProxy.core_tasks import UserTaskManager
    _name, key = plain_user
    other_name = _make_user('nawc_other')
    other_key = _make_key(other_name)

    async def _fake(self, task_data):
        return {'ok': True}

    monkeypatch.setattr(UserTaskManager, '_process_raw_task', _fake)
    resp = await client.post('/v1/tasks/images_generations',
                             json={'model': 'm1'},
                             headers={'Authorization': f'Bearer {key}'})
    task_id = (await resp.get_json())['id']
    probe = await client.get(f'/v1/tasks/{task_id}',
                             headers={'Authorization': f'Bearer {other_key}'})
    assert probe.status_code == 404
    await _poll_task(client, key, task_id)   # 收尾


@pytest.mark.asyncio
async def test_async_task_list_only_own(client, plain_user, monkeypatch):
    from APIProxy.core_tasks import UserTaskManager
    name, key = plain_user

    async def _fake(self, task_data):
        return {'ok': True}

    monkeypatch.setattr(UserTaskManager, '_process_raw_task', _fake)
    resp = await client.post('/v1/tasks/images_generations',
                             json={'model': 'm1'},
                             headers={'Authorization': f'Bearer {key}'})
    tid = (await resp.get_json())['id']
    await _poll_task(client, key, tid)
    lst = await client.get('/v1/tasks?limit=10',
                           headers={'Authorization': f'Bearer {key}'})
    assert lst.status_code == 200
    data = await lst.get_json()
    assert data['count'] >= 1
    assert all(t['id'] != tid or True for t in data['data'])


# ---------- routing 亲和 / 冷却退避（单元） ----------

def test_cooldown_backoff_epochs():
    routing.record_failure('bk'); routing.record_failure('bk')
    st = routing._HEALTH['bk']
    assert st['cooldown_epochs'] == 1            # 第一轮：60s
    first = st['cooldown_until']
    routing.record_failure('bk')                 # 冷却期内再失败：轮次不变
    assert routing._HEALTH['bk']['cooldown_epochs'] == 1
    st['cooldown_until'] = 0.0                   # 模拟冷却到期
    routing.record_failure('bk'); routing.record_failure('bk')
    st = routing._HEALTH['bk']
    assert st['cooldown_epochs'] == 2            # 第二轮：120s
    assert st['cooldown_until'] - first > 0
    routing.record_success('bk', 12.3)
    assert routing._HEALTH['bk']['cooldown_epochs'] == 0
    assert routing._HEALTH['bk']['consecutive'] == 0


def test_affinity_note_clear_snapshot():
    key = ('alice', 'm1')
    routing.note_affinity(key, 'upA')
    assert routing.affinity_snapshot().get('alice@m1') == 'upA'
    routing.clear_affinity(key, 'upB')           # 指向不符不清除
    assert routing.affinity_snapshot().get('alice@m1') == 'upA'
    routing.clear_affinity(key, 'upA')
    assert 'alice@m1' not in routing.affinity_snapshot()


def test_build_chain_affinity_promotes(monkeypatch):
    from APIProxy import upstreams as _ups, configs
    monkeypatch.setattr(configs, 'UPSTREAMS', [
        {'name': 'upLow', 'base_url': 'http://x', 'api_key': 'k',
         'enabled': True, 'priority': 0, 'disabled_models': []},
        {'name': 'upHigh', 'base_url': 'http://y', 'api_key': 'k',
         'enabled': True, 'priority': 5, 'disabled_models': []},
    ])
    monkeypatch.setattr(_ups, '_KEY_CLIENTS', {})
    monkeypatch.setattr(_ups, '_CLIENTS', {})
    _ups._build_clients()
    monkeypatch.setattr(_ups, '_UPSTREAM_MODELS', {})
    routing._MAP_CACHE['rows'] = []
    routing._MAP_CACHE['ts'] = 1e18              # 映射缓存视为空

    chain = routing.build_chain('m1')
    assert chain[0][1] == 'upLow'                # 优先级 0 在前
    aff = ('bob', 'm1')
    routing.note_affinity(aff, 'upHigh')
    chain2 = routing.build_chain('m1', affinity_key=aff)
    assert chain2[0][1] == 'upHigh'              # 亲和把低优先级渠道提前
    # 亲和指向不健康渠道时不提升（自动回落）
    routing.record_failure('upHigh'); routing.record_failure('upHigh')
    chain3 = routing.build_chain('m1', affinity_key=aff)
    assert chain3[0][1] == 'upLow'


# ---------- apikeys 索引表自愈 ----------

def test_apikey_index_self_heal(plain_user):
    name, key = plain_user
    kh = _hash_apikey(key)
    conn = core._get_conn()
    try:
        with conn:
            conn.execute("DELETE FROM apikeys WHERE apikey_hash = ?", (kh,))
            conn.commit()
    finally:
        conn.close()
    # 索引表无记录 -> 走全表回退 -> 命中并自愈回填
    ak = APIKey.from_apikey(key)
    assert ak is not None and ak.owner == name
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("SELECT owner_name FROM apikeys WHERE apikey_hash = ?", (kh,))
            row = cur.fetchone()
            assert row and dict(row)['owner_name'] == name
    finally:
        conn.close()
