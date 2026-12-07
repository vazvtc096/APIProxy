"""用量口径回归：`input_tokens`/`output_tokens` 是**字符数**，不是 token。

历史 bug：`/api/usage/summary` 直接 `SUM(input_tokens)`/`SUM(output_tokens)`
当 token 展示，而 `core_billing._record_usage_log` 往里写的是
`len(input_text)`（字符数）。实测同一批数据虚高 2.2~2.6 倍
（英文/JSON 可到 3~4 倍），用户看到「用量不对」。

修正口径：真实 token（`real_prompt_tokens`/`real_completion_tokens`，上游
usage 实测）优先，未捕获到实测的旧记录回退字符估算；字符原值另以
`input_chars`/`output_chars` 返回备查。
"""
import uuid

import pytest
import pytest_asyncio

from APIProxy import core
from APIProxy.core_docs import _usage_daily, _usage_daily_by_model
from APIProxy import cache_store

USER = 'usage_units_user'
MODEL = 'unit-model'


def _make_user(name: str) -> str:
    """幂等创建用户，返回 uid。"""
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("SELECT uid FROM users WHERE user_name = ?", (name,))
            row = cur.fetchone()
            if row:
                return row[0] if not isinstance(row, dict) else row['uid']
            uid = uuid.uuid4().hex[:12]
            cur.execute(
                "INSERT INTO users (user_name, user_password, uid, balence) "
                "VALUES (?, NULL, ?, 0)", (name, uid))
            conn.commit()
            return uid
    finally:
        conn.close()


def _insert(name: str, in_chars: int, out_chars: int,
            real_in=None, real_out=None, cost: float = 0.0):
    """插入一条用量日志（字符口径 + 可选真实 token）。"""
    conn = core._get_conn()
    try:
        with conn:
            conn.execute(
                """INSERT INTO usage_logs
                   (log_id, user_name, model, input_tokens, output_tokens, total_tokens,
                    cost, real_prompt_tokens, real_completion_tokens)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ('ul_test_' + uuid.uuid4().hex[:10], name, MODEL,
                 in_chars, out_chars, in_chars + out_chars, cost, real_in, real_out))
            conn.commit()
    finally:
        conn.close()


@pytest.fixture(autouse=True)
def _reset_rows():
    """每个用例前后清掉本文件专属用户的数据（避免累计干扰断言）。"""
    _make_user(USER)
    _purge()
    yield
    _purge()


def _purge():
    conn = core._get_conn()
    try:
        with conn:
            conn.execute("DELETE FROM usage_logs WHERE user_name = ?", (USER,))
            conn.commit()
    finally:
        conn.close()
    # 汇总接口按 user+days 缓存 15s，跨用例会读到上一轮的 payload
    try:
        cache_store.cache_delete_pattern(f"usage:summary:{USER}:*")
    except Exception:
        pass


@pytest_asyncio.fixture
async def usage_client(app):
    """带普通用户会话的 client（/api/usage/summary 需要登录态）。"""
    uid = _make_user(USER)
    async with app.test_app() as test_app:
        c = test_app.test_client()
        session_id = core._create_session_sync(USER, uid, 'pytest/1.0', '127.0.0.1')
        async with c.session_transaction() as sess:
            sess['user'] = USER
            sess['session_id'] = session_id
            sess['uid'] = uid
        yield c


# ---------- 用例 ----------

@pytest.mark.asyncio
async def test_summary_prefers_real_tokens(usage_client):
    """填了真实 token 的行按真实 token 计，未填的按字符兜底。"""
    _insert(USER, 1000, 500, real_in=300, real_out=200, cost=0.01)   # 实测
    _insert(USER, 800, 400, real_in=None, real_out=None, cost=0.02)   # 无实测

    resp = await usage_client.get('/api/usage/summary?days=2')
    assert resp.status_code == 200
    t = (await resp.get_json())['total']

    assert t['input_tokens'] == 300 + 800, t        # 实测 300 + 字符兜底 800
    assert t['output_tokens'] == 200 + 400, t
    assert t['tokens'] == 1700, t
    # 字符原值仍可查（历史报表口径）
    assert t['input_chars'] == 1800, t
    assert t['output_chars'] == 900, t
    # 只有 1 条拿到上游实测
    assert t['measured_requests'] == 1, t
    assert t['requests'] == 2, t


@pytest.mark.asyncio
async def test_summary_model_rows_use_real_tokens(usage_client):
    """按模型聚合同样走真实 token 口径。"""
    _insert(USER, 1000, 500, real_in=300, real_out=200)
    resp = await usage_client.get('/api/usage/summary?days=2')
    assert resp.status_code == 200
    models = {m['model']: m for m in (await resp.get_json())['models']}
    assert models[MODEL]['tokens'] == 500, models[MODEL]


@pytest.mark.asyncio
async def test_daily_series_uses_real_tokens():
    """每日趋势与堆叠图的数据源（_usage_daily / _usage_daily_by_model）同口径。"""
    _insert(USER, 1000, 500, real_in=300, real_out=200)
    _insert(USER, 800, 400)

    daily = await _usage_daily(USER, days=2)
    assert daily['tokens'][-1] == 1700, daily['tokens']

    md = await _usage_daily_by_model(USER, days=2)
    assert md['tokens'][MODEL][-1] == 1700, md['tokens']


def test_dashboard_labels_match_units():
    """前端标签不能把区间消费写成「本月消费」，也不能丢掉口径提示钩子。"""
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        'templates', 'dashboard.html')
    html = open(path, encoding='utf-8').read()
    assert 'usageCostLabel' in html          # 消费卡片标签由 JS 按天数改写
    assert 'measured_requests' in html       # token 卡片带实测/估算说明
