# -*- coding: utf-8 -*-
"""多套餐并存语义测试：全部订阅可见 + 总额度池 + 跨条扣减/退款。

回归背景：订阅另一个套餐后「原来的直接消失」。根因不是删除，而是
展示层 / 计费层各自 LIMIT 1 挑一条，且两处排序规则不同。
"""
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from APIProxy import db as db_mod
from APIProxy import subscription


@pytest.fixture
def mdb(tmp_path):
    path = tmp_path / "multi_sub.db"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE users (user_name TEXT PRIMARY KEY, user_password TEXT, "
                 "balence REAL, balance_micro BIGINT, uid TEXT, email TEXT, "
                 "allow_overdraft REAL DEFAULT 0, "
                 "max_overdraft REAL DEFAULT 0)")
    conn.execute("""CREATE TABLE subscription_plans (
        id TEXT PRIMARY KEY, name TEXT, description TEXT, price REAL, period_days INTEGER,
        quota REAL DEFAULT 0, features TEXT, active INTEGER, created_at TEXT, updated_at TEXT)""")
    conn.execute("""CREATE TABLE user_subscriptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_uid TEXT, user_name TEXT, plan_id TEXT,
        started_at INTEGER, expires_at INTEGER, status TEXT, auto_renew INTEGER,
        quota_granted REAL DEFAULT 0, quota_used REAL DEFAULT 0,
        quota_granted_micro BIGINT, quota_used_micro BIGINT,
        created_at INTEGER, updated_at INTEGER)""")
    conn.commit()
    conn.close()

    orig_get, orig_begin = db_mod.get_conn, db_mod.begin_write

    def fake_get_conn():
        c = sqlite3.connect(str(path))
        c.row_factory = sqlite3.Row
        return c

    db_mod.get_conn = fake_get_conn
    db_mod.begin_write = lambda c: None
    subscription._QUOTA_COLUMNS_OK = True
    yield str(path)
    db_mod.get_conn = orig_get
    db_mod.begin_write = orig_begin


async def _seed_user(name, balance=1000.0):
    await subscription.async_db_query(
        "INSERT INTO users (user_name, user_password, balence, uid, email) VALUES (?,?,?,?,?)",
        (name, 'x', balance, 'U' + name, ''))


async def _seed_plan(pid, price, quota, period=30):
    await subscription.async_db_query(
        "INSERT INTO subscription_plans (id, name, description, price, period_days, quota, "
        "features, active, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (pid, '套餐' + pid, '', price, period, quota, '[]', 1, '', ''))


@pytest.mark.asyncio
async def test_two_plans_coexist_and_message_is_clear(mdb):
    """订第二个套餐不得删第一个，且提示明确是「新增」。"""
    await _seed_user('ann')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)

    ok1, msg1, sub1 = await subscription.subscribe('ann', 'a')
    ok2, msg2, sub2 = await subscription.subscribe('ann', 'b')
    assert ok1 and ok2
    assert '2 个生效订阅' in msg2 and '额度叠加' in msg2
    assert sub2['plan_id'] == 'b'   # 代表性订阅取最近订阅

    rows = await subscription.async_db_query(
        "SELECT plan_id, status FROM user_subscriptions WHERE user_name='ann' ORDER BY id")
    assert [(r['plan_id'], r['status']) for r in rows] == [('a', 'active'), ('b', 'active')]


@pytest.mark.asyncio
async def test_get_active_subscriptions_returns_all(mdb):
    await _seed_user('ben')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('ben', 'a')
    await subscription.subscribe('ben', 'b')
    subs = await subscription.get_active_subscriptions('ben')
    assert len(subs) == 2
    assert {s['plan_id'] for s in subs} == {'a', 'b'}
    assert all('quota_left' in s for s in subs)


@pytest.mark.asyncio
async def test_quota_pool_sums_all_subscriptions(mdb):
    await _seed_user('cyd')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('cyd', 'a')
    await subscription.subscribe('cyd', 'b')
    pool = await subscription.get_quota_pool('cyd')
    assert pool['count'] == 2
    assert pool['granted'] == 150.0
    assert pool['used'] == 0.0
    assert pool['left'] == 150.0
    assert len(pool['subscriptions']) == 2


@pytest.mark.asyncio
async def test_consume_spans_multiple_subscriptions(mdb):
    """一次扣费跨两条订阅，旧实现只会扣「剩余最多」的一条。"""
    await _seed_user('dee')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('dee', 'a')
    await subscription.subscribe('dee', 'b')

    covered = subscription.consume_quota('dee', 50.0)
    assert abs(covered - 50.0) < 1e-6
    pool = await subscription.get_quota_pool('dee')
    assert abs(pool['used'] - 50.0) < 1e-6
    assert abs(pool['left'] - 100.0) < 1e-6
    # 先消耗先到期的那条
    rows = await subscription.async_db_query(
        "SELECT plan_id, quota_used FROM user_subscriptions WHERE user_name='dee' ORDER BY id")
    assert float(rows[0]['quota_used']) == 30.0
    assert float(rows[1]['quota_used']) == 20.0


@pytest.mark.asyncio
async def test_consume_exhausts_pool_then_stops(mdb):
    await _seed_user('eve')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('eve', 'a')
    await subscription.subscribe('eve', 'b')
    assert abs(subscription.consume_quota('eve', 200.0) - 150.0) < 1e-6
    pool = await subscription.get_quota_pool('eve')
    assert pool['left'] == 0.0


@pytest.mark.asyncio
async def test_refund_spans_multiple_subscriptions(mdb):
    await _seed_user('fay')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('fay', 'a')
    await subscription.subscribe('fay', 'b')
    subscription.consume_quota('fay', 50.0)
    back = subscription.refund_quota('fay', 50.0)
    assert abs(back - 50.0) < 1e-6
    pool = await subscription.get_quota_pool('fay')
    assert pool['used'] == 0.0 and pool['left'] == 150.0


@pytest.mark.asyncio
async def test_refund_never_exceeds_used(mdb):
    await _seed_user('gus')
    await _seed_plan('a', 10.0, 30.0)
    await subscription.subscribe('gus', 'a')
    subscription.consume_quota('gus', 10.0)
    assert abs(subscription.refund_quota('gus', 999.0) - 10.0) < 1e-6


@pytest.mark.asyncio
async def test_representative_subscription_is_most_recent(mdb):
    """旧实现按 expires_at DESC 取到期最晚的，会让刚订的套餐看起来没生效。"""
    await _seed_user('hal')
    await _seed_plan('long', 10.0, 0.0, period=365)
    await _seed_plan('short', 10.0, 0.0, period=30)
    await subscription.subscribe('hal', 'long')
    await subscription.subscribe('hal', 'short')
    rep = await subscription.get_active_subscription('hal')
    assert rep['plan_id'] == 'short'


@pytest.mark.asyncio
async def test_expired_subscription_excluded_from_pool(mdb):
    await _seed_user('ivy')
    await _seed_plan('a', 10.0, 30.0)
    await subscription.subscribe('ivy', 'a')
    past = int(time.time()) - 10
    await subscription.async_db_query(
        "UPDATE user_subscriptions SET expires_at = ? WHERE user_name='ivy'", (past,))
    pool = await subscription.get_quota_pool('ivy')
    assert pool['count'] == 0 and pool['left'] == 0.0


@pytest.mark.asyncio
async def test_cancelled_subscription_excluded_from_pool(mdb):
    await _seed_user('jon')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('jon', 'a')
    await subscription.subscribe('jon', 'b')
    row = await subscription.async_db_query(
        "SELECT id FROM user_subscriptions WHERE user_name='jon' AND plan_id='a'", fetch_one=True)
    await subscription.cancel_subscription('jon', row['id'])
    pool = await subscription.get_quota_pool('jon')
    assert pool['count'] == 1 and pool['left'] == 120.0
    # 另一条不受影响
    subs = await subscription.get_active_subscriptions('jon')
    assert [s['plan_id'] for s in subs] == ['b']


@pytest.mark.asyncio
async def test_cancel_without_id_only_cancels_one(mdb):
    """不带 sub_id 的取消不能把并存套餐全部清掉（这正是「原来的消失」的危险路径）。"""
    await _seed_user('lee')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('lee', 'a')
    await subscription.subscribe('lee', 'b')

    await subscription.cancel_subscription('lee')
    rows = await subscription.async_db_query(
        "SELECT plan_id, status FROM user_subscriptions WHERE user_name='lee' ORDER BY id")
    statuses = [r['status'] for r in rows]
    assert statuses.count('active') == 1 and statuses.count('cancelled') == 1
    # 默认只取消最近订阅的那条
    assert rows[1]['status'] == 'cancelled'


@pytest.mark.asyncio
async def test_cancel_explicit_all_cancels_everything(mdb):
    await _seed_user('mae')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('mae', 'a')
    await subscription.subscribe('mae', 'b')
    await subscription.cancel_subscription('mae', all_subscriptions=True)
    pool = await subscription.get_quota_pool('mae')
    assert pool['count'] == 0


@pytest.mark.asyncio
async def test_renew_returns_the_renewed_subscription(mdb):
    """先订 A、再订 B、再续期 A 时，返回值必须是 A 而不是更近订阅的 B。"""
    await _seed_user('nix')
    await _seed_plan('a', 10.0, 30.0)
    await _seed_plan('b', 20.0, 120.0)
    await subscription.subscribe('nix', 'a')
    await subscription.subscribe('nix', 'b')
    ok, msg, sub = await subscription.subscribe('nix', 'a')
    assert ok and '续期' in msg
    assert sub['plan_id'] == 'a'


@pytest.mark.asyncio
async def test_retired_plan_still_counts(mdb):
    """套餐下架后，已购订阅与额度不应因 INNER JOIN 而凭空消失。"""
    await _seed_user('kim')
    await _seed_plan('old', 10.0, 30.0)
    await subscription.subscribe('kim', 'old')
    await subscription.async_db_query("DELETE FROM subscription_plans WHERE id='old'")
    subs = await subscription.get_active_subscriptions('kim')
    assert len(subs) == 1 and subs[0]['plan_name'] == 'old'
    pool = await subscription.get_quota_pool('kim')
    assert pool['left'] == 30.0
