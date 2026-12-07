"""订阅额度（quota）权益测试：授予 / 优先消耗 / 退款回退 / 续期重置 / 端到端扣费。

额度语义（迁移 0011）：
- 扣费先扣订阅额度，不足部分再扣余额
- 退款先还回额度，不退成余额（否则赠金可被套现成可提现余额）
- quota = 0 或没有生效订阅时，行为与引入额度前完全一致
"""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from APIProxy import db as db_mod
from APIProxy import subscription
from APIProxy.core_billing import (_atomic_pre_deduct_balence,
                                   _atomic_force_deduct_balence,
                                   _atomic_refund_charge)


@pytest.fixture
def qdb(tmp_path):
    """带额度列的临时库（模拟已跑迁移 0011 的库）。"""
    path = tmp_path / "quota_test.db"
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


async def _seed_user(name, balance, uid='U1'):
    await subscription.async_db_query(
        "INSERT INTO users (user_name, user_password, balence, uid, email) VALUES (?,?,?,?,?)",
        (name, 'x', balance, uid, ''))


async def _seed_plan(pid, price, quota, period=30):
    await subscription.async_db_query(
        "INSERT INTO subscription_plans (id, name, description, price, period_days, quota, "
        "features, active, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (pid, pid, '', price, period, quota, '[]', 1, '', ''))


def _balance(name):
    c = db_mod.get_conn()
    try:
        row = c.execute("SELECT balence FROM users WHERE user_name = ?", (name,)).fetchone()
        return float(row['balence'] or 0.0)
    finally:
        c.close()


def _used(name):
    c = db_mod.get_conn()
    try:
        row = c.execute("SELECT quota_used FROM user_subscriptions WHERE user_name = ?",
                        (name,)).fetchone()
        return float(row['quota_used'] or 0.0)
    finally:
        c.close()


@pytest.mark.asyncio
async def test_subscribe_grants_quota(qdb):
    """订阅后授予额度：扣余额 + quota_granted 落库、quota_used 为 0。"""
    await _seed_user('alice', 100.0)
    await _seed_plan('std', 30.0, 30.0)
    ok, msg, sub = await subscription.subscribe('alice', 'std')
    assert ok, msg
    assert float(sub['quota_granted']) == 30.0
    assert float(sub['quota_used']) == 0.0
    assert _balance('alice') == 70.0


@pytest.mark.asyncio
async def test_consume_quota_covers_without_touching_balance(qdb):
    """额度充足时全额覆盖，余额不动。"""
    await _seed_user('bob', 50.0)
    await _seed_plan('std', 30.0, 30.0)
    await subscription.subscribe('bob', 'std')
    covered = subscription.consume_quota('bob', 10.0)
    assert covered == 10.0
    assert _used('bob') == 10.0
    assert _balance('bob') == 20.0      # 只被订阅费扣掉 30，调用费没动余额


@pytest.mark.asyncio
async def test_consume_quota_partial_cover(qdb):
    """额度不足时按剩余额度覆盖，返回覆盖金额供调用方扣余额。"""
    await _seed_user('carol', 100.0)
    await _seed_plan('std', 30.0, 10.0)
    await subscription.subscribe('carol', 'std')
    assert subscription.consume_quota('carol', 4.0) == 4.0
    assert subscription.consume_quota('carol', 10.0) == 6.0   # 只剩 6
    assert subscription.consume_quota('carol', 5.0) == 0.0    # 已耗尽
    assert _used('carol') == 10.0


@pytest.mark.asyncio
async def test_consume_quota_no_subscription(qdb):
    """没有生效订阅时不覆盖（返回 0），行为与旧版一致。"""
    await _seed_user('dave', 10.0)
    assert subscription.consume_quota('dave', 5.0) == 0.0


@pytest.mark.asyncio
async def test_refund_quota_never_inflates_balance(qdb):
    """退款必须还回额度而不是余额 —— 否则赠金可套现。"""
    await _seed_user('erin', 100.0)
    await _seed_plan('std', 30.0, 30.0)
    await subscription.subscribe('erin', 'std')
    bal_after_sub = _balance('erin')            # 70.0
    subscription.consume_quota('erin', 12.0)
    assert _used('erin') == 12.0

    back = subscription.refund_quota('erin', 12.0)
    assert back == 12.0
    assert _used('erin') == 0.0
    assert _balance('erin') == bal_after_sub     # 余额未被退款抬高


@pytest.mark.asyncio
async def test_refund_quota_clamped_at_used(qdb):
    """退款额不得超过已用额度（防凭空造额度）。"""
    await _seed_user('frank', 100.0)
    await _seed_plan('std', 30.0, 30.0)
    await subscription.subscribe('frank', 'std')
    subscription.consume_quota('frank', 5.0)
    assert subscription.refund_quota('frank', 50.0) == 5.0
    assert _used('frank') == 0.0


@pytest.mark.asyncio
async def test_pre_deduct_uses_quota_first(qdb):
    """端到端：预扣费优先用额度，额度覆盖时余额不动。"""
    await _seed_user('grace', 100.0)
    await _seed_plan('std', 30.0, 30.0)
    await subscription.subscribe('grace', 'std')
    bal = _balance('grace')                      # 70.0
    ok, _new, msg = _atomic_pre_deduct_balence('grace', 8.0)
    assert ok, msg
    assert _used('grace') == 8.0
    assert _balance('grace') == bal


@pytest.mark.asyncio
async def test_pre_deduct_falls_back_to_balance(qdb):
    """端到端：额度耗尽后回归纯余额扣费。"""
    await _seed_user('henry', 100.0)
    await _seed_plan('std', 30.0, 5.0)
    await subscription.subscribe('henry', 'std')
    bal = _balance('henry')                      # 70.0
    ok, new_bal, msg = _atomic_pre_deduct_balence('henry', 20.0)
    assert ok, msg
    assert _used('henry') == 5.0                 # 额度吃满
    assert abs(_balance('henry') - (bal - 15.0)) < 1e-6


@pytest.mark.asyncio
async def test_pre_deduct_rolls_back_quota_on_insufficient_balance(qdb):
    """余额不足被拒时，同一事务内的额度扣减必须一并回滚（不能白扣额度）。"""
    await _seed_user('ivan', 30.0)
    await _seed_plan('std', 30.0, 5.0)
    await subscription.subscribe('ivan', 'std')  # 余额归零
    ok, _bal, msg = _atomic_pre_deduct_balence('ivan', 20.0)
    assert not ok
    assert '余额不足' in msg
    assert _used('ivan') == 0.0                  # 额度未被扣掉


@pytest.mark.asyncio
async def test_force_deduct_and_refund_roundtrip(qdb):
    """强制扣费走额度，退款原路退回额度。"""
    await _seed_user('jack', 100.0)
    await _seed_plan('std', 30.0, 30.0)
    await subscription.subscribe('jack', 'std')
    bal = _balance('jack')
    _atomic_force_deduct_balence('jack', 7.0)
    assert _used('jack') == 7.0
    assert _balance('jack') == bal
    _atomic_refund_charge('jack', 7.0)
    assert _used('jack') == 0.0
    assert _balance('jack') == bal


@pytest.mark.asyncio
async def test_renew_resets_quota(qdb):
    """续期进入新周期：额度重置为套餐额度，上周期未用完的不结转。"""
    await _seed_user('kate', 200.0)
    await _seed_plan('std', 30.0, 30.0)
    await subscription.subscribe('kate', 'std')
    subscription.consume_quota('kate', 12.0)
    assert _used('kate') == 12.0
    ok, msg, _sub = await subscription.subscribe('kate', 'std')
    assert ok and '续期' in msg
    assert _used('kate') == 0.0
    sub = await subscription.get_active_subscription('kate')
    assert float(sub['quota_granted']) == 30.0


@pytest.mark.asyncio
async def test_zero_quota_plan_behaves_as_before(qdb):
    """quota=0 的套餐（含默认的 free）完全不参与计费。"""
    await _seed_user('leo', 50.0)
    await _seed_plan('free', 0.0, 0.0)
    await subscription.subscribe('leo', 'free')
    assert subscription.consume_quota('leo', 10.0) == 0.0
    ok, new_bal, msg = _atomic_pre_deduct_balence('leo', 10.0)
    assert ok, msg
    assert abs(new_bal - 40.0) < 1e-6
