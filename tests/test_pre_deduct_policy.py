"""预扣费判定：按「余额 + 超支额度」放行，结算一律照扣（余额可为负）。

语义（2026-11 修正）：
- `users.max_overdraft` = 余额之外最多还能多用多少（需 `allow_overdraft` 开启）。
- 预扣费：本次花费 > 余额 + 超支额度 → 拒绝（上层返回 402）。这是唯一拦截点。
- 放行后，实际结算（输出费用 / 真实 token 对账差额）一律照扣，余额允许低于
  -超支额度，下一笔预扣费时才重新判定。
"""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from APIProxy import db as db_mod
from APIProxy import subscription
from APIProxy.core_billing import (_atomic_force_deduct_balence,
                                   _atomic_pre_deduct_balence)


@pytest.fixture
def pdb(tmp_path):
    """临时库：users 表（含透支字段）+ 订阅相关表（让 consume_quota 可查）。"""
    path = tmp_path / "prededuct_test.db"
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


_DB = [None]


@pytest.fixture(autouse=True)
def _bind(pdb):
    _DB[0] = pdb
    yield


def _seed(name, balance, allow_od=0, max_od=0.0):
    conn = sqlite3.connect(_DB[0])
    conn.execute(
        "INSERT INTO users (user_name, user_password, balence, uid, email, "
        "allow_overdraft, max_overdraft) VALUES (?,?,?,?,?,?,?)",
        (name, 'x', balance, 'U1', '', allow_od, max_od))
    conn.commit()
    conn.close()


def _bal(name):
    conn = sqlite3.connect(_DB[0])
    row = conn.execute("SELECT balence FROM users WHERE user_name = ?", (name,)).fetchone()
    conn.close()
    return float(row[0])


# ---------- 预扣费：按「余额 + 额度」判定 ----------
def test_rejects_when_no_overdraft():
    """未开透支 + 余额不足 → 拒绝（唯一的拦截点）。"""
    _seed('u_no_od', 0.0, allow_od=0)
    ok, bal, msg = _atomic_pre_deduct_balence('u_no_od', 0.5)
    assert ok is False
    assert '余额不足' in msg
    assert _bal('u_no_od') == 0.0      # 回滚，余额未动


def test_allows_spend_within_allowance():
    """余额 0.10 + 额度 1.00，扣 0.50 → 放行，余额 -0.40（未超额度）。"""
    _seed('u_od', 0.10, allow_od=1, max_od=1.0)
    ok, bal, msg = _atomic_pre_deduct_balence('u_od', 0.50)
    assert ok is True and msg == 'OK'
    assert round(bal, 6) == -0.40
    assert round(_bal('u_od'), 6) == -0.40


def test_rejects_when_over_allowance():
    """余额 0.10 + 额度 1.00，扣 2.00 → 超出可用资金，拒绝。"""
    _seed('u_od_over', 0.10, allow_od=1, max_od=1.0)
    ok, bal, msg = _atomic_pre_deduct_balence('u_od_over', 2.00)
    assert ok is False
    assert '余额不足' in msg and '可超支' in msg
    assert round(_bal('u_od_over'), 6) == 0.10


def test_allowance_zero_means_no_overdraft():
    """开了透支但额度为 0 → 等价于不允许透支。"""
    _seed('u_od_zero', 0.10, allow_od=1, max_od=0.0)
    ok, _bal_out, msg = _atomic_pre_deduct_balence('u_od_zero', 0.50)
    assert ok is False and '余额不足' in msg


def test_allowance_ignored_when_overdraft_disabled():
    """没开透支权限时，即使配了额度也不生效。"""
    _seed('u_od_off', 0.10, allow_od=0, max_od=5.0)
    ok, _bal_out, _msg = _atomic_pre_deduct_balence('u_od_off', 0.50)
    assert ok is False


# ---------- 结算：一律照扣，可低于额度 ----------
def test_force_deduct_goes_negative_beyond_allowance():
    """结算不看额度，直接扣成负数（下一笔预扣费才重新判定）。"""
    _seed('u_settle', 0.0, allow_od=1, max_od=1.0)
    new_bal = _atomic_force_deduct_balence('u_settle', 3.0)
    assert round(new_bal, 6) == -3.0
    assert round(_bal('u_settle'), 6) == -3.0
    # 已低于 -额度 → 下一笔预扣费会被拒
    ok, _b, _m = _atomic_pre_deduct_balence('u_settle', 0.01)
    assert ok is False
