# -*- coding: utf-8 -*-
"""多订阅并存时，对外 billing 端点必须按「总额度池」返回。

回归背景：旧实现只取一条订阅，页面上显示 pro 的 120、实际扣的却是 max 的 1250，
第三方客户端看到的可用额度被严重低估。
"""
import sys
import time
import uuid

sys.path.insert(0, "E:/Code")

import pytest

from APIProxy import core
from APIProxy.apikey import APIKey


def _make_user(name: str, balence: float = 10.0) -> str:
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


def _seed_subscriptions(user: str):
    """直接造两条不同套餐的生效订阅，绕过扣费流程。"""
    now = int(time.time())
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM user_subscriptions WHERE user_name = ?", (user,))
            for pid, quota, days in (('pool_a', 30.0, 300), ('pool_b', 120.0, 30)):
                cur.execute(
                    "INSERT OR REPLACE INTO subscription_plans "
                    "(id, name, description, price, period_days, quota, features, active, created_at, updated_at) "
                    "VALUES (?, ?, '', 0, ?, ?, '[]', 1, '', '')", (pid, pid, days, quota))
                cur.execute(
                    "INSERT INTO user_subscriptions "
                    "(user_uid, user_name, plan_id, started_at, expires_at, status, auto_renew, "
                    " quota_granted, quota_used, created_at, updated_at) "
                    "VALUES ('', ?, ?, ?, ?, 'active', 0, ?, 0, ?, ?)",
                    (user, pid, now - 10, now + days * 86400, quota, now, now))
            conn.commit()
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_billing_subscription_uses_total_quota_pool(client):
    name = _make_user('pool_billing_user')
    _seed_subscriptions(name)
    key = APIKey._require_apikey_trusted(name)

    resp = await client.get('/v1/dashboard/billing/subscription',
                            headers={'Authorization': f'Bearer {key}'})
    assert resp.status_code == 200
    data = await resp.get_json()
    # 余额 10 + 两条订阅额度合计 150 = 160（旧实现只会加一条，最多 130 或 30）
    assert abs(data['hard_limit_usd'] - 160.0) < 0.01, data


@pytest.mark.asyncio
async def test_api_balance_uses_total_quota_pool(client):
    name = _make_user('pool_balance_user')
    _seed_subscriptions(name)
    key = APIKey._require_apikey_trusted(name)

    resp = await client.get('/v1/balance',
                            headers={'Authorization': f'Bearer {key}'})
    assert resp.status_code == 200
    data = await resp.get_json()
    assert abs(float(data['subscription_remaining']) - 150.0) < 0.01, data
    assert int(data['active_subscriptions']) == 2
    assert abs(float(data['available']) - 160.0) < 0.01, data


@pytest.mark.asyncio
async def test_my_subscriptions_returns_all_active(client, admin_client):
    """用户页接口必须返回全部生效订阅 + 总额度池，而不是只给一条 active。"""
    from conftest import ADMIN_USER
    _seed_subscriptions(ADMIN_USER)
    resp = await admin_client.get('/api/my/subscriptions')
    assert resp.status_code == 200
    data = await resp.get_json()
    assert len(data['active_subscriptions']) == 2
    assert int(data['quota_pool']['count']) == 2
    assert abs(float(data['quota_pool']['left']) - 150.0) < 0.01
    assert data['active']['plan_id'] in ('pool_a', 'pool_b')
