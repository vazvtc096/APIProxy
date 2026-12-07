# -*- coding: utf-8 -*-
"""豁免申请：建表与提交链路。

历史缺陷：`init_exemption_table()` 从未被调用，表不存在，
`/api/exemption/request` 提交即 `no such table` → 500。
"""

import time

from APIProxy import exemption


def _ensure():
    exemption.init_exemption_table()


def test_table_can_be_created_idempotently():
    _ensure()
    _ensure()          # 幂等
    conn = exemption.get_conn()
    try:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='exemption_requests'"
        ).fetchone()
        assert row is not None
    finally:
        conn.close()


def test_submit_and_rate_limit():
    _ensure()
    ip = '203.0.113.201'
    conn = exemption.get_conn()
    try:
        with conn:
            conn.execute("DELETE FROM exemption_requests WHERE requester_ip = ?", (ip,))
            conn.commit()
    finally:
        conn.close()

    ok, msg, rid = exemption.request_exemption(
        requester_ip=ip, requester_ua='pytest', reason='测试申请')
    assert ok is True, msg
    assert rid

    # 第二次立即提交：命中频率限制或已有 pending
    ok2, msg2, _rid2 = exemption.request_exemption(
        requester_ip=ip, requester_ua='pytest', reason='再来一次')
    assert ok2 is False
    assert ('频繁' in msg2) or ('待审核' in msg2), msg2

    # 清理
    conn = exemption.get_conn()
    try:
        with conn:
            conn.execute("DELETE FROM exemption_requests WHERE requester_ip = ?", (ip,))
            conn.commit()
    finally:
        conn.close()


def test_created_at_is_epoch_seconds():
    """created_at 必须是 epoch 秒（速率限制拿它和 time.time() 做减法）。"""
    _ensure()
    ip = '203.0.113.202'
    conn = exemption.get_conn()
    try:
        with conn:
            conn.execute("DELETE FROM exemption_requests WHERE requester_ip = ?", (ip,))
            conn.commit()
    finally:
        conn.close()

    exemption.request_exemption(requester_ip=ip, requester_ua='pytest', reason='t')
    conn = exemption.get_conn()
    try:
        row = conn.execute(
            "SELECT created_at FROM exemption_requests WHERE requester_ip = ?", (ip,)
        ).fetchone()
    finally:
        conn.close()
    ts = row['created_at']
    assert isinstance(ts, (int, float)) or hasattr(ts, '__float__'), type(ts)
    assert abs(float(ts) - time.time()) < 300

    conn = exemption.get_conn()
    try:
        with conn:
            conn.execute("DELETE FROM exemption_requests WHERE requester_ip = ?", (ip,))
            conn.commit()
    finally:
        conn.close()
