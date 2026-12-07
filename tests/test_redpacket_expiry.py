# -*- coding: utf-8 -*-
"""红包过期退款。

历史缺陷：`status='expired'` 只有读没有写，红包发出后若无人领取，
金额永久悬空（发送方已扣、接收方未加），没有任何回退路径。
"""

from APIProxy import core
from APIProxy.routes.social import expire_red_packets


def _q(sql, args=()):
    conn = core._get_conn()
    try:
        cur = conn.cursor()
        cur.execute(sql, args)
        return [dict(r) for r in (cur.fetchall() or [])]
    finally:
        conn.close()


def _exec(sql, args=()):
    conn = core._get_conn()
    try:
        with conn:
            conn.execute(sql, args)
            conn.commit()
    finally:
        conn.close()


def _mk_user(name, uid, balance=0.0):
    _exec("DELETE FROM users WHERE user_name = ?", (name,))
    _exec("INSERT INTO users (user_name, user_password, uid, balence) VALUES (?,?,?,?)",
          (name, 'x', uid, balance))


def test_expired_redpacket_is_refunded():
    sender = 'rp_sender'
    _mk_user(sender, 'rp_sender_uid', balance=0.0)
    mid = 'rp-msg-expired-1'
    _exec("DELETE FROM chat_messages WHERE message_id = ?", (mid,))
    _exec("DELETE FROM balence_transactions WHERE related_id = ?", (mid,))
    _exec(
        "INSERT INTO chat_messages (message_id, from_uid, from_name, to_uid, to_name, "
        "content, type, amount, status, created_at) "
        "VALUES (?,?,?,?,?,'红包','redpacket',12.5,'sent', datetime('now','-25 hours'))",
        (mid, 'rp_sender_uid', sender, 'rp_recv_uid', 'rp_recv'))

    handled = expire_red_packets(24.0)
    assert handled >= 1

    rows = _q("SELECT status FROM chat_messages WHERE message_id = ?", (mid,))
    assert rows and rows[0]['status'] == 'expired'

    bal = _q("SELECT balence FROM users WHERE uid = ?", ('rp_sender_uid',))
    assert abs(float(bal[0]['balence']) - 12.5) < 1e-9

    tx = _q("SELECT type, amount FROM balence_transactions WHERE related_id = ?", (mid,))
    assert tx and tx[0]['type'] == 'redpacket_refund'
    assert abs(float(tx[0]['amount']) - 12.5) < 1e-9


def test_fresh_redpacket_not_expired():
    sender = 'rp_sender2'
    _mk_user(sender, 'rp_sender2_uid', balance=0.0)
    mid = 'rp-msg-fresh-1'
    _exec("DELETE FROM chat_messages WHERE message_id = ?", (mid,))
    _exec(
        "INSERT INTO chat_messages (message_id, from_uid, from_name, to_uid, to_name, "
        "content, type, amount, status, created_at) "
        "VALUES (?,?,?,?,?,'红包','redpacket',9.9,'sent', datetime('now','-1 hours'))",
        (mid, 'rp_sender2_uid', sender, 'rp_recv_uid', 'rp_recv'))

    expire_red_packets(24.0)

    rows = _q("SELECT status FROM chat_messages WHERE message_id = ?", (mid,))
    assert rows and rows[0]['status'] == 'sent'
    bal = _q("SELECT balence FROM users WHERE uid = ?", ('rp_sender2_uid',))
    assert abs(float(bal[0]['balence'])) < 1e-9
    _exec("DELETE FROM chat_messages WHERE message_id = ?", (mid,))


def test_claimed_redpacket_is_untouched():
    sender = 'rp_sender3'
    _mk_user(sender, 'rp_sender3_uid', balance=0.0)
    mid = 'rp-msg-claimed-1'
    _exec("DELETE FROM chat_messages WHERE message_id = ?", (mid,))
    _exec(
        "INSERT INTO chat_messages (message_id, from_uid, from_name, to_uid, to_name, "
        "content, type, amount, status, created_at) "
        "VALUES (?,?,?,?,?,'红包','redpacket',5.0,'claimed', datetime('now','-30 hours'))",
        (mid, 'rp_sender3_uid', sender, 'rp_recv_uid', 'rp_recv'))

    expire_red_packets(24.0)

    rows = _q("SELECT status FROM chat_messages WHERE message_id = ?", (mid,))
    assert rows and rows[0]['status'] == 'claimed'
    bal = _q("SELECT balence FROM users WHERE uid = ?", ('rp_sender3_uid',))
    assert abs(float(bal[0]['balence'])) < 1e-9
    _exec("DELETE FROM chat_messages WHERE message_id = ?", (mid,))
