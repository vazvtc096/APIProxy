# -*- coding: utf-8 -*-
"""注册反机器人护栏：蜜罐、保留用户名、单 IP 配额。"""

import pytest

from APIProxy import registration_guard as guard


def test_honeypot_triggers_on_any_hidden_field():
    assert guard.honeypot_hit({}) is False
    assert guard.honeypot_hit({'username': 'x', 'website': ''}) is False
    assert guard.honeypot_hit({'website': 'http://spam'}) is True
    assert guard.honeypot_hit({'company_url': 'x'}) is True
    assert guard.honeypot_hit({'fax_number': 123}) is True
    assert guard.honeypot_hit(None) is False


@pytest.mark.parametrize('name', ['admin', 'ADMIN', 'root', 'support', 'official', 'ApiProxy'])
def test_reserved_usernames_rejected(name):
    assert guard.username_allowed(name) is False


@pytest.mark.parametrize('name', ['alice', 'bob_99', 'user123'])
def test_normal_usernames_allowed(name):
    assert guard.username_allowed(name) is True


def test_empty_username_not_allowed():
    assert guard.username_allowed('') is False
    assert guard.username_allowed('   ') is False


def test_ip_quota_counts_successful_registrations():
    ip = '203.0.113.77'
    with guard._reg_lock:
        guard._reg_by_ip.pop(ip, None)

    for _ in range(guard.IP_DAILY_LIMIT):
        assert guard.register_ip_ok(ip) is True
        guard.note_registration(ip)

    assert guard.register_ip_ok(ip) is False
    # 空 IP 不限制（内网 / 健康检查）
    assert guard.register_ip_ok('') is True

    with guard._reg_lock:
        guard._reg_by_ip.pop(ip, None)


def test_ip_quota_isolated_per_ip():
    a, b = '198.51.100.1', '198.51.100.2'
    with guard._reg_lock:
        guard._reg_by_ip.pop(a, None)
        guard._reg_by_ip.pop(b, None)
    for _ in range(guard.IP_DAILY_LIMIT):
        guard.note_registration(a)
    assert guard.register_ip_ok(a) is False
    assert guard.register_ip_ok(b) is True
    with guard._reg_lock:
        guard._reg_by_ip.pop(a, None)
        guard._reg_by_ip.pop(b, None)
