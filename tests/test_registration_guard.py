# -*- coding: utf-8 -*-
"""注册反机器人护栏：蜜罐、保留用户名、单 IP 配额。

配额计数现在走 `distributed_state`（Redis 优先 / 无 Redis 退回进程内），
用例通过清空对应 key 重置状态，不再直接操作模块内部 dict。
"""

import pytest

from APIProxy import distributed_state, registration_guard as guard


def _reset(ip: str) -> None:
    distributed_state.clear(f'regip:{ip}')


@pytest.fixture(autouse=True)
def _clean_slate():
    """每个用例前后清掉测试 IP 的计数，避免相互污染。"""
    ips = ('203.0.113.77', '198.51.100.1', '198.51.100.2')
    for ip in ips:
        _reset(ip)
    yield
    for ip in ips:
        _reset(ip)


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
    for _ in range(guard.IP_DAILY_LIMIT):
        assert guard.register_ip_ok(ip) is True
        guard.note_registration(ip)

    assert guard.register_ip_ok(ip) is False
    # 空 IP 不限制（内网 / 健康检查）
    assert guard.register_ip_ok('') is True


def test_ip_quota_isolated_per_ip():
    a, b = '198.51.100.1', '198.51.100.2'
    for _ in range(guard.IP_DAILY_LIMIT):
        guard.note_registration(a)
    assert guard.register_ip_ok(a) is False
    assert guard.register_ip_ok(b) is True


def test_quota_uses_shared_distributed_counter():
    """配额计数必须落在 distributed_state 上，多 worker 才能共享。"""
    ip = '203.0.113.77'
    guard.note_registration(ip)
    assert distributed_state.get_int(f'regip:{ip}') == 1
