# -*- coding: utf-8 -*-
"""跨 worker 共享状态（Redis 优先 / 进程内回退）。"""

from APIProxy import distributed_state as ds


def test_incr_and_read():
    ds.clear('t:a')
    assert ds.incr('t:a', 60) == 1
    assert ds.incr('t:a', 60) == 2
    assert ds.get_int('t:a') == 2
    ds.clear('t:a')
    assert ds.get_int('t:a') == 0


def test_flags_have_ttl_semantics():
    ds.clear('t:flag')
    assert ds.has_flag('t:flag') is False
    ds.set_flag('t:flag', 60)
    assert ds.has_flag('t:flag') is True
    ds.clear('t:flag')
    assert ds.has_flag('t:flag') is False


def test_expired_entry_is_not_counted():
    ds.clear('t:ttl')
    ds.set_flag('t:ttl', 0.01)
    import time
    time.sleep(0.05)
    assert ds.has_flag('t:ttl') is False
    ds.clear('t:ttl')


def test_clear_is_idempotent():
    ds.clear('t:nonexistent', 't:nonexistent2')
    assert ds.get_int('t:nonexistent') == 0


def test_ensure_single_worker_safe_without_redis():
    """无 Redis 时多 worker 必须被压回 1，否则保护静默失效。"""
    if ds.available():
        import pytest
        pytest.skip('本环境有 Redis，走共享分支')
    assert ds.ensure_single_worker_safe(1) == 1
    assert ds.ensure_single_worker_safe(4) == 1
    assert ds.ensure_single_worker_safe(0) == 0
