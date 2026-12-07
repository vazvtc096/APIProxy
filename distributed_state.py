# -*- coding: utf-8 -*-
"""跨 worker 共享的短期状态：限流窗口、失败计数、一次性锁。

## 为什么必须有这一层

项目里有一批「安全保护」原本写成进程内 dict：

* 注册的单 IP 24 小时配额（`registration_guard`）
* 支付密码连续失败锁定（`pay_password`）
* 序列异常检测窗口

单进程跑没问题。但 `WEB_CONCURRENCY > 1` 时每个 worker 各有一份 dict，
配额与锁定被放大 N 倍——表面上「有保护」，实际拦不住。更糟的是
Hypercorn 的 worker 会被 `max_requests` 回收，内存态随时清零。

## 实现口径

Redis 优先（`INCR` + `EXPIRE` 是原子的，天然跨进程）；`REDIS_URL` 未配置
或连不上时退回进程内实现，并**明确降级**为单 worker 语义：

`ensure_single_worker_safe(workers)` 会在「多 worker 且无 Redis」时把
并发数压回 1 并记录 ERROR，而不是让保护静默失效——配置文件里写了 8 个
worker 却只跑 1 个是可观测的，8 个 worker 各自绕过限额是灾难性的。
"""

from __future__ import annotations

import logging
import threading
import time

from . import redis_client

logger = logging.getLogger(__name__)

__all__ = [
    'mode',
    'available',
    'incr',
    'get_int',
    'set_flag',
    'has_flag',
    'clear',
    'ensure_single_worker_safe',
]

_PREFIX = 'apx:ds:'
_LOCK = threading.Lock()
# 内存回退：(key) -> (value:int, expires_at:float)
_MEM: dict[str, tuple[int, float]] = {}
_MEM_SWEEP_EVERY = 256
_mem_ops = 0


def _r():
    return redis_client.get_redis()


def available() -> bool:
    return _r() is not None


def mode() -> str:
    """当前生效的实现：``redis`` 或 ``memory``。"""
    return 'redis' if available() else 'memory'


def _sweep(now: float) -> None:
    global _mem_ops
    _mem_ops += 1
    if _mem_ops % _MEM_SWEEP_EVERY:
        return
    for k, (_v, exp) in list(_MEM.items()):
        if exp <= now:
            _MEM.pop(k, None)


def _mem_get(key: str) -> int | None:
    now = time.time()
    with _LOCK:
        _sweep(now)
        item = _MEM.get(key)
        if not item:
            return None
        val, exp = item
        if exp <= now:
            _MEM.pop(key, None)
            return None
        return val


def _mem_incr(key: str, ttl: float) -> int:
    now = time.time()
    with _LOCK:
        _sweep(now)
        item = _MEM.get(key)
        if not item or item[1] <= now:
            _MEM[key] = (1, now + ttl)
            return 1
        val, exp = item
        val += 1
        _MEM[key] = (val, exp)
        return val


def incr(key: str, ttl: float) -> int:
    """原子自增，首次创建时设置过期。返回自增后的值。"""
    full = _PREFIX + key
    r = _r()
    if r is not None:
        try:
            n = int(r.incr(full))
            if n == 1:
                r.expire(full, max(1, int(ttl)))
            return n
        except Exception as e:
            logger.warning(f'distributed_state.incr redis failed, fallback to memory: {e}')
    return _mem_incr(full, float(ttl))


def get_int(key: str) -> int:
    full = _PREFIX + key
    r = _r()
    if r is not None:
        try:
            v = r.get(full)
            return int(v) if v is not None else 0
        except Exception as e:
            logger.warning(f'distributed_state.get_int redis failed, fallback: {e}')
    return _mem_get(full) or 0


def set_flag(key: str, ttl: float, value: int = 1) -> None:
    """写一个带过期的标记（值为整数）。"""
    full = _PREFIX + key
    r = _r()
    if r is not None:
        try:
            r.set(full, int(value), ex=max(1, int(ttl)))
            return
        except Exception as e:
            logger.warning(f'distributed_state.set_flag redis failed, fallback: {e}')
    with _LOCK:
        _MEM[full] = (int(value), time.time() + float(ttl))


def has_flag(key: str) -> bool:
    return get_int(key) > 0


def clear(*keys: str) -> None:
    r = _r()
    fulls = [_PREFIX + k for k in keys]
    if r is not None:
        try:
            r.delete(*fulls)
            return
        except Exception as e:
            logger.warning(f'distributed_state.clear redis failed, fallback: {e}')
    with _LOCK:
        for k in fulls:
            _MEM.pop(k, None)


def ensure_single_worker_safe(workers: int) -> int:
    """多 worker 且无 Redis 时把并发压回 1（保护不能静默失效）。

    返回**实际应当使用的** worker 数。调用方必须用它去设置 Hypercorn 的 workers。
    """
    try:
        w = int(workers)
    except (TypeError, ValueError):
        return 1
    if w <= 1:
        if w == 1 and not available():
            logger.info('并发 1，进程内状态保护有效（未配置 Redis）')
        return w
    if available():
        logger.info(f'并发 {w}，短期状态走 Redis，进程间一致')
        return w
    logger.error(
        f'WEB_CONCURRENCY={w} 但未配置可用的 REDIS_URL：注册 IP 配额、支付密码'
        f'失败锁定等保护是进程内状态，多 worker 会各算各的（等于失效）。'
        f'已强制降为 1 个 worker；如需多进程请先配置 REDIS_URL。')
    return 1
