# -*- coding: utf-8 -*-
"""注册环节的反机器人护栏（Turnstile 之外的那一层）。

三道互相独立的闸门，任何一道命中都足以拒掉脚本批量注册：

1. **蜜罐字段**：表单里有几个真人看不见（CSS 隐藏 + tabindex=-1 + autocomplete=off）
   的输入框。真人不可能填，脚本却会「见到 input 就填」。
2. **保留用户名**：admin / root / support / official 之类一律不许注册，
   避免钓鱼页仿冒官方客服。
3. **单 IP 注册配额**：内存滑动窗口，默认 24 小时内同一 IP 最多 5 个新账号。
   单实例部署足够（`instance_lock` 保证只有一个进程写库）；重启即清零，
   是「防批量」而不是「防长期」手段。

真正的「是不是人」判定交给 Cloudflare Turnstile（见 `turnstile.py`）。
本模块只处理「行为特征」，不产生额外网络请求，也不依赖数据库。
"""

import threading
import time

__all__ = [
    'HONEYPOT_FIELDS',
    'honeypot_hit',
    'RESERVED_USERNAMES',
    'username_allowed',
    'register_ip_ok',
    'note_registration',
    'IP_DAILY_LIMIT',
]

# 前端必须渲染同名、同 id 的隐藏输入框；有值即视为脚本。
HONEYPOT_FIELDS = ('website', 'company_url', 'fax_number')

# 与官方 / 系统责任相关的名字，禁止普通用户占用
RESERVED_USERNAMES = frozenset({
    'admin', 'administrator', 'root', 'system', 'sys', 'operator', 'staff',
    'support', 'service', 'official', 'apiproxy', 'api', 'help', 'helpdesk',
    'security', 'billing', 'payment', 'finance', 'moderator', 'mod',
    'null', 'undefined', 'anonymous', 'guest', 'test', 'demo',
})

IP_DAILY_LIMIT = 5
_IP_WINDOW = 86400.0

_reg_lock = threading.Lock()
_reg_by_ip: dict[str, list[float]] = {}


def honeypot_hit(data) -> bool:
    """任一隐藏字段有值 → 判定为脚本。"""
    if not isinstance(data, dict):
        return False
    for field in HONEYPOT_FIELDS:
        val = data.get(field)
        if val is None:
            continue
        if isinstance(val, str) and not val.strip():
            continue
        if isinstance(val, (list, dict, tuple, set)) and not val:
            continue
        return True
    return False


def username_allowed(name: str) -> bool:
    """保留名检查（大小写不敏感）。空名交给调用方原有的必填校验。"""
    n = str(name or '').strip().lower()
    if not n:
        return False
    return n not in RESERVED_USERNAMES


def _prune(arr: list[float], now: float) -> list[float]:
    return [t for t in arr if now - t < _IP_WINDOW]


def register_ip_ok(ip: str, limit: int = IP_DAILY_LIMIT) -> bool:
    """该 IP 在窗口内是否还有注册配额。空 IP 不限制（内网/健康检查场景）。"""
    key = str(ip or '').strip()
    if not key:
        return True
    now = time.time()
    with _reg_lock:
        arr = _prune(_reg_by_ip.get(key, []), now)
        if arr:
            _reg_by_ip[key] = arr
        else:
            _reg_by_ip.pop(key, None)
        return len(arr) < int(limit)


def note_registration(ip: str) -> None:
    """注册成功后记账。"""
    key = str(ip or '').strip()
    if not key:
        return
    now = time.time()
    with _reg_lock:
        arr = _prune(_reg_by_ip.get(key, []), now)
        arr.append(now)
        _reg_by_ip[key] = arr
        # 顺手清理过期条目，避免字典无限增长
        if len(_reg_by_ip) > 4096:
            for k in list(_reg_by_ip.keys()):
                if not _prune(_reg_by_ip.get(k, []), now):
                    _reg_by_ip.pop(k, None)
