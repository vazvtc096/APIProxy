# -*- coding: utf-8 -*-
"""注册环节的反机器人护栏（Turnstile 之外的那一层）。

三道互相独立的闸门，任何一道命中都足以拒掉脚本批量注册：

1. **蜜罐字段**：表单里有几个真人看不见（CSS 隐藏 + tabindex=-1 + autocomplete=off）
   的输入框。真人不可能填，脚本却会「见到 input 就填」。
2. **保留用户名**：admin / root / support / official 之类一律不许注册，
   避免钓鱼页仿冒官方客服。
3. **单 IP 注册配额**：默认 24 小时内同一 IP 最多 5 个新账号。
   **跨 worker 共享**（`distributed_state`：Redis 优先，无 Redis 退回进程内，
   此时启动器会把并发压回 1，见 `ensure_single_worker_safe`），不依赖数据库。

真正的「是不是人」判定交给 Cloudflare Turnstile（见 `turnstile.py`）。
本模块只处理「行为特征」，不产生额外网络请求，也不依赖数据库。
"""

from . import distributed_state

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
_IP_WINDOW = 86400


def _ip_key(ip: str) -> str:
    return f'regip:{ip}'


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


def register_ip_ok(ip: str, limit: int = IP_DAILY_LIMIT) -> bool:
    """该 IP 在窗口内是否还有注册配额。空 IP 不限制（内网/健康检查场景）。"""
    key = str(ip or '').strip()
    if not key:
        return True
    # 用计数器（而非时间戳数组）：Redis 侧只需 INCR + EXPIRE，跨 worker 原子一致
    return distributed_state.get_int(_ip_key(key)) < int(limit)


def note_registration(ip: str) -> None:
    """注册成功后记账（24 小时窗口，跨 worker 共享）。"""
    key = str(ip or '').strip()
    if not key:
        return
    distributed_state.incr(_ip_key(key), _IP_WINDOW)
