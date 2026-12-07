# -*- coding: utf-8 -*-
"""支付密码 + 敏感操作统一二次验证（step-up）。

## 为什么要独立支付密码

历史实现里，转账、发红包、注销账号等高风险操作直接复用了**登录密码**做二次确认。
这有三个隐患：

1. 登录密码一旦泄露（撞库 / 钓鱼 / 日志）就等于资金口令泄露，攻击者登录后可直接转走余额；
2. 会话被劫持时，只要能拿到密码就能动钱，没有第二道独立闸门；
3. 用 OIDC 外部登录自动创建的账号拿到的是随机密码（用户并不知道），
   这些用户在资金操作上被永久锁死 —— 要密码，但他没有密码。

因此本模块把「支付密码」做成**独立凭据**：与登录密码互不认可，
绝不允许 `password`（登录密码）字段当作资金校验因子。

## 二次验证的三种合法因子

任一即可通过（`step_up`）：

* 支付密码（`pay_password`）—— 主因子
* 动态验证码 / 恢复码（`totp_code`）—— 已启用 TOTP 时可用
* 通行密钥断言（`passkey`）—— 由路由层调 webauthn 校验后视为通过

未设置支付密码时返回 ``need_setup=True``，前端引导去设置，
**不会**退回用登录密码兜底。

## 设置 / 修改的鉴权

* 已有支付密码：必须验证当前支付密码，或 TOTP，或 Passkey；
* 没有支付密码（首次设置）：会话已认证即可，但若账号有登录密码，
  则必须再用登录密码 / TOTP / Passkey 之一确认一次（防会话劫持后直接设口令转钱）。
  外部登录账号（无已知登录密码）走 TOTP / Passkey，两者都未启用时允许直设。
* 新支付密码**不允许与登录密码相同**（这正是历史上的隐患），也**不允许等于用户名**。

## 存储

`users.pay_password_hash`（pbkdf2:sha256，与登录密码同一套 hash_password）、
`users.pay_password_set_at`（人类可读时间戳，仅展示用）。
"""

import datetime
import logging
import threading
import time

from .apikey import hash_password, verify_password

logger = logging.getLogger('pay_password')

__all__ = [
    'ensure_columns',
    'ensure_once',
    'state',
    'has_pay_password',
    'set_pay_password',
    'clear_pay_password',
    'verify_pay_password',
    'verify_second_factor',
    'step_up',
    'step_up_fail',
    'web_step_up',
    'verify_stepup_assertion',
    'STEPUP_SESSION_KEY',
    'signals',
    'MIN_LEN',
    'MAX_LEN',
]

MIN_LEN = 6
MAX_LEN = 64

# 支付密码在线爆破防护：同一账号 60 秒内 5 次失败 → 锁 5 分钟。
# 单进程内存计数（本项目单实例运行，instance_lock 保证），无需落库。
_FAIL_WINDOW = 60.0
_FAIL_LIMIT = 5
_LOCK_SECONDS = 300.0
_fails: dict[str, list[float]] = {}
_locked_until: dict[str, float] = {}
_lock = threading.Lock()
_ensured = False


def _conn():
    from . import db
    return db.get_conn()


def ensure_once():
    """进程内只补一次列（端点惰性兜底，避免每次请求都尝试 ALTER）。"""
    global _ensured
    if _ensured:
        return
    _ensured = True
    ensure_columns()


def ensure_columns():
    """幂等补列（存量库启动即可用；正式迁移见 0015）。

    PG 上 ALTER 已存在列抛 DuplicateColumn，会中止整个事务，
    故 DDL 阶段切 autocommit（与 twofa.ensure_columns 同一处理）。
    """
    try:
        conn = _conn()
    except Exception as e:
        logger.warning(f"ensure_columns connect failed: {e}")
        return
    try:
        try:
            from . import db as _db
            if _db.is_postgres():
                conn.set_autocommit(True)
        except Exception:
            pass
        cur = conn.cursor()
        for col, ddl in (('pay_password_hash', "TEXT DEFAULT ''"),
                         ('pay_password_set_at', "TIMESTAMP"),
                         ('password_set', "INTEGER")):
            try:
                cur.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
            except Exception:
                pass
        try:
            conn.commit()
        except Exception:
            pass
    except Exception as e:
        logger.warning(f"ensure_columns failed: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _row(owner: str) -> dict | None:
    conn = _conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT user_name, user_password, pay_password_hash, pay_password_set_at, password_set "
            "FROM users WHERE user_name = ?", (owner,))
        row = cur.fetchone()
        if not row:
            return None
        return dict(row) if not isinstance(row, dict) else row
    except Exception as e:
        logger.error(f"pay_password row query failed for {owner}: {e}")
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _has_oidc_link(owner: str) -> bool:
    """是否绑定了外部登录（OIDC）。用于兼容旧库缺 password_set 的账号。"""
    conn = _conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM user_oidc_links WHERE user_name = ? LIMIT 1", (owner,))
        return cur.fetchone() is not None
    except Exception:
        return False
    finally:
        try:
            conn.close()
        except Exception:
            pass


def has_local_login_password(owner: str) -> bool:
    """账号是否有「用户自己知道」的本地登录密码。

    `users.user_password` 对 OIDC 自动建号也非空（随机占位哈希），
    所以不能只看该列 —— 那正是「OIDC 注册的账号被要求输密码」的根因。

    password_set 语义：
      1  = 用户明确设置过（注册 / 改密 / 管理员重置）
      0  = 外部登录自动建号，本地密码是随机占位值
      NULL = 旧库：有 OIDC 链接按 0 处理，否则按 1（老账号默认有密码）
    """
    d = _row(owner)
    if not d:
        return False
    if not (d.get('user_password') or '').strip():
        return False
    ps = d.get('password_set')
    if ps is None:
        return not _has_oidc_link(owner)
    try:
        return bool(int(ps))
    except (TypeError, ValueError):
        return True


def _update(owner: str, **fields) -> bool:
    sets = ', '.join(f"{k} = ?" for k in fields)
    conn = _conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute(f"UPDATE users SET {sets} WHERE user_name = ?",
                        (*fields.values(), owner))
            conn.commit()
        return True
    except Exception as e:
        logger.error(f"pay_password update failed for {owner}: {e}")
        return False
    finally:
        try:
            conn.close()
        except Exception:
            pass


# ---------- 状态 ----------

def has_pay_password(owner: str) -> bool:
    d = _row(owner)
    return bool(d and (d.get('pay_password_hash') or '').strip())


def state(owner: str) -> dict:
    """返回支付口令与可用因子状态（给设置页与前端弹窗用）。"""
    d = _row(owner)
    if not d:
        return {'exists': False, 'has_pay_password': False, 'has_login_password': False,
                'totp_enabled': False, 'passkey_count': 0, 'set_at': ''}
    has_login = has_local_login_password(owner)
    totp_on = False
    pk_count = 0
    try:
        from . import twofa as _twofa
        totp_on = bool(_twofa.is_enabled(owner))
    except Exception as e:
        logger.warning(f"twofa state unavailable for {owner}: {e}")
    try:
        from . import webauthn as _wa
        pk_count = int(_wa.count_credentials(owner) or 0)
    except Exception as e:
        logger.warning(f"passkey state unavailable for {owner}: {e}")
    return {
        'exists': True,
        'has_pay_password': bool((d.get('pay_password_hash') or '').strip()),
        'has_login_password': has_login,
        'totp_enabled': totp_on,
        'passkey_count': pk_count,
        'set_at': str(d.get('pay_password_set_at') or ''),
    }


def signals(owner: str) -> dict:
    """前端弹窗要展示哪些 tab（与 state 同源，语义更直白）。"""
    s = state(owner)
    return {
        'has_pay_password': s['has_pay_password'],
        'can_totp': s['totp_enabled'],
        'can_passkey': s['passkey_count'] > 0,
        # 没有任何可用因子 → 必须先设置支付密码
        'need_setup': not (s['has_pay_password'] or s['totp_enabled'] or s['passkey_count']),
    }


# ---------- 失败计数 ----------

def _check_locked(owner: str) -> bool:
    now = time.time()
    with _lock:
        until = _locked_until.get(owner, 0)
        if until > now:
            return True
        if until:
            _locked_until.pop(owner, None)
    return False


def _record_fail(owner: str) -> None:
    now = time.time()
    with _lock:
        arr = [t for t in _fails.get(owner, []) if now - t < _FAIL_WINDOW]
        arr.append(now)
        _fails[owner] = arr
        if len(arr) >= _FAIL_LIMIT:
            _locked_until[owner] = now + _LOCK_SECONDS
            _fails.pop(owner, None)
            logger.warning(f"[security] pay password locked for {owner} "
                           f"({_FAIL_LIMIT} failures / {int(_FAIL_WINDOW)}s)")


def _clear_fails(owner: str) -> None:
    with _lock:
        _fails.pop(owner, None)
        _locked_until.pop(owner, None)


# ---------- 校验 ----------

def verify_pay_password(owner: str, password: str) -> bool:
    """只校验支付密码本身（含锁定与失败计数）。"""
    if not password:
        return False
    if _check_locked(owner):
        logger.warning(f"[security] pay password locked attempt for {owner}")
        return False
    d = _row(owner)
    stored = ((d or {}).get('pay_password_hash') or '').strip()
    if not stored:
        return False
    ok = False
    try:
        ok = verify_password(password, stored)
    except Exception as e:
        logger.error(f"pay password verify error for {owner}: {e}")
        return False
    if ok:
        _clear_fails(owner)
    else:
        _record_fail(owner)
    return ok


def matches_pay_password(owner: str, password: str) -> bool:
    """判断明文是否等于当前支付密码（不动失败计数，用于「新登录密码不得等于支付密码」）。"""
    if not password:
        return False
    d = _row(owner)
    stored = ((d or {}).get('pay_password_hash') or '').strip()
    if not stored:
        return False
    try:
        return verify_password(password, stored)
    except Exception:
        return False


def verify_second_factor(owner: str, totp_code: str = '') -> bool:
    """校验 TOTP / 恢复码（仅当用户已启用 TOTP 时才可能通过）。"""
    code = str(totp_code or '').strip()
    if not code:
        return False
    try:
        from . import twofa as _twofa
        if not _twofa.is_enabled(owner):
            return False
        return bool(_twofa.verify_login(owner, code))
    except Exception as e:
        logger.error(f"totp verify failed for {owner}: {e}")
        return False


def _validate_new_password(owner: str, new_password: str) -> str:
    """返回错误信息，空串表示通过。"""
    pw = str(new_password or '')
    if len(pw) < MIN_LEN:
        return f'支付密码至少 {MIN_LEN} 位'
    if len(pw) > MAX_LEN:
        return f'支付密码不能超过 {MAX_LEN} 位'
    if pw.strip() != pw:
        return '支付密码首尾不能是空格'
    if pw.lower() == str(owner or '').lower():
        return '支付密码不能与用户名相同'
    d = _row(owner) or {}
    stored_login = (d.get('user_password') or '').strip()
    # 关键安全约束：支付密码不得与登录密码相同（历史上的隐患就是两者共用）
    if stored_login:
        try:
            if verify_password(pw, stored_login):
                return '支付密码不能与登录密码相同，请另设一个独立口令'
        except Exception:
            pass
    return ''


def set_pay_password(owner: str, new_password: str, *,
                     old_pay: str = '', login_password: str = '',
                     totp_code: str = '', passkey_ok: bool = False) -> tuple[bool, str]:
    """设置或修改支付密码。

    鉴权规则见模块 docstring。返回 (ok, 错误信息)。
    """
    d = _row(owner)
    if not d:
        return False, '用户不存在'
    err = _validate_new_password(owner, new_password)
    if err:
        return False, err

    has_pay = bool((d.get('pay_password_hash') or '').strip())
    has_login = has_local_login_password(owner)

    if has_pay:
        # 修改：必须证明是本人
        if old_pay and verify_pay_password(owner, old_pay):
            pass
        elif totp_code and verify_second_factor(owner, totp_code):
            pass
        elif passkey_ok:
            pass
        else:
            if _check_locked(owner):
                return False, '尝试次数过多，请稍后再试'
            return False, '请提供当前支付密码、动态验证码或通行密钥'
    else:
        # 首次设置：有登录密码的账号要求再确认一次身份
        if has_login and not (totp_code or passkey_ok or login_password):
            return False, '首次设置支付密码需要验证登录密码、动态验证码或通行密钥'
        if has_login and login_password:
            try:
                if not verify_password(login_password, d.get('user_password') or ''):
                    return False, '登录密码不正确'
            except Exception:
                return False, '登录密码校验失败'
        elif has_login and totp_code and not verify_second_factor(owner, totp_code):
            return False, '动态验证码不正确'

    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    ok = _update(owner, pay_password_hash=hash_password(new_password), pay_password_set_at=now)
    if not ok:
        return False, '写入失败，请重试'
    _clear_fails(owner)
    logger.info(f"pay password set for {owner} (has_login_password={has_login})")
    return True, ''


def clear_pay_password(owner: str) -> bool:
    """清空支付密码（管理员重置 / 账号注销用）。"""
    return _update(owner, pay_password_hash='', pay_password_set_at=None)


def step_up(owner: str, *, pay_password: str = '', totp_code: str = '',
            passkey_ok: bool = False) -> tuple[bool, str]:
    """敏感操作的统一二次验证。返回 (通过, 原因)。

    注意：**登录密码不在此列**，传入也不会被接受。
    """
    if passkey_ok:
        return True, 'passkey'
    if totp_code and verify_second_factor(owner, totp_code):
        return True, 'totp'
    if pay_password:
        if verify_pay_password(owner, pay_password):
            return True, 'pay_password'
        if _check_locked(owner):
            return False, 'attempts_exceeded'
        return False, 'invalid_pay_password'
    # 未带任何因子
    if not has_pay_password(owner):
        return False, 'need_setup'
    return False, 'required'


# ---------- 前端（Quart 请求上下文）辅助 ----------

STEPUP_SESSION_KEY = 'wa_stepup'


def step_up_fail(owner: str, reason: str) -> tuple[dict, int]:
    """把 step_up 的失败原因翻成 (JSON body, HTTP 状态码)。

    所有失败响应都带 `signals`，前端据此渲染「支付密码 / 动态码 / 通行密钥」tab，
    并在 need_setup 时直接引导去设置页面。
    """
    sig = signals(owner)
    body = {'error': 'step_up_required', 'reason': reason, 'signals': sig}
    if reason == 'need_setup':
        body['error'] = 'pay_password_not_set'
        body['message'] = '请先设置支付密码（与登录密码独立）'
        return body, 428
    if reason == 'required':
        body['message'] = '该操作需要二次验证'
        return body, 428
    if reason == 'invalid_pay_password':
        body['message'] = '支付密码不正确'
        return body, 400
    if reason == 'attempts_exceeded':
        body['message'] = '尝试次数过多，请 5 分钟后再试'
        return body, 429
    body['message'] = '二次验证未通过'
    return body, 400


async def verify_stepup_assertion(assertion: dict, owner: str) -> bool:
    """校验通行密钥断言（step-up 专用，challenge 一次性）。

    与登录流程的断言校验同源，但绑定 purpose='stepup' 与本账号，
    防止把登录用挑战挪来做资金操作。
    """
    import asyncio
    import json as _json
    from quart import session
    from . import webauthn as wa

    raw_id = str(assertion.get('id') or '')
    resp = assertion.get('response') or {}
    cdj = resp.get('clientDataJSON')
    auth_data = resp.get('authenticatorData')
    sig = resp.get('signature')
    if not (raw_id and cdj and auth_data and sig):
        return False

    # 一次性：取出即消费，无论成败都不允许重放
    rec = session.pop(STEPUP_SESSION_KEY, None) or {}
    if rec.get('purpose') != 'stepup' or rec.get('user') != owner:
        return False
    try:
        client_data = _json.loads(wa.b64url_dec(cdj).decode('utf-8'))
    except Exception:
        return False
    challenge = str(client_data.get('challenge') or '')
    if not wa.challenge_valid(rec, challenge):
        return False

    stored = await asyncio.to_thread(wa.get_credential, raw_id)
    if not stored or (stored.get('user_name') or '') != owner:
        return False
    try:
        new_count = wa.verify_assertion(
            cdj, auth_data, sig, stored, challenge,
            rid=rec.get('rp_id') or wa.rp_id(), origins=rec.get('origins'))
    except Exception as e:
        logger.warning(f"step-up passkey verification failed for {owner}: {e}")
        return False
    try:
        await asyncio.to_thread(wa.update_counter, raw_id, new_count)
    except Exception:
        pass
    return True


async def web_step_up(owner: str, data: dict) -> tuple[bool, str]:
    """路由内统一入口：从请求 JSON 提取因子并完成校验。

    仅在 Quart 请求上下文中调用（需要 session 校验通行密钥挑战）。
    """
    import asyncio

    data = data or {}
    pay = str(data.get('pay_password') or '').strip()
    code = str(data.get('totp_code') or data.get('code') or '').strip()
    assertion = data.get('passkey') if isinstance(data.get('passkey'), dict) else None

    passkey_ok = False
    if assertion:
        passkey_ok = await verify_stepup_assertion(assertion, owner)

    return await asyncio.to_thread(
        step_up, owner, pay_password=pay, totp_code=code, passkey_ok=passkey_ok)

