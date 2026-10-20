"""两步验证（TOTP，RFC 6238）——对齐 NewAPI 的 2FA 能力。

设计要点：
- 纯标准库实现（hmac / hashlib / base64 / secrets / struct），不引入额外依赖。
- 密钥以 Base32 存 `users.totp_secret`，开关存 `users.totp_enabled`，
  一次性恢复码的 SHA-256 存 `users.totp_recovery`（逗号分隔）。
- 兼容 Google Authenticator / Microsoft Authenticator / 1Password / Authy 等
  标准 TOTP 客户端（otpauth:// URI，SHA1 / 6 位 / 30 秒）。
- 校验允许 ±1 个时间步（30s）时钟漂移；恢复码一次性消费。
- 登录链路（routes/auth.py）在密码校验通过后调用 `is_enabled` + `verify_login`；
  未带码返回 `totp_required: true`，前端据此展示动态码输入框。

安全约定：
- 绑定流程两步走：setup 只写 secret（enabled=0），用户用验证器确认 6 位码后
  才 enable 并下发恢复码，避免「密钥写入即锁定」。
- 关闭 2FA 需当前动态码或恢复码，防止会话被劫持后直接摘除二次验证。
"""
import base64
import datetime
import hashlib
import hmac
import logging
import secrets
import struct
import time

STEP_SECONDS = 30
DIGITS = 6
WINDOW = 1          # 允许前后各 1 个时间步
RECOVERY_CODES = 8  # 恢复码数量


def _conn():
    from . import db
    return db.get_conn()


_COLUMNS = (
    ("totp_secret", "TEXT DEFAULT ''"),
    ("totp_enabled", "INTEGER DEFAULT 0"),
    ("totp_recovery", "TEXT DEFAULT ''"),
    ("totp_pending_at", "TIMESTAMP"),
)


def ensure_columns():
    """幂等补列（存量库直接启动也能用；正式迁移见 0008）"""
    try:
        conn = _conn()
        try:
            from . import db as _db
            if _db.is_postgres():
                conn.set_autocommit(True)
            cur = conn.cursor()
            for col, defn in _COLUMNS:
                try:
                    cur.execute(f"ALTER TABLE users ADD COLUMN {col} {defn}")
                except Exception:
                    pass
            try:
                conn.commit()
            except Exception:
                pass
        finally:
            conn.close()
    except Exception as e:
        logging.debug(f"twofa.ensure_columns skipped: {e}")


ensure_columns()


# ---------- 纯函数：TOTP 算法 ----------
def _pad(secret: str) -> str:
    s = (secret or '').replace(' ', '').upper()
    return s + '=' * ((8 - len(s) % 8) % 8)


def generate_secret(nbytes: int = 20) -> str:
    """生成 Base32 密钥（20 字节 = 160 bit，RFC 4226 推荐）"""
    return base64.b32encode(secrets.token_bytes(nbytes)).decode().rstrip('=')


def _hotp(secret: str, counter: int) -> str:
    key = base64.b32decode(_pad(secret), casefold=True)
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** DIGITS)).zfill(DIGITS)


def code_at(secret: str, ts: float = None) -> str:
    """指定时刻的动态码（测试 / 服务端调试用）"""
    return _hotp(secret, int((ts if ts is not None else time.time()) // STEP_SECONDS))


def verify_code(secret: str, code: str, window: int = WINDOW) -> bool:
    """校验动态码（±window 个时间步容错）。密钥非法/格式错误一律返回 False。"""
    code = str(code or '').strip().replace(' ', '')
    if not secret or not code.isdigit() or len(code) != DIGITS:
        return False
    try:
        counter = int(time.time() // STEP_SECONDS)
        for w in range(-window, window + 1):
            if hmac.compare_digest(_hotp(secret, counter + w), code):
                return True
    except Exception as e:
        logging.warning(f"twofa.verify_code failed: {e}")
        return False
    return False


def provisioning_uri(account: str, secret: str, issuer: str = 'APIProxy') -> str:
    """otpauth:// URI（供二维码渲染 / 手动输入）"""
    from urllib.parse import quote
    label = quote(f"{issuer}:{account}", safe='')
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer, safe='')}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}")


# ---------- 恢复码 ----------
def _hash_recovery(code: str) -> str:
    return hashlib.sha256((code or '').strip().upper().replace('-', '').encode()).hexdigest()


def _new_recovery_codes() -> list:
    """生成形如 A1B2-C3D4 的一次性恢复码（8 个）"""
    alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'  # 去掉易混淆的 I/O/0/1
    codes = []
    for _ in range(RECOVERY_CODES):
        raw = ''.join(secrets.choice(alphabet) for _ in range(8))
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


# ---------- DB 操作 ----------
def _row(owner: str):
    conn = _conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT user_name, totp_secret, totp_enabled, totp_recovery, totp_pending_at "
            "FROM users WHERE user_name = ?", (owner,))
        return cur.fetchone()
    finally:
        conn.close()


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
        logging.error(f"twofa update failed for {owner}: {e}")
        return False
    finally:
        conn.close()


def is_enabled(owner: str) -> bool:
    """用户是否已启用 2FA（查询失败按未启用处理，避免全站登录被数据库抖动拖死）"""
    try:
        row = _row(owner)
    except Exception as e:
        logging.error(f"twofa.is_enabled failed for {owner}: {e}")
        return False
    if not row:
        return False
    d = dict(row) if not isinstance(row, dict) else row
    return bool(int(d.get('totp_enabled') or 0)) and bool(d.get('totp_secret'))


def get_state(owner: str) -> dict:
    """返回状态：{enabled, has_secret, pending, recovery_left}"""
    row = _row(owner)
    if not row:
        return {'enabled': False, 'has_secret': False, 'pending': False,
                'recovery_left': 0, 'exists': False}
    d = dict(row) if not isinstance(row, dict) else row
    enabled = bool(int(d.get('totp_enabled') or 0))
    has_secret = bool(d.get('totp_secret'))
    rec = [x for x in (d.get('totp_recovery') or '').split(',') if x]
    return {'enabled': enabled, 'has_secret': has_secret,
            'pending': bool(has_secret and not enabled),
            'recovery_left': len(rec) if enabled else 0, 'exists': True}


def begin_setup(owner: str, issuer: str = 'APIProxy') -> tuple:
    """开始绑定：生成并暂存密钥（不启用）。返回 (secret, uri) 或 (None, 错误)。"""
    secret = generate_secret()
    ok = _update(owner, totp_secret=secret, totp_enabled=0, totp_recovery='',
                 totp_pending_at=datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    if not ok:
        return None, 'failed to store secret'
    return secret, provisioning_uri(owner, secret, issuer)


def confirm_enable(owner: str, code: str) -> tuple:
    """校验动态码并启用。返回 (recovery_codes, None) 或 (None, 错误)。"""
    row = _row(owner)
    if not row:
        return None, 'user not found'
    d = dict(row) if not isinstance(row, dict) else row
    secret = d.get('totp_secret') or ''
    if not secret:
        return None, 'setup not started'
    if not verify_code(secret, code):
        return None, 'invalid code'
    codes = _new_recovery_codes()
    stored = ','.join(_hash_recovery(c) for c in codes)
    if not _update(owner, totp_enabled=1, totp_recovery=stored):
        return None, 'failed to enable'
    return codes, None


def disable(owner: str, code: str = None) -> tuple:
    """关闭 2FA（要求当前动态码或恢复码）。返回 (ok, 错误)。"""
    row = _row(owner)
    if not row:
        return False, 'user not found'
    d = dict(row) if not isinstance(row, dict) else row
    if not int(d.get('totp_enabled') or 0):
        return True, None  # 幂等：本来就没开
    if not verify_login(owner, code):
        return False, 'invalid code'
    _update(owner, totp_secret='', totp_enabled=0, totp_recovery='', totp_pending_at=None)
    return True, None


def regenerate_recovery(owner: str, code: str) -> tuple:
    """重置恢复码（要求当前动态码或旧恢复码）。返回 (codes, 错误)。"""
    if not verify_login(owner, code):
        return None, 'invalid code'
    codes = _new_recovery_codes()
    _update(owner, totp_recovery=','.join(_hash_recovery(c) for c in codes))
    return codes, None


def verify_login(owner: str, code: str) -> bool:
    """登录校验：先试 TOTP，再试一次性恢复码（命中即消费）。"""
    row = _row(owner)
    if not row:
        return False
    d = dict(row) if not isinstance(row, dict) else row
    secret = d.get('totp_secret') or ''
    if not secret:
        return False
    if verify_code(secret, code):
        return True
    raw = str(code or '').strip()
    if not raw:
        return False
    h = _hash_recovery(raw)
    stored = [x for x in (d.get('totp_recovery') or '').split(',') if x]
    if h in stored:
        stored.remove(h)
        _update(owner, totp_recovery=','.join(stored))
        logging.info(f"twofa: recovery code consumed for {owner}, {len(stored)} left")
        return True
    return False
