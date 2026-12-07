"""
邮箱验证码工具模块
支持通过 SMTP 发送验证码，验证码存储在内存中，带过期时间
"""
import smtplib
import time
import os
import base64
import logging
from email.mime.text import MIMEText
from email.header import Header
from email.utils import formataddr
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet
from . import configs


def _smtp_conf() -> tuple:
    """调用时读取 SMTP 配置（configs.SMTP_SETTINGS），支持系统设置页热改。

    返回 (server, port, user, password, from_name)。
    """
    s = getattr(configs, 'SMTP_SETTINGS', {}) or {}
    return (s.get('server') or 'smtp.163.com', int(s.get('port') or 465),
            s.get('user') or '', s.get('pass') or '',
            s.get('from') or 'APIProxy')


def _format_from(raw: str, smtp_user: str) -> str:
    """把「发件人」配置正规化成合法 From 头，避免 "信头 from 字段拒收" 退信。

    SMTP_FROM 允许写 "显示名 <addr@domain>"（推荐），也允许只写显示名「APIProxy」。
    后者直接塞进 From 头就是非法地址（RFC 5322 要求 mailbox 含 local-part@domain），
    收件方 MTA 会以 "因信头 from 字段拒收邮件" 退信——这正是默认配置的坑。

    另外 163/QQ 等个人邮箱有硬规则：From 头地址必须等于 SMTP 登录账号，否则同样拒收。
    因此这里统一收敛为「显示名取自配置，地址恒为登录账号」，既合法又能过服务商校验。
    """
    raw = (raw or '').strip()
    user = (smtp_user or '').strip()
    if not user:
        # 无登录账号（本机 / 内网免认证中继）：From 头仍需合法 mailbox，
        # 否则收件方按「信头 from 字段」退信。优先用 SMTP_FROM 里的地址，
        # 其次兜底 no-reply@localhost。
        if '<' in raw and '>' in raw:
            addr = raw.split('<', 1)[1].split('>', 1)[0].strip()
            display = raw.split('<', 1)[0].strip().strip('"')
            return formataddr((display, addr or 'no-reply@localhost')) if addr else raw
        if '@' in raw:
            return raw
        return formataddr((raw or 'APIProxy', 'no-reply@localhost'))

    display = ''
    addr = ''
    if '<' in raw and '>' in raw:
        display = raw.split('<', 1)[0].strip().strip('"')
        addr = raw.split('<', 1)[1].split('>', 1)[0].strip()
    elif '@' in raw:
        addr = raw
    else:
        display = raw  # 裸显示名（含默认值 "APIProxy"）

    if addr and addr.lower() != user.lower():
        logging.warning(
            "发件人地址 %s 与 SMTP 登录账号 %s 不一致；163/QQ 等会按信头 from 拒收，"
            "已自动改用登录账号发信", addr, user)
    # 只对显示名编码，地址保留明文（formataddr 在必要时才包 encoded-word）
    display = display or ""
    return formataddr((display, user)) if display else user

TOKEN_SECRET = configs.TOKEN_SECRET


def _extract_addr(header_value) -> str:
    """从 From 头（'名 <a@b>' 或 'a@b'）取出纯地址，供信封发件人使用。"""
    raw = str(header_value or '').strip()
    if '<' in raw and '>' in raw:
        return raw.split('<', 1)[1].split('>', 1)[0].strip()
    return raw


class MailDeliveryError(Exception):
    """邮件投递失败；str() 是可以直接展示给用户的提示，不含 SMTP 内部细节。

    cause 保留原始异常，只写服务端日志，绝不回显给前端。
    """

    def __init__(self, kind: str, user_message: str, cause: Exception):
        super().__init__(user_message)
        self.kind = kind
        self.cause = cause


_MAIL_USER_MESSAGES = {
    'connect': '邮件服务暂时不可用，请稍后再试',
    'auth': '邮件服务授权失败，请联系管理员',
    'recipient': '该邮箱地址无法接收邮件，请检查后重试',
    'send': '邮件发送失败，请稍后再试',
}


def _send_mail(email: str, subject: str, body: str) -> None:
    """真正投递邮件（同步阻塞；调用方应放到线程里执行）。失败抛 MailDeliveryError。

    几个容易踩的点统一在这里处理：
    - **端口决定加密方式**：465 是隐式 TLS（SMTP_SSL），587/25 是明文连接 + STARTTLS。
      原实现一律 SMTP_SSL，配 587 的企业邮箱会直接握手失败。
    - **显式 timeout**：smtplib 默认没有超时，对端不响应时能挂几分钟（尤其在被
      asyncio.to_thread 调度时会把线程池占死）。
    - **quit 失败不算发送失败**：对端已经收下邮件，此时抛错会让用户「收到码却提示失败」，
      且验证码记录没入库，彻底用不了。
    - **异常分类**：163 等在 RCPT 阶段拒收不可达域名时会直接断连
      （SMTPServerDisconnected），必须归到「收件人不可达」而不是抛英文底层错误给用户。
    """
    server, port, smtp_user, smtp_pass, smtp_from = _smtp_conf()
    msg = MIMEText(body, 'html', 'utf-8')
    # From 必须只对显示名做 RFC2047 编码，地址本身保持明文——
    # 若用 Header() 包住整个 "名 <addr>"，地址也会被编码成 encoded-word，
    # 多数 MTA 解析不出合法地址，同样按「信头 from 字段」拒收。
    msg['From'] = _format_from(smtp_from, smtp_user)
    msg['To'] = Header(email, 'utf-8')
    msg['Subject'] = Header(subject, 'utf-8')

    port = int(port or 465)
    try:
        client = (smtplib.SMTP_SSL(server, port, timeout=15) if port == 465
                  else smtplib.SMTP(server, port, timeout=15))
    except (OSError, smtplib.SMTPException) as e:
        raise MailDeliveryError('connect', _MAIL_USER_MESSAGES['connect'], e) from e

    try:
        if port != 465:
            client.ehlo()
            if client.has_extn('starttls'):
                client.starttls()
                client.ehlo()
        # 免认证中继（127.0.0.1:25、内网 postfix）没有账号密码，
        # 旧实现无条件 login() 会抛 SMTPNotSupportedError/AuthenticationError。
        _need_auth = True
        try:
            _need_auth = bool(configs.smtp_requires_auth())
        except Exception:
            _need_auth = bool(smtp_user and smtp_pass)
        if _need_auth and smtp_user:
            try:
                client.login(smtp_user, smtp_pass)
            except smtplib.SMTPAuthenticationError as e:
                raise MailDeliveryError('auth', _MAIL_USER_MESSAGES['auth'], e) from e

        # 信封 From：有账号用账号，否则用 From 头里的地址（免认证中继常见）
        _envelope_from = smtp_user or _extract_addr(msg['From']) or 'no-reply@localhost'
        try:
            client.sendmail(_envelope_from, [email], msg.as_string())
        except smtplib.SMTPRecipientsRefused as e:
            raise MailDeliveryError('recipient', _MAIL_USER_MESSAGES['recipient'], e) from e
        except smtplib.SMTPServerDisconnected as e:
            # 拒收不可达域名时，服务商常常不发 5xx 而是直接断开
            raise MailDeliveryError('recipient', _MAIL_USER_MESSAGES['recipient'], e) from e
        except smtplib.SMTPException as e:
            raise MailDeliveryError('send', _MAIL_USER_MESSAGES['send'], e) from e
    except MailDeliveryError:
        raise
    except (OSError, TimeoutError, smtplib.SMTPException) as e:
        raise MailDeliveryError('connect', _MAIL_USER_MESSAGES['connect'], e) from e
    finally:
        try:
            client.quit()
        except Exception:
            try:
                client.close()
            except Exception:
                pass

# Fernet 密钥（用于加密验证码 / 密码重置令牌）
_fernet_key: bytes | None = None


def _get_fernet() -> Fernet:
    global _fernet_key
    if _fernet_key is not None:
        return Fernet(_fernet_key)
    if TOKEN_SECRET:
        raw = TOKEN_SECRET.encode('utf-8')
    else:
        raw = os.urandom(32)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b'email_utils_fernet', iterations=600000, backend=None)
    _fernet_key = base64.urlsafe_b64encode(kdf.derive(raw))
    return Fernet(_fernet_key)


def _encrypt_code(code: str) -> bytes:
    """使用 Fernet 加密验证码"""
    return _get_fernet().encrypt(code.encode('utf-8'))


def _decrypt_code(token: bytes) -> str:
    """解密 Fernet 加密的验证码"""
    return _get_fernet().decrypt(token).decode('utf-8')


# 验证码存储：{email: {'encrypted_code': <Fernet token>, 'expire_at': 1234567890, 'send_count': 0}}
_verification_codes = {}

# 验证码有效期（秒）
CODE_EXPIRE_SECONDS = 300  # 5 分钟
# 每天最多发送次数
MAX_SEND_PER_DAY = 10
# 发送间隔（秒）
SEND_INTERVAL = 60  # 1 分钟
# 单条验证码允许的最大错误次数（超过即作废，防 6 位码爆破）
_MAX_CODE_ATTEMPTS = 5

# 验证码字符集：大写字母 + 数字（36 字符）
CODE_CHARSET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
CODE_CHARSET_LEN = len(CODE_CHARSET)  # 36
CODE_LENGTH = 6                        # 6 位 → 36^6 ≈ 2.1B 种组合


def _secure_randint(n: int) -> int:
    """返回 [0, n) 范围内无偏的随机整数（使用 cryptography 底层随机源）"""
    if n <= 0:
        return 0
    if n & (n - 1) == 0:
        # 2 的幂时直接取模不产生偏斜
        return int.from_bytes(os.urandom(1), 'big') % n
    threshold = 256 - (256 % n)
    while True:
        val = int.from_bytes(os.urandom(1), 'big')
        if val < threshold:
            return val % n


def generate_code() -> str:
    """生成 6 位字母数字验证码（0-9A-Z），使用 cryptography 底层 CSPRNG"""
    return ''.join(CODE_CHARSET[_secure_randint(CODE_CHARSET_LEN)] for _ in range(CODE_LENGTH))


def send_verification_email(email: str) -> tuple[bool, str]:
    """发送验证码邮件
    
    Returns:
        (success: bool, message: str)
    """
    server, port, smtp_user, smtp_pass, smtp_from = _smtp_conf()
    # 是否可用取决于 smtp_configured()（支持本机/内网免认证中继），
    # 不能只看 user/pass —— 否则 127.0.0.1:25 这类中继会被误判成「未配置」。
    if not configs.smtp_configured():
        return False, "邮箱服务未配置"
    
    # 检查发送频率
    now = time.time()
    record = _verification_codes.get(email, {})
    
    if record:
        # 检查发送间隔
        last_send_time = record.get('last_send_time', 0)
        if now - last_send_time < SEND_INTERVAL:
            wait_seconds = int(SEND_INTERVAL - (now - last_send_time))
            return False, f"发送太频繁，请 {wait_seconds} 秒后再试"
        
        # 检查每日发送次数
        today_start = int(now // 86400 * 86400)
        if record.get('today_start') == today_start:
            if record.get('send_count', 0) >= MAX_SEND_PER_DAY:
                return False, "今日发送次数已达上限"
        else:
            # 新的一天，重置计数
            record['send_count'] = 0
            record['today_start'] = today_start
    
    # 生成验证码
    code = generate_code()
    
    # 构造邮件内容
    subject = "APIProxy - 注册验证码"
    body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto;">
        <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 30px; border-radius: 12px 12px 0 0;">
            <h2 style="color: white; margin: 0; font-size: 24px;">APIProxy</h2>
            <p style="color: rgba(255,255,255,0.9); margin: 8px 0 0 0; font-size: 14px;">邮箱验证码</p>
        </div>
        <div style="background: #fff; padding: 40px 30px; border-radius: 0 0 12px 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.1);">
            <p style="color: #333; font-size: 16px; margin: 0 0 20px 0;">您好，</p>
            <p style="color: #666; font-size: 14px; margin: 0 0 30px 0;">您正在注册 APIProxy账户，请使用以下验证码完成注册：</p>
            <div style="background: #f8f9fa; padding: 20px; border-radius: 8px; text-align: center; margin-bottom: 30px;">
                <span style="font-size: 36px; font-weight: bold; color: #667eea; letter-spacing: 8px;">{code}</span>
            </div>
            <p style="color: #999; font-size: 12px; margin: 0;">
                验证码有效期 5 分钟，请勿泄露给他人。<br>
                如果这不是您本人的操作，请忽略此邮件。
            </p>
        </div>
        <div style="text-align: center; color: #999; font-size: 12px; margin-top: 20px;">
            © 2026 APIProxy. All rights reserved.
        </div>
    </div>
    """
    
    try:
        _send_mail(email, subject, body)
        
        # 保存验证码记录（Fernet 加密存储）。
        # type 必须标成 register：否则注册码与密码重置码可跨用途复用。
        _verification_codes[email] = {
            'encrypted_code': _encrypt_code(code),
            'expire_at': now + CODE_EXPIRE_SECONDS,
            'send_count': record.get('send_count', 0) + 1,
            'today_start': record.get('today_start', int(now // 86400 * 86400)),
            'last_send_time': now,
            'type': 'register',
        }
        
        return True, "验证码已发送，请查收邮件"
    
    except Exception as e:
        # 底层 SMTP 异常只写服务端日志；前端展示的是分类后的、可操作的提示
        logging.error(f"[mail] 投递失败 to={email}: {e!r}")
        return False, str(e) if isinstance(e, MailDeliveryError) else _MAIL_USER_MESSAGES['send']


def verify_code(email: str, code: str, expected_type: str = None, expected_username: str = None) -> tuple[bool, str]:
    """验证验证码

    参数:
        email: 邮箱
        code: 用户输入的验证码
        expected_type: 期望的验证码类型（'register' / 'password_reset'），用于防止跨用途复用
        expected_username: 密码重置时期望的用户名，确保验证码与账号绑定

    Returns:
        (success: bool, message: str)
    """
    record = _verification_codes.get(email)

    if not record:
        return False, "请先获取验证码"

    # 错误次数上限：6 位码本身可爆破，必须限制单条验证码的尝试次数，
    # 命中上限直接作废（要求重新获取验证码）。
    attempts = int(record.get('failed_attempts') or 0)
    if attempts >= _MAX_CODE_ATTEMPTS:
        del _verification_codes[email]
        return False, "验证码错误次数过多，请重新获取"

    # 检查是否过期
    if time.time() > record['expire_at']:
        del _verification_codes[email]
        return False, "验证码已过期，请重新获取"

    # 检查验证码类型是否匹配（防止注册验证码用于密码重置等跨用途攻击）
    if expected_type is not None:
        actual = record.get('type')
        # 老记录可能没有 type（本字段是后加的）：历史上只有注册走 send_verification_email，
        # 因此缺省按注册码对待，避免升级瞬间把用户手上还有效的码判死。
        if actual is None and expected_type == 'register':
            actual = 'register'
        if actual != expected_type:
            del _verification_codes[email]
            return False, "验证码类型不匹配"

    # 检查用户名绑定（密码重置时，确保验证码属于该账号）
    if expected_username is not None and record.get('username') is not None and record.get('username') != expected_username:
        del _verification_codes[email]
        return False, "验证码与账号不匹配"

    # 解密并检查验证码
    try:
        stored_code = _decrypt_code(record['encrypted_code'])
        if stored_code != code:
            record['failed_attempts'] = attempts + 1
            return False, "验证码错误"
    except Exception:
        return False, "验证码错误"

    # 验证成功，删除验证码（一次性使用）
    del _verification_codes[email]

    return True, "验证成功"


def cleanup_expired_codes():
    """清理过期的验证码（可定期调用）"""
    now = time.time()
    expired_emails = [
        email for email, record in _verification_codes.items()
        if now > record.get('expire_at', 0)
    ]
    for email in expired_emails:
        del _verification_codes[email]


def send_password_reset_email(email: str, username: str) -> tuple[bool, str]:
    """发送密码重置验证码邮件
    
    Args:
        email: 收件人邮箱
        username: 用户名
    
    Returns:
        (success: bool, message: str)
    """
    server, port, smtp_user, smtp_pass, smtp_from = _smtp_conf()
    # 是否可用取决于 smtp_configured()（支持本机/内网免认证中继），
    # 不能只看 user/pass —— 否则 127.0.0.1:25 这类中继会被误判成「未配置」。
    if not configs.smtp_configured():
        return False, "邮箱服务未配置"
    
    # 检查发送频率
    now = time.time()
    record = _verification_codes.get(email, {})
    
    if record:
        # 检查发送间隔
        last_send_time = record.get('last_send_time', 0)
        if now - last_send_time < SEND_INTERVAL:
            wait_seconds = int(SEND_INTERVAL - (now - last_send_time))
            return False, f"发送太频繁，请 {wait_seconds} 秒后再试"
        
        # 检查每日发送次数
        today_start = int(now // 86400 * 86400)
        if record.get('today_start') == today_start:
            if record.get('send_count', 0) >= MAX_SEND_PER_DAY:
                return False, "今日发送次数已达上限"
        else:
            # 新的一天，重置计数
            record['send_count'] = 0
            record['today_start'] = today_start
    
    # 生成验证码
    code = generate_code()
    
    # 构造邮件内容
    subject = "APIProxy - 密码重置验证码"
    body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto;">
        <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 30px; border-radius: 12px 12px 0 0;">
            <h2 style="color: white; margin: 0; font-size: 24px;">APIProxy</h2>
            <p style="color: rgba(255,255,255,0.9); margin: 8px 0 0 0; font-size: 14px;">密码重置</p>
        </div>
        <div style="background: #fff; padding: 40px 30px; border-radius: 0 0 12px 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.1);">
            <p style="color: #333; font-size: 16px; margin: 0 0 20px 0;">您好，<strong>{username}</strong></p>
            <p style="color: #666; font-size: 14px; margin: 0 0 30px 0;">您正在请求重置密码，请使用以下验证码完成重置：</p>
            <div style="background: #f8f9fa; padding: 20px; border-radius: 8px; text-align: center; margin-bottom: 30px;">
                <span style="font-size: 36px; font-weight: bold; color: #667eea; letter-spacing: 8px;">{code}</span>
            </div>
            <p style="color: #999; font-size: 12px; margin: 0;">
                验证码有效期 5 分钟，请勿泄露给他人。<br>
                如果这不是您本人的操作，请忽略此邮件。
            </p>
        </div>
        <div style="text-align: center; color: #999; font-size: 12px; margin-top: 20px;">
            © 2026 APIProxy. All rights reserved.
        </div>
    </div>
    """
    
    try:
        _send_mail(email, subject, body)
        
        # 保存验证码记录（Fernet 加密存储）
        _verification_codes[email] = {
            'encrypted_code': _encrypt_code(code),
            'expire_at': now + CODE_EXPIRE_SECONDS,
            'send_count': record.get('send_count', 0) + 1,
            'today_start': record.get('today_start', int(now // 86400 * 86400)),
            'last_send_time': now,
            'type': 'password_reset',
            'username': username
        }
        
        return True, "验证码已发送，请查收邮件"
    
    except Exception as e:
        # 底层 SMTP 异常只写服务端日志；前端展示的是分类后的、可操作的提示
        logging.error(f"[mail] 投递失败 to={email}: {e!r}")
        return False, str(e) if isinstance(e, MailDeliveryError) else _MAIL_USER_MESSAGES['send']


def send_low_balance_email(email: str, username: str, balance: float, threshold: float) -> tuple[bool, str]:
    """发送余额不足提醒邮件

    Args:
        email: 收件人邮箱
        username: 用户名
        balance: 当前余额（¥）
        threshold: 预警阈值（¥）

    Returns:
        (success: bool, message: str)
    """
    server, port, smtp_user, smtp_pass, smtp_from = _smtp_conf()
    # 是否可用取决于 smtp_configured()（支持本机/内网免认证中继），
    # 不能只看 user/pass —— 否则 127.0.0.1:25 这类中继会被误判成「未配置」。
    if not configs.smtp_configured():
        return False, "邮箱服务未配置"

    subject = "APIProxy - 余额不足提醒"
    body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto;">
        <div style="background: linear-gradient(135deg, #f6ad3c 0%, #f5652c 100%); padding: 30px; border-radius: 12px 12px 0 0;">
            <h2 style="color: white; margin: 0; font-size: 24px;">余额不足提醒</h2>
            <p style="color: rgba(255,255,255,0.9); margin: 8px 0 0 0; font-size: 14px;">请及时充值</p>
        </div>
        <div style="background: #fff; padding: 40px 30px; border-radius: 0 0 12px 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.1);">
            <p style="color: #333; font-size: 16px; margin: 0 0 20px 0;">您好，<strong>{username}</strong></p>
            <p style="color: #666; font-size: 14px; margin: 0 0 30px 0;">您的账户余额已低于预警阈值，请及时充值，以免影响 API 调用。</p>
            <div style="background: #fff8ee; border: 1px solid #fde8c8; padding: 20px; border-radius: 8px; text-align: center; margin-bottom: 30px;">
                <p style="color: #999; font-size: 12px; margin: 0 0 8px 0;">当前余额</p>
                <span style="font-size: 36px; font-weight: bold; color: #e05d1a;">¥{balance:.4f}</span>
                <p style="color: #999; font-size: 12px; margin: 8px 0 0 0;">预警阈值 ¥{threshold:.2f}</p>
            </div>
            <p style="color: #999; font-size: 12px; margin: 0;">
                本提醒在 24 小时内不会重复发送。<br>
                如果这不是您本人的操作，请忽略此邮件。
            </p>
        </div>
        <div style="text-align: center; color: #999; font-size: 12px; margin-top: 20px;">
            © 2026 APIProxy. All rights reserved.
        </div>
    </div>
    """

    try:
        _send_mail(email, subject, body)

        return True, "提醒邮件已发送"

    except Exception as e:
        # 底层 SMTP 异常只写服务端日志；前端展示的是分类后的、可操作的提示
        logging.error(f"[mail] 投递失败 to={email}: {e!r}")
        return False, str(e) if isinstance(e, MailDeliveryError) else _MAIL_USER_MESSAGES['send']


def send_login_alert_email(email: str, username: str, ip: str, user_agent: str, login_time: str,
                           device_type: str = '', risk_level: str = '', risk_details: list = None) -> tuple[bool, str]:
    """发送异地登录提醒邮件
    
    Args:
        email: 收件人邮箱
        username: 用户名
        ip: 登录IP地址
        user_agent: 浏览器UA
        login_time: 登录时间
    
    Returns:
        (success: bool, message: str)
    """
    server, port, smtp_user, smtp_pass, smtp_from = _smtp_conf()
    # 是否可用取决于 smtp_configured()（支持本机/内网免认证中继），
    # 不能只看 user/pass —— 否则 127.0.0.1:25 这类中继会被误判成「未配置」。
    if not configs.smtp_configured():
        return False, "邮箱服务未配置"
    
    # 构造邮件内容
    severity_labels = {'safe': '安全', 'warn': '警告', 'restrict': '限制(临时封禁1小时)', 'ban': '严重(临时封禁24小时)'}
    risk_label = severity_labels.get(risk_level, '') if risk_level else ''
    extra_rows = ''
    if device_type:
        extra_rows += f"""
                    <tr>
                        <td style="padding: 8px 0; color: #666;">设备类型：</td>
                        <td style="padding: 8px 0; color: #333;">{device_type}</td>
                    </tr>"""
    if risk_label:
        extra_rows += f"""
                    <tr>
                        <td style="padding: 8px 0; color: #666;">风险等级：</td>
                        <td style="padding: 8px 0; color: #c53030; font-weight: bold;">{risk_label}</td>
                    </tr>"""
    if risk_details:
        details_html = '<br>'.join(f"· {d}" for d in risk_details[:5])
        extra_rows += f"""
                    <tr>
                        <td style="padding: 8px 0; color: #666; vertical-align: top;">风险明细：</td>
                        <td style="padding: 8px 0; color: #333;">{details_html}</td>
                    </tr>"""
    subject = "APIProxy - 异地登录提醒"
    body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto;">
        <div style="background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%); padding: 30px; border-radius: 12px 12px 0 0;">
            <h2 style="color: white; margin: 0; font-size: 24px;">⚠️ 安全提醒</h2>
            <p style="color: rgba(255,255,255,0.9); margin: 8px 0 0 0; font-size: 14px;">检测到异地登录</p>
        </div>
        <div style="background: #fff; padding: 40px 30px; border-radius: 0 0 12px 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.1);">
            <p style="color: #333; font-size: 16px; margin: 0 0 20px 0;">您好，<strong>{username}</strong></p>
            <p style="color: #666; font-size: 14px; margin: 0 0 30px 0;">我们检测到您的账号在新的设备/IP上登录，如果这不是您本人操作，请立即修改密码。</p>
            
            <div style="background: #fff5f5; border: 1px solid #fed7d7; padding: 20px; border-radius: 8px; margin-bottom: 30px;">
                <h4 style="color: #c53030; margin: 0 0 15px 0; font-size: 14px;">登录详情</h4>
                <table style="width: 100%; font-size: 13px;">
                    <tr>
                        <td style="padding: 8px 0; color: #666; width: 80px;">IP地址：</td>
                        <td style="padding: 8px 0; color: #333; font-family: monospace;">{ip}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; color: #666;">登录时间：</td>
                        <td style="padding: 8px 0; color: #333;">{login_time}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; color: #666;">设备信息：</td>
                        <td style="padding: 8px 0; color: #333; word-break: break-all;">{user_agent}</td>
                    </tr>{extra_rows}
                </table>
            </div>
            
            <p style="color: #999; font-size: 12px; margin: 0;">
                如果这是您本人的操作，可以忽略此邮件。<br>
                如果不是您本人操作，请立即修改密码，确保账号安全。
            </p>
        </div>
        <div style="text-align: center; color: #999; font-size: 12px; margin-top: 20px;">
            © 2026 APIProxy. All rights reserved.
        </div>
    </div>
    """
    
    try:
        _send_mail(email, subject, body)
        
        return True, "提醒邮件已发送"
    
    except Exception as e:
        # 底层 SMTP 异常只写服务端日志；前端展示的是分类后的、可操作的提示
        logging.error(f"[mail] 投递失败 to={email}: {e!r}")
        return False, str(e) if isinstance(e, MailDeliveryError) else _MAIL_USER_MESSAGES['send']
