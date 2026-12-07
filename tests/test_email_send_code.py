"""send-code 的响应契约与邮件投递细节。

回归点：
1. 接口必须返回 `success` 字段 —— 历史上后端只回 `message`，前端判断 `data.success`
   永远为假，导致「邮件已发出、界面提示发送失败、倒计时也不启动」。
2. SMTP 走线程执行，不阻塞事件循环。
3. 465 用隐式 TLS、587 用 STARTTLS。
4. 注册码带 type，不能用于密码重置；升级前无 type 的老记录仍按注册码处理。
"""
import time

import pytest
from conftest import CSRF_TOKEN

from APIProxy import email_utils


# --------------------------------------------------------------------------
# 接口契约
# --------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_send_code_returns_success_flag(admin_client, monkeypatch):
    def _fake_send(email):
        return True, "验证码已发送，请查收邮件"

    monkeypatch.setattr(email_utils, "send_verification_email", _fake_send)
    resp = await admin_client.post("/api/email/send-code", json={"email": "a@b.com"},
                                   headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 200
    body = await resp.get_json()
    assert body["success"] is True
    assert body["message"]


@pytest.mark.asyncio
async def test_send_code_failure_reports_error(admin_client, monkeypatch):
    def _fake_send(email):
        return False, "发送太频繁，请 42 秒后再试"

    monkeypatch.setattr(email_utils, "send_verification_email", _fake_send)
    resp = await admin_client.post("/api/email/send-code", json={"email": "a@b.com"},
                                   headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 400
    body = await resp.get_json()
    assert body["success"] is False
    assert "42" in body["error"]


@pytest.mark.asyncio
async def test_send_code_requires_email(admin_client):
    resp = await admin_client.post("/api/email/send-code", json={},
                                   headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 400


# --------------------------------------------------------------------------
# 验证码类型隔离
# --------------------------------------------------------------------------
def _put(email, code, **extra):
    email_utils._verification_codes[email] = {
        "encrypted_code": email_utils._encrypt_code(code),
        "expire_at": time.time() + 300,
        **extra,
    }


def test_register_code_cannot_be_used_for_password_reset():
    email_utils._verification_codes.clear()
    _put("u@example.com", "ABC123", type="register")
    ok, msg = email_utils.verify_code("u@example.com", "ABC123",
                                      expected_type="password_reset")
    assert ok is False
    assert "类型" in msg


def test_legacy_record_without_type_still_works_for_register():
    """升级前发出的注册码没有 type 字段，不能因此作废用户手上的码。"""
    email_utils._verification_codes.clear()
    _put("old@example.com", "XYZ789")
    ok, msg = email_utils.verify_code("old@example.com", "XYZ789",
                                      expected_type="register")
    assert ok is True, msg


def test_wrong_code_rejected():
    email_utils._verification_codes.clear()
    _put("u2@example.com", "ABC123", type="register")
    ok, _msg = email_utils.verify_code("u2@example.com", "WRONG1",
                                       expected_type="register")
    assert ok is False


# --------------------------------------------------------------------------
# 投递：端口决定加密方式 + quit 容错
# --------------------------------------------------------------------------
class _FakeClient:
    def __init__(self, host, port, timeout=None):
        self.port = port
        self.used = {"ehlo": False, "starttls": False, "login": False, "sent": False}
        _FakeClient.last = self

    def ehlo(self):
        self.used["ehlo"] = True

    def has_extn(self, name):
        return True

    def starttls(self):
        self.used["starttls"] = True

    def login(self, user, password):
        self.used["login"] = True

    def sendmail(self, sender, to, msg):
        self.used["sent"] = True

    def quit(self):
        self.used["quit"] = True

    def close(self):
        pass


def _patch_smtp(monkeypatch, port):
    monkeypatch.setattr(email_utils.configs, "SMTP_SETTINGS",
                        {"server": "smtp.example.com", "port": port,
                         "user": "u@example.com", "pass": "secret", "from": "APIProxy"})
    monkeypatch.setattr(email_utils.smtplib, "SMTP", _FakeClient)
    monkeypatch.setattr(email_utils.smtplib, "SMTP_SSL", _FakeClient)


def test_port_587_uses_starttls(monkeypatch):
    _patch_smtp(monkeypatch, 587)
    email_utils._send_mail("to@example.com", "标题", "<p>正文</p>")
    used = _FakeClient.last.used
    assert used["starttls"] is True
    assert used["sent"] is True


def test_port_465_skips_starttls(monkeypatch):
    _patch_smtp(monkeypatch, 465)
    email_utils._send_mail("to@example.com", "标题", "<p>正文</p>")
    used = _FakeClient.last.used
    assert used["starttls"] is False
    assert used["sent"] is True


def test_quit_failure_does_not_fail_delivery(monkeypatch):
    """对端已经收下邮件时，quit 抛错不能被当成发送失败。"""
    _patch_smtp(monkeypatch, 465)

    def _boom(self):
        raise ConnectionError("connection reset by peer")

    monkeypatch.setattr(_FakeClient, "quit", _boom)
    email_utils._send_mail("to@example.com", "标题", "<p>正文</p>")   # 不应抛异常


# --------------------------------------------------------------------------
# From 头：必须是合法地址，否则收件方 MTA 按「信头 from 字段」拒收退信
# --------------------------------------------------------------------------
def test_from_header_bare_name_becomes_valid_address(monkeypatch):
    """配置只写显示名「APIProxy」（即默认值）时，必须补成 显示名 <登录账号>。"""
    captured = {}

    def _cap(self, sender, to, msg):
        captured["msg"] = msg

    _patch_smtp(monkeypatch, 465)
    monkeypatch.setattr(_FakeClient, "sendmail", _cap)
    email_utils._send_mail("to@example.com", "标题", "<p>正文</p>")

    from email.parser import Parser
    parsed = Parser().parsestr(captured["msg"])
    from_addr = parsed.get("From")
    assert "u@example.com" in from_addr, from_addr
    assert "@" in from_addr and "APIProxy" in from_addr


def test_from_header_wrong_address_forces_login_account(monkeypatch):
    """From 地址与登录账号不一致时，163/QQ 会拒收——应强制改用登录账号。"""
    monkeypatch.setattr(email_utils.configs, "SMTP_SETTINGS",
                        {"server": "smtp.example.com", "port": 465,
                         "user": "u@example.com", "pass": "secret",
                         "from": "APIProxy <other@wrong.com>"})
    captured = {}

    def _cap(self, sender, to, msg):
        captured["msg"] = msg

    monkeypatch.setattr(email_utils.smtplib, "SMTP_SSL", _FakeClient)
    monkeypatch.setattr(_FakeClient, "sendmail", _cap)
    email_utils._send_mail("to@example.com", "标题", "<p>正文</p>")

    from email.parser import Parser
    from_addr = Parser().parsestr(captured["msg"]).get("From")
    assert "u@example.com" in from_addr
    assert "wrong.com" not in from_addr


def test_format_from_unit():
    """纯函数级：裸名/裸空/完整地址/显示名+地址 四种输入。"""
    assert email_utils._format_from("APIProxy", "u@example.com") == "APIProxy <u@example.com>"
    assert email_utils._format_from("", "u@example.com") == "u@example.com"
    assert email_utils._format_from("u@example.com", "u@example.com") == "u@example.com"
    assert (email_utils._format_from("APIProxy <other@x.com>", "u@example.com")
            == "APIProxy <u@example.com>")
    # 无登录账号（本机 / 内网免认证中继）：From 头仍需合法 mailbox，
    # 否则收件方按「信头 from 字段」退信
    assert email_utils._format_from("APIProxy", "") == "APIProxy <no-reply@localhost>"
    assert email_utils._format_from("a@b.com", "") == "a@b.com"


# --------------------------------------------------------------------------
# 真实复现：163 在 RCPT 拒收不可达域名时直接断连
# --------------------------------------------------------------------------
def _send_as_probe(monkeypatch, hook):
    _patch_smtp(monkeypatch, 465)
    hook(monkeypatch)
    email_utils._verification_codes.clear()
    return email_utils.send_verification_email("nobody@invaliddomain.invalid")


def test_unreachable_recipient_gets_actionable_hint(monkeypatch):
    """原报错「邮件发送失败: Connection unexpectedly closed」用户完全看不懂。"""
    import smtplib as _smtplib

    def _hook(m):
        def _boom(self, *a, **kw):
            raise _smtplib.SMTPServerDisconnected("Connection unexpectedly closed")
        m.setattr(_FakeClient, "sendmail", _boom)

    ok, msg = _send_as_probe(monkeypatch, _hook)
    assert ok is False
    assert "邮箱地址" in msg
    assert "Connection" not in msg, "不该把 SMTP 底层英文异常回显给用户"


def test_auth_failure_gets_distinct_hint(monkeypatch):
    import smtplib as _smtplib

    def _hook(m):
        def _bad(self, u, p):
            raise _smtplib.SMTPAuthenticationError(535, b"auth failed")
        m.setattr(_FakeClient, "login", _bad)

    ok, msg = _send_as_probe(monkeypatch, _hook)
    assert ok is False
    assert "授权" in msg


def test_connect_failure_gets_distinct_hint(monkeypatch):
    def _hook(m):
        def _boom(*a, **kw):
            raise OSError("timed out")
        m.setattr(email_utils.smtplib, "SMTP_SSL", _boom)

    ok, msg = _send_as_probe(monkeypatch, _hook)
    assert ok is False
    assert "暂时不可用" in msg
