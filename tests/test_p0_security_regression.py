"""P0 安全回归测试 —— 覆盖此前零测试的安全/合规模块。

背景：`ja3 / honeypot / bastion / audit_server / auth_server / web_filter /
ip_audit / leak_guard / kill_switch / seq_anomaly / bot_score / tls_front /
twofa / redeem / exemption` 这些模块是 APIProxy 的核心差异化能力，但在
`tests/` 中此前没有任何覆盖（见 PRODUCT_READINESS.md 的 P0 清单）。

本文件先覆盖其中**无外部依赖、可确定性验证**的纯函数与内存状态部分：
  - kill_switch：熔断/豁免/TTL 状态机
  - leak_guard：出站密钥/PII 扫描与脱敏
  - bot_score：综合评分
  - web_filter：内容分类
  - ja3：JA3 计算与解析
  - twofa：TOTP 生成/校验
  - ip_audit：Token 加解密与防篡改
  - seq_anomaly：端点归一化
  - exemption：豁免密钥格式与哈希

DB / 网络相关的端到端场景（蜜罐落库、堡垒机审计、审计服务器外发、支付对账等）
留待后续 P0 迭代，见 PRODUCT_READINESS.md。
"""
import time
import uuid

import pytest

from APIProxy import (
    bastion,
    bot_score,
    exemption,
    honeypot,
    ip_audit,
    ja3,
    kill_switch,
    leak_guard,
    seq_anomaly,
    twofa,
    web_filter,
)


# --------------------------------------------------------------------------- #
# kill_switch：全局熔断状态机
# --------------------------------------------------------------------------- #
@pytest.fixture
def ks(monkeypatch):
    """隔离 kill_switch 全局状态，并 stub 掉 DB 留痕，保证快且无副作用。"""
    monkeypatch.setattr(kill_switch, "_record_event", lambda *a, **k: None)
    kill_switch.deactivate()
    yield
    kill_switch.deactivate()


def test_kill_switch_blocks_public_ip_when_active(ks):
    assert kill_switch.check("8.8.8.8")["blocked"] is False  # 未激活

    kill_switch.activate(reason="unit-test", ttl_min=0)
    r = kill_switch.check("8.8.8.8")
    assert r["blocked"] is True
    assert r["reason"] == "unit-test"
    assert r["bypass"] == ""


def test_kill_switch_loopback_always_exempt(ks):
    kill_switch.activate(reason="unit-test")
    assert kill_switch.check("127.0.0.1")["bypass"] == "loopback"
    assert kill_switch.check("::1")["bypass"] == "loopback"
    # 双栈监听下 IPv4 可能以 ::ffff:a.b.c.d 形式出现
    assert kill_switch.check("::ffff:127.0.0.1")["bypass"] == "loopback"


def test_kill_switch_private_net_exempt_when_allowed(ks, monkeypatch):
    monkeypatch.setattr(kill_switch.configs, "KILL_SWITCH_ALLOW_PRIVATE", True)
    kill_switch.activate(reason="unit-test")
    assert kill_switch.check("192.168.1.10")["blocked"] is False
    assert kill_switch.check("10.1.2.3")["bypass"] == "private"


def test_kill_switch_strict_mode_blocks_private(ks, monkeypatch):
    monkeypatch.setattr(kill_switch.configs, "KILL_SWITCH_ALLOW_PRIVATE", False)
    kill_switch.activate(reason="unit-test")
    assert kill_switch.check("192.168.1.10")["blocked"] is True


def test_kill_switch_ttl_expires(ks):
    kill_switch.activate(reason="ttl", ttl_min=1)
    # 把到期时间拨到过去，验证惰性解除
    kill_switch._state["expire_at"] = time.time() - 1
    r = kill_switch.check("8.8.8.8")
    assert r["blocked"] is False
    assert r["bypass"] == "expired"
    assert kill_switch.status()["active"] is False


def test_kill_switch_deactivate(ks):
    kill_switch.activate(reason="x")
    assert kill_switch.status()["active"] is True
    kill_switch.deactivate()
    assert kill_switch.status()["active"] is False
    assert kill_switch.check("8.8.8.8")["blocked"] is False


# --------------------------------------------------------------------------- #
# leak_guard：出站敏感信息扫描 / 脱敏
# --------------------------------------------------------------------------- #
@pytest.fixture(autouse=True)
def _leak_guard_on(monkeypatch):
    monkeypatch.setattr(leak_guard.configs, "LEAK_GUARD_ENABLED", True)


def test_leak_guard_detects_openai_key():
    hits = leak_guard.scan_text("token is sk-abcdefghijklmnopqrstuvwxyz012345")
    assert any(h["type"] == "openai_key" and h["severity"] == "critical" for h in hits)


def test_leak_guard_detects_aws_and_jwt():
    aws = leak_guard.scan_text("AKIAIOSFODNN7EXAMPLE")
    assert any(h["type"] == "aws_key" for h in aws)

    jwt = ("eyJhbGciOiJIUzI1NiJ9."
           "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
           "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    assert any(h["type"] == "jwt" for h in leak_guard.scan_text(jwt))


def test_leak_guard_redacts_critical_but_keeps_pii():
    text = "key=sk-abcdefghijklmnopqrstuvwxyz012345 phone 13800138000"
    clean, n = leak_guard.redact_text(text)
    assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in clean
    assert "[REDACTED:openai_key]" in clean
    assert "13800138000" in clean   # warn 级 PII 默认不脱敏
    assert n == 1


def test_leak_guard_clean_text_no_hits():
    assert leak_guard.scan_text("hello world, nothing secret here") == []
    assert leak_guard.scan_text("") == []


# --------------------------------------------------------------------------- #
# bot_score：综合评分
# --------------------------------------------------------------------------- #
def test_bot_score_synthetic_ja3():
    r = bot_score.score_bot(ja3_info={"synthetic": True})
    assert r["score"] >= 45
    assert "synthetic_ja3" in r["reasons"]


def test_bot_score_token_multi_ja3_is_strong_signal():
    r = bot_score.score_bot(token_binding={"shared_ja3": True})
    assert r["score"] >= 75
    assert "token_multi_ja3" in r["reasons"]


def test_bot_score_verified_bot_not_penalized():
    r = bot_score.score_bot(cf_verified_bot=True, cf_bot_score=99)
    assert r["score"] == 0
    assert "cf_verified_bot" in r["reasons"]


# --------------------------------------------------------------------------- #
# web_filter：内容分类
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text,expected", [
    ("/download/casino-game", "gambling"),
    ("/promo/porn", "adult"),
    ("/free-proxy/list", "proxy"),
    ("/api/v1/chat/completions", None),
    ("/favicon.ico", None),          # "av" 短词需词边界，不应误伤
    ("/java/applet", None),
])
def test_web_filter_classify(text, expected):
    assert web_filter.classify(text) == expected


# --------------------------------------------------------------------------- #
# ja3：JA3 计算与解析
# --------------------------------------------------------------------------- #
def test_ja3_compute_matches_parse():
    h = ja3.compute_ja3_hash("771", [4865, 4866], [0, 23], [29, 23], [0])
    assert len(h) == 32
    assert ja3.parse_ja3_string("771,4865-4866,0-23,29-23,0") == h


def test_ja3_parse_rejects_malformed():
    assert ja3.parse_ja3_string("not-a-ja3") is None
    assert ja3.parse_ja3_string("771,4865") is None
    assert ja3.parse_ja3_string("") is None


# --------------------------------------------------------------------------- #
# twofa：TOTP
# --------------------------------------------------------------------------- #
def test_totp_roundtrip():
    secret = twofa.generate_secret()
    code = twofa.code_at(secret)
    assert len(code) == 6 and code.isdigit()
    assert twofa.verify_code(secret, code) is True


def test_totp_rejects_stale_code():
    secret = twofa.generate_secret()
    stale = twofa.code_at(secret, ts=0)   # 1970 年的码，远超 ±1 步窗口
    assert twofa.verify_code(secret, stale) is False


def test_totp_rejects_malformed_code():
    secret = twofa.generate_secret()
    assert twofa.verify_code(secret, "abc") is False
    assert twofa.verify_code(secret, "") is False
    assert twofa.verify_code("", "123456") is False


def test_provisioning_uri():
    uri = twofa.provisioning_uri("alice", "JBSWY3DPEHPK3PXP")
    assert uri.startswith("otpauth://totp/")
    assert "secret=JBSWY3DPEHPK3PXP" in uri
    assert "issuer=APIProxy" in uri


# --------------------------------------------------------------------------- #
# ip_audit：Token 加解密 / 防篡改
# --------------------------------------------------------------------------- #
def test_ip_audit_token_roundtrip():
    token = "abc123:1.2.3.4:1700000000"
    blob = ip_audit.seal_token(token)
    assert blob != token
    assert ip_audit.unseal_token(blob) == token


def test_ip_audit_token_tamper_detected():
    blob = ip_audit.seal_token("payload")
    idx = len(blob) // 2
    tampered = blob[:idx] + ("A" if blob[idx] != "A" else "B") + blob[idx + 1:]
    assert ip_audit.unseal_token(tampered) is None


def test_ip_audit_token_garbage():
    assert ip_audit.unseal_token("not-base64!!!") is None
    assert ip_audit.unseal_token("") is None


def test_ip_audit_approved_grant_no_redirect_loop(monkeypatch):
    """审批完成后刷新等待页 → /grant?re=1 不得回跳 /ip-audit 形成无限 302。

    回归：render_page 的 approved 态跳 grant?re=1，旧实现无 g 参数时裸 redirect
    回 /ip-audit → 再次渲染 approved 页 → 再次跳回，浏览器卡死。
    """
    import asyncio

    from quart import Quart

    from APIProxy import configs

    monkeypatch.setattr(configs, "IP_ACCESS_MODE", "audit")
    monkeypatch.setattr(ip_audit, "_client_ip", lambda: "203.0.113.9")
    # 隔离内存状态，避免污染其它测试
    monkeypatch.setattr(ip_audit, "_records", {})
    monkeypatch.setattr(ip_audit, "_ip_index", {})
    monkeypatch.setattr(ip_audit, "_token_index", {})
    monkeypatch.setattr(ip_audit, "_token_plain", {})

    rec = ip_audit.get_or_create("203.0.113.9")
    assert rec is not None
    token, err = ip_audit.approve_access(rec["access_id"], "test")
    assert token and not err

    app = Quart(__name__)
    ip_audit.register_routes(app)

    async def probe():
        async with app.test_client() as c:
            # 第一跳：approved 页的 ?re=1 必须带着加密 grant 前进，而不是回 /ip-audit
            r1 = await c.get("/ip-audit/grant?re=1")
            assert r1.status_code == 302
            loc = r1.headers.get("Location", "")
            assert loc.startswith("/ip-audit/grant?g="), loc
            # 第二跳：凭 grant 换取 Cookie 并落到首页
            r2 = await c.get(loc)
            assert r2.status_code == 302
            assert r2.headers.get("Location") == "/"
            assert ip_audit.COOKIE_NAME in r2.headers.get("Set-Cookie", "")

    asyncio.run(probe())


def test_ip_audit_grant_without_approval_no_loop(monkeypatch):
    """未审批时 /grant?re=1 返回静态提示页，不自动回跳 /ip-audit。"""
    import asyncio

    from quart import Quart

    from APIProxy import configs

    monkeypatch.setattr(configs, "IP_ACCESS_MODE", "audit")
    monkeypatch.setattr(ip_audit, "_client_ip", lambda: "203.0.113.10")
    monkeypatch.setattr(ip_audit, "_records", {})
    monkeypatch.setattr(ip_audit, "_ip_index", {})
    monkeypatch.setattr(ip_audit, "_token_index", {})
    monkeypatch.setattr(ip_audit, "_token_plain", {})

    app = Quart(__name__)
    ip_audit.register_routes(app)

    async def probe():
        async with app.test_client() as c:
            r = await c.get("/ip-audit/grant?re=1")
            assert r.status_code == 403
            assert "Location" not in r.headers
            body = await r.get_data(as_text=True)
            assert "Apply again" in body

    asyncio.run(probe())


# --------------------------------------------------------------------------- #
# seq_anomaly：端点归一化
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("method,path,expected", [
    ("GET", "/v1/models", "get_models"),
    ("POST", "/v1/chat/completions", "post_chat_completions"),
    ("GET", "/api/admin/users/123", "get_admin_users"),
    ("GET", "/", "get_root"),
])
def test_normalize_endpoint(method, path, expected):
    assert seq_anomaly.normalize_endpoint(method, path) == expected


# --------------------------------------------------------------------------- #
# exemption：豁免密钥格式 / 哈希
# --------------------------------------------------------------------------- #
def test_exemption_key_format():
    key = exemption._generate_key()
    assert key.startswith(exemption.EXEMPTION_KEY_PREFIX)
    body = key[len(exemption.EXEMPTION_KEY_PREFIX):]
    assert len(body) == 48
    int(body, 16)   # 必须是合法十六进制


def test_exemption_hash_deterministic_and_salted():
    key = exemption._generate_key()
    assert exemption._hash_key(key) == exemption._hash_key(key)
    assert exemption._hash_key(key) != exemption._hash_key(key + "x")
    assert len(exemption._hash_key(key)) == 64   # SHA256 hex


# --------------------------------------------------------------------------- #
# audit_server：审计导出（纯函数）
# --------------------------------------------------------------------------- #
def test_audit_export_rows_json():
    import json
    from APIProxy import audit_server

    rows = [{
        "id": 1, "category": "security", "event_type": "login", "severity": "info",
        "user_uid": "u1", "user_name": "alice", "client_ip": "1.2.3.4",
        "node_id": "n1", "details": "ok", "created_at": "2026-10-31 10:00:00",
    }]
    parsed = json.loads(audit_server.export_rows(rows, "json"))
    assert parsed[0]["event_type"] == "login"
    assert parsed[0]["client_ip"] == "1.2.3.4"


def test_audit_export_rows_csv():
    from APIProxy import audit_server

    rows = [{
        "id": 1, "category": "security", "event_type": "login", "severity": "info",
        "user_uid": "u1", "user_name": "alice", "client_ip": "1.2.3.4",
        "node_id": "n1", "details": "ok", "created_at": "2026-10-31 10:00:00",
    }]
    out = audit_server.export_rows(rows, "csv")
    header = out.splitlines()[0].split(",")
    assert header[:3] == ["id", "category", "event_type"]
    assert "login" in out


def test_audit_export_empty():
    from APIProxy import audit_server

    assert audit_server.export_rows([], "json").strip() == "[]"


# --------------------------------------------------------------------------- #
# redeem：兑换码生成（DB，使用隔离测试库）
# --------------------------------------------------------------------------- #
def test_redeem_generate_format_and_uniqueness():
    from APIProxy import redeem

    codes = redeem.generate_codes(3, 10.0, "pytest", note="unit")
    assert len(codes) == 3
    assert len(set(codes)) == 3
    for c in codes:
        parts = c.split("-")
        assert c.startswith("RD-")
        assert len(parts) == 3
        assert len(parts[1]) == 16 and len(parts[2]) == 16


def test_redeem_rejects_nonpositive_amount():
    from APIProxy import redeem

    with pytest.raises(ValueError):
        redeem.generate_codes(1, 0, "pytest")


# --------------------------------------------------------------------------- #
# honeypot：蜜罐布设 / 判定 / 拆除 / 过期
# --------------------------------------------------------------------------- #
@pytest.fixture
def hp_cfg(monkeypatch):
    monkeypatch.setattr(honeypot.configs, "HONEYPOT_ENABLED", True)
    monkeypatch.setattr(honeypot.configs, "HONEYPOT_ON_UNKNOWN_USER", True)
    monkeypatch.setattr(honeypot.configs, "HONEYPOT_ON_AUTOMATION_LOGIN", False)
    monkeypatch.setattr(honeypot.configs, "HONEYPOT_MAX_PER_IP", 3)
    monkeypatch.setattr(honeypot.configs, "HONEYPOT_FAKE_BALANCE", 12.34)
    monkeypatch.setattr(honeypot.configs, "HONEYPOT_TTL_MIN", 60)


def _bait_name():
    return "bait_" + uuid.uuid4().hex[:10]


async def test_honeypot_disabled(monkeypatch):
    monkeypatch.setattr(honeypot.configs, "HONEYPOT_ENABLED", False)
    r = await honeypot.maybe_bait("u", "h", "203.0.113.1", "", "", True, False)
    assert r == {"deployed": False, "reason": "disabled"}


async def test_honeypot_skips_non_automation(hp_cfg):
    r = await honeypot.maybe_bait("u", "h", "203.0.113.2", "", "", False, False)
    assert r["deployed"] is False
    assert r["reason"] == "not-automation"


async def test_honeypot_skips_real_account(hp_cfg):
    r = await honeypot.maybe_bait("u", "h", "203.0.113.3", "", "", True, True)
    assert r["deployed"] is False
    assert r["reason"] == "real-account-skip"


async def test_honeypot_deploy_detect_and_disarm(hp_cfg):
    name = _bait_name()
    r = await honeypot.deploy_honeypot(name, "hash", "203.0.113.10", "ja3x", "UA", "unit")
    assert r["deployed"] is True
    assert r["bait_username"] == name
    assert r["fake_balance"] == 12.34
    assert await honeypot.is_honeypot_account(name) is True
    assert any(x["bait_username"] == name for x in honeypot.list_honeypots(200))

    d = await honeypot.disarm_honeypot(name)
    assert d["disarmed"] is True
    assert await honeypot.is_honeypot_account(name) is False


async def test_honeypot_per_ip_cap(hp_cfg, monkeypatch):
    monkeypatch.setattr(honeypot.configs, "HONEYPOT_MAX_PER_IP", 1)
    ip = "203.0.113.11"
    n1, n2 = _bait_name(), _bait_name()
    r1 = await honeypot.deploy_honeypot(n1, "h", ip, "", "", "unit")
    assert r1["deployed"] is True
    r2 = await honeypot.deploy_honeypot(n2, "h", ip, "", "", "unit")
    assert r2["deployed"] is False
    assert "cap" in r2["reason"]
    await honeypot.disarm_honeypot(n1)


async def test_honeypot_expire_cleanup(hp_cfg):
    name = _bait_name()
    r = await honeypot.deploy_honeypot(name, "h", "203.0.113.12", "", "", "unit")
    assert r["deployed"] is True
    # 把到期时间拨到过去，验证清理
    await honeypot.async_db_query(
        "UPDATE honeypot_accounts SET expires_at='2000-01-01T00:00:00' WHERE bait_username=?",
        (name,),
    )
    cleaned = await honeypot.expire_honeypots()
    assert cleaned >= 1
    assert await honeypot.is_honeypot_account(name) is False


def test_honeypot_status(hp_cfg):
    s = honeypot.status()
    assert s["enabled"] is True
    assert "active" in s


# --------------------------------------------------------------------------- #
# bastion：审批工作流 / 命令审计
# --------------------------------------------------------------------------- #
@pytest.fixture
def bs_cfg(monkeypatch):
    monkeypatch.setattr(bastion.configs, "BASTION_ENABLED", True)
    monkeypatch.setattr(bastion.configs, "BASTION_RECORD_ADMIN_ROUTES", True)
    monkeypatch.setattr(bastion.configs, "BASTION_APPROVAL_ENABLED", True)
    monkeypatch.setattr(bastion.configs, "BASTION_RISK_COMMANDS", ["danger_cmd"])
    bastion._SESSIONS.clear()
    yield
    bastion._SESSIONS.clear()


def _op():
    return "pytest_op_" + uuid.uuid4().hex[:8]


def test_bastion_requires_approval(bs_cfg):
    assert bastion.requires_approval("danger_cmd") is True
    assert bastion.requires_approval("DANGER_CMD") is True
    assert bastion.requires_approval("safe_cmd") is False


def test_bastion_approval_disabled(monkeypatch):
    monkeypatch.setattr(bastion.configs, "BASTION_APPROVAL_ENABLED", False)
    assert bastion.requires_approval("danger_cmd") is False


def test_bastion_approval_workflow(bs_cfg):
    op = _op()
    r = bastion.pre_check_approval("danger_cmd", op)
    assert r is not None
    assert r["data"]["approval_required"] is True
    ticket = r["data"]["ticket_id"]
    assert any(p["ticket_id"] == ticket for p in bastion.pending_approvals())
    assert bastion.approve_ticket(ticket, "reviewer") is True
    assert bastion.pre_check_approval("danger_cmd", op) is None


def test_bastion_deny_keeps_requiring_approval(bs_cfg):
    op = _op()
    r = bastion.pre_check_approval("danger_cmd", op)
    ticket = r["data"]["ticket_id"]
    assert bastion.deny_ticket(ticket, "reviewer") is True
    assert bastion.pre_check_approval("danger_cmd", op) is not None


def test_bastion_record_command_and_session_audit(bs_cfg):
    op = _op()
    bastion.record_command(op, "list_users", [], "self",
                           {"success": True, "output": "ok"}, "1.2.3.4")
    sessions = bastion.list_sessions(200)
    sid = next((s["session_id"] for s in sessions if s.get("operator") == op), None)
    assert sid
    audit = bastion.get_session_audit(sid)
    assert any(a.get("command") == "list_users" for a in audit)


def test_bastion_record_admin_access(bs_cfg):
    op = _op()
    bastion.record_admin_access(op, "/api/admin/users", "GET", 200, "1.2.3.4")
    sessions = bastion.list_sessions(200)
    sid = next((s["session_id"] for s in sessions if s.get("operator") == op), None)
    assert sid
    audit = bastion.get_session_audit(sid)
    assert any(a.get("target") == "admin-route" for a in audit)


def test_bastion_disabled_records_nothing(monkeypatch):
    monkeypatch.setattr(bastion.configs, "BASTION_ENABLED", False)
    op = _op()
    bastion.record_command(op, "x", [], "self", {"success": True}, "")
    assert not any(s.get("operator") == op for s in bastion.list_sessions(200))
