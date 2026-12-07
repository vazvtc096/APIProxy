"""注册式应用（App ID / App Secret）与 7 天授权有效期。

覆盖：
- 应用图标校验（data URL / 裸 base64 / 尺寸 / 拒绝 SVG）
- register_client 落库 owner 与图标，且本人创建的应用可按需申请高危 scope
- oauth_grants 的写入、7 天有效期判定、撤销
- grant_covers 的「权限扩大才重新确认」语义
- refresh token 受 7 天授权约束
"""
import asyncio
import base64
import time

from APIProxy import oauth

PNG_B64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"x" * 32).decode()


# --------------------------------------------------------------------------
# 图标
# --------------------------------------------------------------------------
def test_logo_normalized_to_data_url():
    assert oauth.normalize_logo(PNG_B64).startswith("data:image/png;base64,")
    wrapped = "data:image/jpeg;base64," + PNG_B64
    assert oauth.normalize_logo(wrapped).startswith("data:image/jpeg;base64,")


def test_logo_rejects_invalid_and_svg():
    assert oauth.normalize_logo("") == ""
    assert oauth.normalize_logo("not base64!!") == ""
    # SVG 一律不收（data URL 中的 SVG 是 XSS 载体）
    assert oauth.normalize_logo("data:image/svg+xml;base64," + PNG_B64) == ""
    assert oauth.normalize_logo("data:text/html;base64," + PNG_B64) == ""


def test_logo_rejects_oversize():
    big = base64.b64encode(b"x" * (oauth.MAX_LOGO_BYTES + 10)).decode()
    assert oauth.normalize_logo(big) == ""


# --------------------------------------------------------------------------
# 注册：owner 与 scope 钳制
# --------------------------------------------------------------------------
def test_register_client_stores_owner_and_logo():
    captured = {}

    async def _db(sql, args=()):
        captured["sql"] = sql
        captured["args"] = args
        return 1

    meta = {
        "client_name": "我的博客",
        "redirect_uris": ["https://blog.example/cb"],
        "scopes": "api profile",
        "logo_base64": PNG_B64,
        "description": "个人站点",
        "client_url": "https://blog.example",
        "token_endpoint_auth_method": "client_secret_basic",
    }
    resp = asyncio.run(oauth.register_client(_db, meta, owner_name="alice"))

    assert resp["client_secret"]                       # 机密客户端返回一次明文
    assert resp["logo_base64"].startswith("data:image/png;base64,")
    assert captured["args"][3] == "alice"              # owner_name 落库
    assert "logo_base64" in captured["sql"]


def test_user_app_can_request_sensitive_scope_when_not_clamped():
    """本人创建的应用不套用匿名注册的安全基线，高危 scope 得以保留（授权页会标红）。"""

    async def _db(sql, args=()):
        return 1

    resp = asyncio.run(oauth.register_client(
        _db, {"client_name": "Trusted", "redirect_uris": ["https://a/cb"],
              "scopes": "api user:write"},
        owner_name="alice", clamp_scopes=False))
    assert "user:write" in resp["scope"].split()


def test_anonymous_registration_still_clamps():
    async def _db(sql, args=()):
        return 1

    resp = asyncio.run(oauth.register_client(
        _db, {"client_name": "Anon", "redirect_uris": ["https://a/cb"],
              "scopes": "api user:write apikeys:write"}))
    assert "user:write" not in resp["scope"].split()
    assert "apikeys:write" not in resp["scope"].split()


# --------------------------------------------------------------------------
# 授权记录与 7 天有效期
# --------------------------------------------------------------------------
def test_upsert_grant_insert_then_update():
    calls = []
    state = {"exists": False}

    async def _db(sql, args=()):
        s = " ".join(str(sql).split())
        calls.append((s, args))
        if s.upper().startswith("SELECT"):
            return [{"id": 1}] if state["exists"] else []
        return 1

    # 第一次：没有记录 → INSERT
    asyncio.run(oauth.upsert_grant(_db, "c1", "u1", "alice", "api"))
    assert any(sql.startswith("INSERT INTO oauth_grants") for sql, _ in calls)

    state["exists"] = True
    calls.clear()
    # 第二次：已有记录 → UPDATE（同一 user × client 只保留一行）
    asyncio.run(oauth.upsert_grant(_db, "c1", "u1", "alice", "api profile"))
    assert any(sql.startswith("UPDATE oauth_grants") for sql, _ in calls)


def test_grant_expires_after_seven_days():
    now = int(time.time())

    def _db(factory):
        async def run(sql, args=()):
            return [factory()]
        return run

    fresh = {"client_id": "c1", "user_uid": "u1", "scope": "api",
             "expires_at": now + 60, "revoked": 0}
    stale = dict(fresh, expires_at=now - 1)
    revoked = dict(fresh, revoked=1)

    assert asyncio.run(oauth.get_valid_grant(_db(lambda: fresh), "c1", "u1")) is not None
    assert asyncio.run(oauth.get_valid_grant(_db(lambda: stale), "c1", "u1")) is None
    assert asyncio.run(oauth.get_valid_grant(_db(lambda: revoked), "c1", "u1")) is None
    assert oauth.GRANT_TTL == 7 * 86400


def test_grant_ttl_is_seven_days_exactly():
    captured = {}

    async def _db(sql, args=()):
        if str(sql).strip().upper().startswith("SELECT"):
            return []                      # 走 INSERT 分支，便于取参数
        captured["args"] = args
        return 1

    before = int(time.time())
    asyncio.run(oauth.upsert_grant(_db, "c1", "u1", "alice", "api"))
    granted_at, expires_at = captured["args"][4], captured["args"][5]
    assert granted_at >= before
    assert expires_at - granted_at == 7 * 86400


def test_grant_covers_only_when_scope_not_expanded():
    grant = {"scope": "api profile"}
    assert oauth.grant_covers(grant, "api") is True
    assert oauth.grant_covers(grant, "api profile") is True
    assert oauth.grant_covers(grant, "api profile posts:write") is False
    assert oauth.grant_covers({}, "api") is False


def test_revoke_grant_marks_and_kills_tokens():
    seen = []

    async def _db(sql, args=()):
        seen.append(" ".join(str(sql).split()))
        if sql.strip().upper().startswith("SELECT"):
            return [{"id": 1}]
        return 1

    assert asyncio.run(oauth.revoke_grant(_db, "c1", "u1")) is True
    joined = " | ".join(seen)
    assert "UPDATE oauth_grants SET revoked = 1" in joined
    assert "UPDATE oauth_tokens SET revoked = 1 WHERE client_id = ? AND user_uid = ?" in joined


def test_revoke_grant_unknown_returns_false():
    async def _db(sql, args=()):
        return []

    assert asyncio.run(oauth.revoke_grant(_db, "nope", "u1")) is False


# --------------------------------------------------------------------------
# refresh token 受 7 天授权约束
# --------------------------------------------------------------------------
def test_refresh_requires_live_grant():
    """授权过期后 refresh 必须失败，避免变成绕开用户同意的永久续命通道。"""
    now = int(time.time())

    async def _db(sql, args=()):
        if "FROM oauth_tokens" in str(sql):
            return [{"client_id": "c1", "user_uid": "u1", "user_name": "alice",
                     "scope": "api", "refresh_expires_at": now + 3600, "revoked": 0}]
        if "FROM oauth_grants" in str(sql):
            return []                        # 没有有效授权
        return 1

    assert asyncio.run(oauth.refresh_tokens(_db, "rt_x", "c1")) is None


def test_refresh_passes_with_live_grant(monkeypatch):
    monkeypatch.setattr(oauth, "OAUTH_JWT_SECRET", "unit-test-secret-32bytes")
    now = int(time.time())
    state = {"inserted": False}

    async def _db(sql, args=()):
        s = str(sql)
        if "FROM oauth_tokens" in s:
            return [{"client_id": "c1", "user_uid": "u1", "user_name": "alice",
                     "scope": "api", "refresh_expires_at": now + 3600, "revoked": 0}]
        if "FROM oauth_grants" in s:
            return [{"client_id": "c1", "user_uid": "u1", "scope": "api",
                     "expires_at": now + 600, "revoked": 0}]
        if "INSERT INTO oauth_tokens" in s:
            state["inserted"] = True
        return 1

    tokens = asyncio.run(oauth.refresh_tokens(_db, "rt_x", "c1"))
    assert tokens and tokens["access_token"]
    assert state["inserted"] is True
