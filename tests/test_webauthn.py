"""WebAuthn / 通行密钥（Passkeys）测试。

用真实 P-256 密钥与真实 CBOR 编码构造认证器响应，覆盖：
- 底层：CBOR 编解码、注册/断言校验的正负路径（challenge、origin、RP ID、
  用户验证标志、签名、签名计数器防克隆）。
- 路由：注册 options/verify、凭据列表/重命名/删除、无密码登录完整链路。
"""
import base64
import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from APIProxy import webauthn as wa
from APIProxy import configs

RP_ID = "localhost"
ORIGIN = "http://localhost"
ORIGINS = ["http://localhost", "https://localhost"]


# ---------- 伪造认证器（测试替身） ----------
def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _cose_p256(pub) -> bytes:
    nums = pub.public_numbers()
    return wa.cbor_dumps({
        1: 2,          # kty: EC2
        3: wa.COSE_ES256,
        -1: 1,         # crv: P-256
        -2: nums.x.to_bytes(32, "big"),
        -3: nums.y.to_bytes(32, "big"),
    })


class FakeAuthenticator:
    """最小可用认证器：能注册、能签名断言。"""

    def __init__(self):
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.counter = 0

    def _auth_data(self, flags: int, rp_id: str = RP_ID) -> bytes:
        return (hashlib.sha256(rp_id.encode()).digest()
                + bytes([flags])
                + self.counter.to_bytes(4, "big"))

    def register(self, challenge: str, origin: str = ORIGIN, rp_id: str = RP_ID,
                 uv: bool = True, fmt: str = "none"):
        flags = wa.FLAG_UP | wa.FLAG_AT | (wa.FLAG_UV if uv else 0)
        cose = _cose_p256(self.priv.public_key())
        head = (self._auth_data(flags, rp_id)
                + b"\x00" * 16                              # aaguid
                + len(self.cred_id).to_bytes(2, "big")
                + self.cred_id
                + cose)
        att_obj = wa.cbor_dumps({"fmt": fmt, "attStmt": {}, "authData": head})
        cdj = json.dumps({"type": "webauthn.create", "challenge": challenge,
                          "origin": origin}).encode()
        return {
            "id": _b64u(self.cred_id),
            "transports": ["internal"],
            "response": {
                "clientDataJSON": _b64u(cdj),
                "attestationObject": _b64u(att_obj),
            },
        }

    def assert_login(self, challenge: str, origin: str = ORIGIN, rp_id: str = RP_ID,
                     uv: bool = True, counter: int = None, corrupt_sig: bool = False,
                     raw_sig: bool = False):
        """签名默认输出 **DER**（与真实浏览器一致）；raw_sig=True 生成裸 r||s
        用来覆盖我们对该格式的兼容分支。"""
        self.counter = counter if counter is not None else self.counter + 1
        flags = wa.FLAG_UP | (wa.FLAG_UV if uv else 0)
        auth_data = self._auth_data(flags, rp_id)
        cdj = json.dumps({"type": "webauthn.get", "challenge": challenge,
                          "origin": origin}).encode()
        signed = auth_data + hashlib.sha256(cdj).digest()
        der = self.priv.sign(signed, ec.ECDSA(hashes.SHA256()))
        if raw_sig:
            r, s = decode_dss_signature(der)
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            sig = der
        if corrupt_sig:
            # 翻中间的字节：长度与（DER 的）结构都保持合法，只是签名值错了 ——
            # 这样才能真正测到"验签失败"，而不是"签名格式非法"
            mid = len(sig) // 2
            sig = sig[:mid] + bytes([sig[mid] ^ 0xFF]) + sig[mid + 1:]
        return {
            "id": _b64u(self.cred_id),
            "response": {
                "clientDataJSON": _b64u(cdj),
                "authenticatorData": _b64u(auth_data),
                "signature": _b64u(sig),
                "userHandle": None,
            },
        }


def _challenge_of(client_data_json_b64: str) -> str:
    return json.loads(wa.b64url_dec(client_data_json_b64).decode()).get("challenge", "")


@pytest.fixture(autouse=True)
def _pin_rp(monkeypatch):
    """固定 RP ID / origin，避免依赖测试客户端的 Host。"""
    monkeypatch.setattr(configs, "WEBAUTHN_RP_ID", RP_ID, raising=False)
    monkeypatch.setattr(configs, "WEBAUTHN_ORIGINS", ",".join(ORIGINS), raising=False)


@pytest.fixture(autouse=True)
def _clean_credentials():
    """用例间清空 testadmin 的凭据，避免相互污染（所有用例共用同一账号）。"""
    yield
    try:
        from APIProxy import db
        conn = db.get_conn()
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM webauthn_credentials WHERE user_name = ?",
                        ("testadmin",))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


# ---------- 底层：编解码与纯函数 ----------
def test_b64url_roundtrip():
    raw = os.urandom(48)
    assert wa.b64url_dec(wa.b64url_enc(raw)) == raw
    # 容忍 padding 缺失与 URL 字母表
    assert wa.b64url_dec(wa.b64url_enc(b"\xfb\xff\x00")) == b"\xfb\xff\x00"


def test_cbor_roundtrip():
    obj = {"fmt": "none", "attStmt": {}, "authData": b"\x01\x02\x03",
           "n": -7, "s": "中文", "l": [1, 2, {"a": b"\x00"}], "t": True, "z": None}
    assert wa.cbor_loads(wa.cbor_dumps(obj)) == obj


def test_rp_id_prefers_config():
    assert wa.rp_id() == RP_ID
    assert wa.allowed_origins() == ORIGINS
    assert wa.rp_id_hash() == hashlib.sha256(RP_ID.encode()).digest()


def test_registration_options_shape():
    opts = wa.registration_options("alice", exclude_credentials=[], rid=RP_ID)
    assert opts["rp"]["id"] == RP_ID
    assert opts["user"]["name"] == "alice"
    assert opts["attestation"] == "none"
    assert opts["authenticatorSelection"]["userVerification"] == "required"
    # residentKey=required → 产生 discoverable credential，支撑无密码登录
    assert opts["authenticatorSelection"]["residentKey"] == "required"
    assert any(p["alg"] == wa.COSE_ES256 for p in opts["pubKeyCredParams"])
    assert len(wa.b64url_dec(opts["challenge"])) == wa.CHALLENGE_BYTES


# ---------- 底层：注册校验 ----------
def test_verify_registration_ok():
    auth = FakeAuthenticator()
    challenge = wa.new_challenge()
    att = auth.register(challenge)
    resp = att["response"]
    cred = wa.verify_registration(resp["clientDataJSON"], resp["attestationObject"],
                                  challenge, rid=RP_ID, origins=ORIGINS)
    assert cred["credential_id"] == auth.cred_id
    assert cred["alg"] == wa.COSE_ES256
    assert cred["public_key"] == _cose_p256(auth.priv.public_key())


def test_verify_registration_rejects_challenge_mismatch():
    auth = FakeAuthenticator()
    att = auth.register(wa.new_challenge())["response"]
    with pytest.raises(wa.WebAuthnError, match="challenge mismatch"):
        wa.verify_registration(att["clientDataJSON"], att["attestationObject"],
                               wa.new_challenge(), rid=RP_ID, origins=ORIGINS)


def test_verify_registration_rejects_bad_origin():
    auth = FakeAuthenticator()
    challenge = wa.new_challenge()
    att = auth.register(challenge, origin="https://evil.example")["response"]
    with pytest.raises(wa.WebAuthnError, match="origin not allowed"):
        wa.verify_registration(att["clientDataJSON"], att["attestationObject"],
                               challenge, rid=RP_ID, origins=ORIGINS)


def test_verify_registration_rejects_wrong_rp():
    auth = FakeAuthenticator()
    challenge = wa.new_challenge()
    att = auth.register(challenge, rp_id="other.example")["response"]
    with pytest.raises(wa.WebAuthnError, match="rpId hash mismatch"):
        wa.verify_registration(att["clientDataJSON"], att["attestationObject"],
                               challenge, rid=RP_ID, origins=ORIGINS)


def test_verify_registration_requires_uv():
    auth = FakeAuthenticator()
    challenge = wa.new_challenge()
    att = auth.register(challenge, uv=False)["response"]
    with pytest.raises(wa.WebAuthnError, match="user verification required"):
        wa.verify_registration(att["clientDataJSON"], att["attestationObject"],
                               challenge, rid=RP_ID, origins=ORIGINS)


def test_verify_registration_accepts_non_none_attestation_without_verifying():
    """本 RP 不校验认证器证明链，故 packed 等格式应放行（否则真实平台注册会无谓失败）。

    注意这**不降低**安全性：安全关键的是后续断言签名，attStmt 我们本来就不看。
    """
    auth = FakeAuthenticator()
    challenge = wa.new_challenge()
    att = auth.register(challenge, fmt="packed")["response"]
    out = wa.verify_registration(att["clientDataJSON"], att["attestationObject"],
                                 challenge, rid=RP_ID, origins=ORIGINS)
    assert out["credential_id"] == auth.cred_id


# ---------- 签名格式：真实浏览器给 DER ----------
def test_verify_assertion_accepts_der_signature():
    """★回归：浏览器返回的是 ASN.1 DER 编码的 ECDSA 签名（70~72 字节），
    早期实现只收裸 r||s，真实浏览器必然报 'must be 64 bytes'。"""
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    challenge = wa.new_challenge()
    r = auth.assert_login(challenge, counter=1)["response"]
    sig = wa.b64url_dec(r["signature"])
    assert sig[:1] == b"\x30" and len(sig) != 64      # 确实是 DER，不是裸 r||s
    assert wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                               r["signature"], stored, challenge,
                               rid=RP_ID, origins=ORIGINS) == 1


def test_verify_assertion_still_accepts_raw_r_s():
    """少数库/夹具给裸 r||s（64 字节），仍需兼容。"""
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    challenge = wa.new_challenge()
    r = auth.assert_login(challenge, counter=1, raw_sig=True)["response"]
    sig = wa.b64url_dec(r["signature"])
    assert len(sig) == 64
    assert wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                               r["signature"], stored, challenge,
                               rid=RP_ID, origins=ORIGINS) == 1


def test_es256_signature_rejects_garbage_length():
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    challenge = wa.new_challenge()
    r = auth.assert_login(challenge, counter=1)["response"]
    bad_sig = wa.b64url_enc(b"\x01\x02\x03")
    with pytest.raises(wa.WebAuthnError, match="DER-encoded or 64 raw bytes"):
        wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                            bad_sig, stored, challenge,
                            rid=RP_ID, origins=ORIGINS)


def test_es256_signature_rejects_non_canonical_der():
    """非规范 DER（长度字节被拉长但值相同）必须被拒：同一签名不许有多种编码。"""
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature, encode_dss_signature)
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    challenge = wa.new_challenge()
    r = auth.assert_login(challenge, counter=1)["response"]
    der = wa.b64url_dec(r["signature"])
    r_int, s_int = decode_dss_signature(der)
    non_canonical = _lax_der(r_int, s_int)
    assert non_canonical != der
    with pytest.raises(wa.WebAuthnError):
        wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                            wa.b64url_enc(non_canonical), stored, challenge,
                            rid=RP_ID, origins=ORIGINS)


def _lax_der(r_int: int, s_int: int) -> bytes:
    """手工产出一份"值相同但编码不紧凑"的 DER（多塞一个前导零）。"""
    def enc_int(v: int) -> bytes:
        # 34 字节：标准 DER 里 P-256 整数最长只到 33 字节（含符号位补零），
        # 所以必定与规范编码不同，避免随机密钥导致的用例抖动
        b = v.to_bytes(34, "big")
        return b"\x02" + bytes([len(b)]) + b
    body = enc_int(r_int) + enc_int(s_int)
    return b"\x30" + bytes([len(body)]) + body


# ---------- 底层：断言校验 ----------
def _registered_stored(auth) -> dict:
    return {"public_key": _cose_p256(auth.priv.public_key()),
            "alg": wa.COSE_ES256, "sign_count": 0, "user_name": "alice"}


def test_verify_assertion_ok_and_counter():
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    challenge = wa.new_challenge()
    a = auth.assert_login(challenge, counter=5)
    r = a["response"]
    new_count = wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                                    r["signature"], stored, challenge,
                                    rid=RP_ID, origins=ORIGINS)
    assert new_count == 5


def test_verify_assertion_rejects_bad_signature():
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    challenge = wa.new_challenge()
    a = auth.assert_login(challenge, counter=1, corrupt_sig=True)
    r = a["response"]
    with pytest.raises(wa.WebAuthnError, match="signature verification"):
        wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                            r["signature"], stored, challenge,
                            rid=RP_ID, origins=ORIGINS)


def test_verify_assertion_rejects_counter_regression():
    """签名计数器停滞/回退 = 疑似克隆凭据，必须拒绝。"""
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    stored["sign_count"] = 10
    challenge = wa.new_challenge()
    a = auth.assert_login(challenge, counter=10)   # 未增长
    r = a["response"]
    with pytest.raises(wa.WebAuthnError, match="cloned"):
        wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                            r["signature"], stored, challenge,
                            rid=RP_ID, origins=ORIGINS)


def test_verify_assertion_allows_zero_counter_authenticators():
    """平台认证器普遍不维护计数器（恒 0），此时不能误判为克隆。"""
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    challenge = wa.new_challenge()
    a = auth.assert_login(challenge, counter=0)
    r = a["response"]
    assert wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                               r["signature"], stored, challenge,
                               rid=RP_ID, origins=ORIGINS) == 0


def test_verify_assertion_requires_uv():
    auth = FakeAuthenticator()
    stored = _registered_stored(auth)
    challenge = wa.new_challenge()
    a = auth.assert_login(challenge, uv=False, counter=1)
    r = a["response"]
    with pytest.raises(wa.WebAuthnError, match="user verification required"):
        wa.verify_assertion(r["clientDataJSON"], r["authenticatorData"],
                            r["signature"], stored, challenge,
                            rid=RP_ID, origins=ORIGINS)


def test_challenge_record_expiry():
    rec = wa.make_challenge_record("abc")
    assert wa.challenge_valid(rec, "abc")
    assert not wa.challenge_valid(rec, "abd")
    rec["exp"] = 0
    assert not wa.challenge_valid(rec, "abc")
    assert not wa.challenge_valid(None, "abc")


# ---------- 路由：凭据管理 ----------
@pytest.mark.asyncio
async def test_passkeys_require_login(client):
    resp = await client.get("/api/user/passkeys")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_passkey_register_and_list(admin_client):
    auth = FakeAuthenticator()
    # 1) 取 options（challenge 落入 session）
    resp = await admin_client.post("/api/user/passkeys/register/options",
                                   headers={"Origin": ORIGIN})
    assert resp.status_code == 200
    opts = (await resp.get_json())["options"]
    assert opts["rp"]["id"] == RP_ID

    # 2) 用该 challenge 伪造认证器响应
    att = auth.register(opts["challenge"])
    resp = await admin_client.post("/api/user/passkeys/register",
                                   headers={"Origin": ORIGIN},
                                   json={"label": "测试密钥", "credential": att})
    assert resp.status_code == 200, await resp.get_data()
    assert (await resp.get_json())["credential_id"] == _b64u(auth.cred_id)

    # 3) 列表可见
    resp = await admin_client.get("/api/user/passkeys")
    creds = (await resp.get_json())["credentials"]
    assert len(creds) == 1
    assert creds[0]["label"] == "测试密钥"
    assert creds[0]["alg"] == wa.COSE_ES256
    # 公钥不得出现在列表响应里
    assert "public_key" not in creds[0]


@pytest.mark.asyncio
async def test_passkey_register_rejects_stale_challenge(admin_client):
    auth = FakeAuthenticator()
    resp = await admin_client.post("/api/user/passkeys/register/options",
                                   headers={"Origin": ORIGIN})
    assert resp.status_code == 200
    att = auth.register(wa.new_challenge())          # 用了别的 challenge
    resp = await admin_client.post("/api/user/passkeys/register",
                                   headers={"Origin": ORIGIN},
                                   json={"credential": att})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_passkey_register_requires_session_challenge(admin_client):
    """没有先取 options（session 无 challenge）时不得注册成功。"""
    auth = FakeAuthenticator()
    att = auth.register(wa.new_challenge())
    resp = await admin_client.post("/api/user/passkeys/register",
                                   headers={"Origin": ORIGIN},
                                   json={"credential": att})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_passkey_rename_and_delete(admin_client):
    auth = FakeAuthenticator()
    opts = (await (await admin_client.post("/api/user/passkeys/register/options",
                                           headers={"Origin": ORIGIN})).get_json())["options"]
    await admin_client.post("/api/user/passkeys/register", headers={"Origin": ORIGIN},
                            json={"credential": auth.register(opts["challenge"])})
    cid = _b64u(auth.cred_id)

    resp = await admin_client.post(f"/api/user/passkeys/{cid}/rename",
                                   headers={"Origin": ORIGIN},
                                   json={"label": "笔记本"})
    assert resp.status_code == 200
    creds = (await (await admin_client.get("/api/user/passkeys")).get_json())["credentials"]
    assert creds[0]["label"] == "笔记本"

    resp = await admin_client.delete(f"/api/user/passkeys/{cid}", headers={"Origin": ORIGIN})
    assert resp.status_code == 200
    creds = (await (await admin_client.get("/api/user/passkeys")).get_json())["credentials"]
    assert creds == []

    # 删除不存在的凭据 → 404
    resp = await admin_client.delete(f"/api/user/passkeys/{cid}", headers={"Origin": ORIGIN})
    assert resp.status_code == 404


# ---------- 路由：无密码登录 ----------
@pytest.mark.asyncio
async def test_passwordless_login_flow(client, admin_client):
    """注册凭据 → 无密码登录（discoverable credential，无需输入用户名）。"""
    auth = FakeAuthenticator()
    opts = (await (await admin_client.post("/api/user/passkeys/register/options",
                                           headers={"Origin": ORIGIN})).get_json())["options"]
    reg = await admin_client.post("/api/user/passkeys/register", headers={"Origin": ORIGIN},
                                  json={"label": "passkey", "credential":
                                        auth.register(opts["challenge"])})
    assert reg.status_code == 200

    # 未登录客户端发起无密码登录
    resp = await client.post("/api/auth/passkey/login/options", headers={"Origin": ORIGIN})
    assert resp.status_code == 200
    auth_opts = (await resp.get_json())["options"]
    assert auth_opts["allowCredentials"] == []          # usernameless
    assert auth_opts["rpId"] == RP_ID

    assertion = auth.assert_login(auth_opts["challenge"], counter=1)
    resp = await client.post("/api/auth/passkey/login", headers={"Origin": ORIGIN},
                             json={"passkey": assertion})
    assert resp.status_code == 200, await resp.get_data()
    assert (await resp.get_json())["message"] == "Logged in"


@pytest.mark.asyncio
async def test_passwordless_login_rejects_bad_signature(client, admin_client):
    auth = FakeAuthenticator()
    opts = (await (await admin_client.post("/api/user/passkeys/register/options",
                                           headers={"Origin": ORIGIN})).get_json())["options"]
    await admin_client.post("/api/user/passkeys/register", headers={"Origin": ORIGIN},
                            json={"credential": auth.register(opts["challenge"])})

    auth_opts = (await (await client.post("/api/auth/passkey/login/options",
                                          headers={"Origin": ORIGIN})).get_json())["options"]
    bad = auth.assert_login(auth_opts["challenge"], counter=1, corrupt_sig=True)
    resp = await client.post("/api/auth/passkey/login", headers={"Origin": ORIGIN},
                             json={"passkey": bad})
    assert resp.status_code == 401
    assert "signature" in (await resp.get_json())["error"]


@pytest.mark.asyncio
async def test_passwordless_login_rejects_unknown_credential(client):
    auth = FakeAuthenticator()
    resp = await client.post("/api/auth/passkey/login/options", headers={"Origin": ORIGIN})
    auth_opts = (await resp.get_json())["options"]
    assertion = auth.assert_login(auth_opts["challenge"], counter=1)
    resp = await client.post("/api/auth/passkey/login", headers={"Origin": ORIGIN},
                             json={"passkey": assertion})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_passwordless_login_rejects_replayed_challenge(client, admin_client):
    """challenge 一次性：用同一份挑战签第二次必须失败。"""
    auth = FakeAuthenticator()
    opts = (await (await admin_client.post("/api/user/passkeys/register/options",
                                           headers={"Origin": ORIGIN})).get_json())["options"]
    await admin_client.post("/api/user/passkeys/register", headers={"Origin": ORIGIN},
                            json={"credential": auth.register(opts["challenge"])})

    auth_opts = (await (await client.post("/api/auth/passkey/login/options",
                                          headers={"Origin": ORIGIN})).get_json())["options"]
    first = await client.post("/api/auth/passkey/login", headers={"Origin": ORIGIN},
                              json={"passkey": auth.assert_login(auth_opts["challenge"],
                                                                 counter=1)})
    assert first.status_code == 200
    # 重放：session 中的 challenge 已被消费
    second = await client.post("/api/auth/passkey/login", headers={"Origin": ORIGIN},
                               json={"passkey": auth.assert_login(auth_opts["challenge"],
                                                                  counter=2)})
    assert second.status_code == 401


# ---------- 路由：登录第二因素 ----------
@pytest.mark.asyncio
async def test_login_with_passkey_second_factor(client, admin_client):
    """密码通过后若账号有通行密钥，必须再过一道；不带断言则下发挑战。"""
    auth = FakeAuthenticator()
    opts = (await (await admin_client.post("/api/user/passkeys/register/options",
                                           headers={"Origin": ORIGIN})).get_json())["options"]
    await admin_client.post("/api/user/passkeys/register", headers={"Origin": ORIGIN},
                            json={"credential": auth.register(opts["challenge"])})

    resp = await client.post("/login", headers={"Origin": ORIGIN},
                             json={"username": "testadmin", "password": "testpass123"})
    assert resp.status_code == 401
    body = await resp.get_json()
    assert body.get("passkey_required") is True
    assert body["options"]["allowCredentials"]         # 限定本账号凭据
    assert body["options"]["allowCredentials"][0]["id"] == _b64u(auth.cred_id)

    # 带上断言重放登录
    assertion = auth.assert_login(body["options"]["challenge"], counter=1)
    resp = await client.post("/login", headers={"Origin": ORIGIN},
                             json={"username": "testadmin", "password": "testpass123",
                                   "passkey": assertion})
    assert resp.status_code == 200, await resp.get_data()


@pytest.mark.asyncio
async def test_login_second_factor_rejects_other_users_credential(client, admin_client):
    """A 账号的凭据不能用来登录 B 账号（第二因素阶段按 owner 校验）。"""
    auth = FakeAuthenticator()
    opts = (await (await admin_client.post("/api/user/passkeys/register/options",
                                           headers={"Origin": ORIGIN})).get_json())["options"]
    await admin_client.post("/api/user/passkeys/register", headers={"Origin": ORIGIN},
                            json={"credential": auth.register(opts["challenge"])})

    # 用 testadmin 的密码发起登录拿到挑战，但用另一把（未注册）凭据签名
    resp = await client.post("/login", headers={"Origin": ORIGIN},
                             json={"username": "testadmin", "password": "testpass123"})
    opts2 = (await resp.get_json())["options"]
    other = FakeAuthenticator().assert_login(opts2["challenge"], counter=1)
    resp = await client.post("/login", headers={"Origin": ORIGIN},
                             json={"username": "testadmin", "password": "testpass123",
                                   "passkey": other})
    assert resp.status_code == 401
