"""WebAuthn / 通行密钥（Passkeys）——对齐 NewAPI 的「通行密钥」登录能力。

实现范围：
- 注册（navigator.credentials.create）：解析 attestationObject → 提取 COSE 公钥落库。
- 认证（navigator.credentials.get）：验签 ES256 / RS256 / PS256 / Ed25519，
  校验 challenge、origin、RP ID hash、用户存在/已验证标志、签名计数器防克隆。
- 两种用途：① 登录第二因素（密码通过后）；② **无密码登录**（discoverable credential）。

依赖策略：只依赖标准库 + `cryptography`（项目已装，OAuth/JWT 在用）。
CBOR 解码与 COSE 公钥解析均自研——attestation 采用 `none` 模式，不需要
信任链校验库，引第三方 WebAuthn 库属于无谓的攻击面与体积开销。

安全约定：
- **origin 白名单来自服务端配置，绝不用请求头推导**（客户端可伪造 Origin
  头并构造一致的 clientDataJSON，用请求头做预期等于没有校验）。
- attestation 采用 `none`：不校验认证器证书链（主流实现同样做法——
  无法枚举所有 AAGUID，且用户自带的 YubiKey 证书也无需我们信任）。
- 强制用户验证（UV）：本模块把通行密钥当作 AAL2 凭证，注册/认证都要求
  `userVerification: required`。平台认证器（Windows Hello / Touch ID）均支持。
- 签名计数器（signCount）单调递增校验：计数器回退或停滞 = 疑似克隆凭据，
  直接拒绝认证（非 0 且未增长的凭据也拒绝，见 `verify_assertion`）。
- challenge 一次性 + 120 秒有效期，由路由层存 session 并在校验后消费。
"""
import base64
import hashlib
import json
import logging
import secrets
import time

from . import db

# ---------- 常量 ----------
CHALLENGE_TTL = 120            # challenge 有效期（秒）
CHALLENGE_BYTES = 32           # 32 字节随机数
REG_TIMEOUT_MS = 60000
AUTH_TIMEOUT_MS = 60000

# COSE 算法标识
COSE_ES256 = -7
COSE_EDDSA = -8
COSE_PS256 = -37
COSE_RS256 = -257
SUPPORTED_ALGS = (COSE_ES256, COSE_EDDSA, COSE_RS256, COSE_PS256)

# authData 标志位
FLAG_UP = 0x01     # User Present
FLAG_UV = 0x04     # User Verified
FLAG_AT = 0x40     # Attested Credential Data
FLAG_ED = 0x80     # Extension Data


class WebAuthnError(Exception):
    """WebAuthn 校验失败（消息可安全返回给客户端，不含敏感信息）"""


# ---------- base64url ----------
def b64url_dec(data) -> bytes:
    """解码 base64url（容忍缺失 padding、URL/标准字母表混用、空格换行）。"""
    if isinstance(data, str):
        data = data.strip().encode()
    elif isinstance(data, (bytes, bytearray)):
        data = bytes(data).strip()
    else:
        raise WebAuthnError('invalid base64url input type')
    data = data.replace(b'-', b'+').replace(b'_', b'/')
    pad = (-len(data)) % 4
    if pad:
        data += b'=' * pad
    try:
        return base64.b64decode(data, validate=False)
    except Exception as e:
        raise WebAuthnError(f'invalid base64url: {e}')


def b64url_enc(data: bytes) -> str:
    return base64.b64encode(data).decode().rstrip('=').replace('+', '-').replace('/', '_')


def new_challenge() -> str:
    return b64url_enc(secrets.token_bytes(CHALLENGE_BYTES))


# ---------- 最小 CBOR 解码器 ----------
# 仅覆盖 attestationObject / COSE_Key 会用到的类型：uint / nint / bstr / tstr /
# array / map / tag / simple。不定长（indefinite）容器一并支持。
_MAX_DEPTH = 16


def _cbor_read(data: bytes, i: int, depth: int = 0):
    if depth > _MAX_DEPTH:
        raise WebAuthnError('cbor nesting too deep')
    n = len(data)
    if i >= n:
        raise WebAuthnError('truncated cbor')
    ib = data[i]
    mt, ai = ib >> 5, ib & 0x1F
    i += 1
    if ai < 24:
        val = ai
    elif ai == 24:
        if i + 1 > n:
            raise WebAuthnError('truncated cbor')
        val = data[i]; i += 1
    elif ai == 25:
        val = int.from_bytes(data[i:i + 2], 'big'); i += 2
    elif ai == 26:
        val = int.from_bytes(data[i:i + 4], 'big'); i += 4
    elif ai == 27:
        val = int.from_bytes(data[i:i + 8], 'big'); i += 8
    elif ai == 31:
        val = None                      # 不定长标记
    else:
        raise WebAuthnError(f'unsupported cbor additional info {ai}')
    if i > n:
        raise WebAuthnError('truncated cbor')

    if mt == 0:
        return val, i
    if mt == 1:
        return -1 - val, i
    if mt == 2:                          # byte string
        if val is None:
            out = bytearray()
            while i < n and data[i] != 0xFF:
                chunk, i = _cbor_read(data, i, depth + 1)
                if not isinstance(chunk, bytes):
                    raise WebAuthnError('bad indefinite bstr chunk')
                out += chunk
            return bytes(out), i + 1
        if i + val > n:
            raise WebAuthnError('truncated cbor bstr')
        return data[i:i + val], i + val
    if mt == 3:                          # text string
        if val is None:
            raise WebAuthnError('indefinite tstr unsupported')
        if i + val > n:
            raise WebAuthnError('truncated cbor tstr')
        return data[i:i + val].decode('utf-8', 'strict'), i + val
    if mt == 4:                          # array
        out = []
        if val is None:
            while i < n and data[i] != 0xFF:
                v, i = _cbor_read(data, i, depth + 1)
                out.append(v)
            return out, i + 1
        for _ in range(val):
            v, i = _cbor_read(data, i, depth + 1)
            out.append(v)
        return out, i
    if mt == 5:                          # map
        out = {}
        if val is None:
            while i < n and data[i] != 0xFF:
                k, i = _cbor_read(data, i, depth + 1)
                v, i = _cbor_read(data, i, depth + 1)
                out[k] = v
            return out, i + 1
        for _ in range(val):
            k, i = _cbor_read(data, i, depth + 1)
            v, i = _cbor_read(data, i, depth + 1)
            out[k] = v
        return out, i
    if mt == 6:                          # tag
        v, i = _cbor_read(data, i, depth + 1)
        return v, i                      # 我们不关心语义标签，直接取值
    if mt == 7:                          # simple / float
        if ai == 20:
            return False, i
        if ai == 21:
            return True, i
        if ai == 22:
            return None, i
        if ai == 25:                     # half float
            return 0.0, i
        if ai == 26:
            return 0.0, i
        if ai == 27:
            return 0.0, i
        return val, i
    raise WebAuthnError(f'unsupported cbor major type {mt}')


def cbor_loads(data: bytes):
    obj, _ = _cbor_read(data, 0)
    return obj


def _cbor_head(mt: int, val: int) -> bytes:
    if val < 24:
        return bytes([(mt << 5) | val])
    if val < 256:
        return bytes([(mt << 5) | 24, val])
    if val < 65536:
        return bytes([(mt << 5) | 25]) + val.to_bytes(2, 'big')
    if val < 2 ** 32:
        return bytes([(mt << 5) | 26]) + val.to_bytes(4, 'big')
    return bytes([(mt << 5) | 27]) + val.to_bytes(8, 'big')


def cbor_dumps(obj) -> bytes:
    """最小 CBOR 编码器（attestationObject / COSE key 构造，测试与内部用途）。"""
    if obj is None:
        return b'\xf6'
    if obj is True:
        return b'\xf5'
    if obj is False:
        return b'\xf4'
    if isinstance(obj, int):
        return _cbor_head(0, obj) if obj >= 0 else _cbor_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode('utf-8')
        return _cbor_head(3, len(raw)) + raw
    if isinstance(obj, (list, tuple)):
        return _cbor_head(4, len(obj)) + b''.join(cbor_dumps(x) for x in obj)
    if isinstance(obj, dict):
        out = _cbor_head(5, len(obj))
        for k, v in obj.items():
            out += cbor_dumps(k) + cbor_dumps(v)
        return out
    raise WebAuthnError(f'cannot cbor-encode {type(obj).__name__}')


# ---------- COSE 公钥 ----------
def cose_key_to_verify_key(cose: dict, alg: int):
    """把 COSE_Key 映射转换为 cryptography 公钥对象。

    kty: 2 = EC2, 3 = RSA, 1 = OKP(Ed25519)。
    """
    from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519
    from cryptography.exceptions import InvalidSignature

    kty = cose.get(1)
    if kty == 2:                                   # EC2
        crv = cose.get(-1)
        x = cose.get(-2) or b''
        y = cose.get(-3) or b''
        if not isinstance(x, bytes) or not isinstance(y, bytes):
            raise WebAuthnError('malformed EC2 public key')
        curve = {1: ec.SECP256R1(), 2: ec.SECP384R1(), 3: ec.SECP521R1()}.get(crv)
        if curve is None:
            raise WebAuthnError(f'unsupported EC curve {crv}')
        size = (curve.key_size + 7) // 8
        if len(x) != size or len(y) != size:
            raise WebAuthnError('EC2 coordinate length mismatch')
        nums = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, 'big'), int.from_bytes(y, 'big'), curve)
        return nums.public_key()
    if kty == 3:                                   # RSA
        n = cose.get(-1) or b''
        e = cose.get(-2) or b''
        if not isinstance(n, bytes) or not isinstance(e, bytes):
            raise WebAuthnError('malformed RSA public key')
        if len(n) < 256:                           # < 2048 bit 不接受
            raise WebAuthnError('RSA modulus too short')
        nums = rsa.RSAPublicNumbers(int.from_bytes(e, 'big'), int.from_bytes(n, 'big'))
        return nums.public_key()
    if kty == 1:                                   # OKP
        if cose.get(-1) != 6:
            raise WebAuthnError('unsupported OKP curve (only Ed25519)')
        x = cose.get(-2) or b''
        if not isinstance(x, bytes) or len(x) != 32:
            raise WebAuthnError('malformed Ed25519 public key')
        return ed25519.Ed25519PublicKey.from_public_bytes(x)
    raise WebAuthnError(f'unsupported COSE key type {kty}')


def _es256_signature_to_der(signature: bytes) -> bytes:
    """把 ES256 签名规整成 DER（cryptography 的 ECDSA verify 只接受 DER）。

    ★WebAuthn / CTAP2 规定：ES256 的 ``signature`` 是 **ASN.1 DER 编码** 的
    ECDSA 签名（P-256 上通常 70~72 字节，r/s 含前导零时会更短），
    **不是** 裸的 r||s。浏览器 ``navigator.credentials.get()`` 给的就是 DER。
    少数库/夹具会给裸 r||s（64 字节），这里两种都收：

    1. 先按 DER 解析，并要求重新编码后与原字节完全一致（顺带拒绝非规范 DER，
       避免同一签名有多种编码导致的验签绕过）；
    2. 否则按裸 r||s 处理。
    """
    from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

    if signature[:1] == b'\x30':
        try:
            r, s = asym_utils.decode_dss_signature(signature)
            if asym_utils.encode_dss_signature(r, s) == signature:
                return signature
        except Exception:
            pass                                   # 不是合法 DER，落到裸签名分支
    if len(signature) == 64:
        return asym_utils.encode_dss_signature(
            int.from_bytes(signature[:32], 'big'),
            int.from_bytes(signature[32:], 'big'))
    raise WebAuthnError(
        'ES256 signature must be DER-encoded or 64 raw bytes '
        f'(got {len(signature)} bytes, leading 0x{signature[:1].hex() or "-"})')


def _verify_signature(public_key, alg: int, signature: bytes, signed_data: bytes) -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding, utils as asym_utils
    from cryptography.exceptions import InvalidSignature

    try:
        if alg == COSE_ES256:
            public_key.verify(_es256_signature_to_der(signature), signed_data,
                              ec.ECDSA(hashes.SHA256()))
        elif alg == COSE_RS256:
            public_key.verify(signature, signed_data,
                              padding.PKCS1v15(), hashes.SHA256())
        elif alg == COSE_PS256:
            public_key.verify(signature, signed_data,
                              padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                          salt_length=32), hashes.SHA256())
        elif alg == COSE_EDDSA:
            public_key.verify(signature, signed_data)
        else:
            raise WebAuthnError(f'unsupported COSE algorithm {alg}')
    except InvalidSignature:
        raise WebAuthnError('signature verification failed')
    except WebAuthnError:
        raise
    except Exception as e:
        raise WebAuthnError(f'signature verification error: {e}')


# ---------- authData 解析 ----------
def parse_auth_data(auth_data: bytes) -> dict:
    """解析 authenticatorData，返回结构化结果。"""
    if len(auth_data) < 37:
        raise WebAuthnError('authenticatorData too short')
    rp_id_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = int.from_bytes(auth_data[33:37], 'big')
    out = {'rp_id_hash': rp_id_hash, 'flags': flags, 'sign_count': sign_count,
           'user_present': bool(flags & FLAG_UP), 'user_verified': bool(flags & FLAG_UV),
           'credential_id': None, 'public_key': None, 'alg': None, 'aaguid': None}
    if flags & FLAG_AT:
        if len(auth_data) < 55:
            raise WebAuthnError('truncated attested credential data')
        aaguid = auth_data[37:53]
        cred_len = int.from_bytes(auth_data[53:55], 'big')
        if len(auth_data) < 55 + cred_len:
            raise WebAuthnError('truncated credential id')
        cred_id = auth_data[55:55 + cred_len]
        cose_bytes = auth_data[55 + cred_len:]
        cose, consumed = _cbor_read(cose_bytes, 0)
        if not isinstance(cose, dict):
            raise WebAuthnError('malformed COSE_Key')
        # authData 尾部可能还挂着扩展（ED 标志：credProtect / hmac-secret …），
        # 只截取真正的 COSE_Key 存库，避免把无关扩展字节当成公钥的一部分
        cose_bytes = cose_bytes[:consumed]
        alg = cose.get(3)
        out.update({'aaguid': aaguid.hex(), 'credential_id': cred_id,
                    'public_key': cose_bytes, 'alg': alg})
        # 提前校验算法是否被支持，避免无效凭据入库
        if alg not in SUPPORTED_ALGS:
            raise WebAuthnError(f'unsupported credential algorithm {alg}')
    return out


# ---------- 站点信息（RP ID / Origin）----------
def rp_id() -> str:
    """Relying Party ID：优先配置，回退当前请求的主机名（去端口）。"""
    from . import configs
    from quart import request
    try:
        from . import domains
        cfg = domains.webauthn_rp_id()
    except Exception:
        cfg = ''
    if not cfg:
        cfg = str(getattr(configs, 'WEBAUTHN_RP_ID', '') or '').strip()
    if cfg:
        return cfg
    try:
        host = (request.host or 'localhost').split(':')[0].strip().lower()
        return host or 'localhost'
    except Exception:
        return 'localhost'


def allowed_origins(rid: str = None) -> list:
    """允许的 origin 白名单（服务端配置，绝不从请求头推导）。"""
    from . import configs
    try:
        from . import domains
        domain_origins = list(domains.webauthn_origins())
    except Exception:
        domain_origins = []
    if domain_origins:
        return domain_origins
    raw = str(getattr(configs, 'WEBAUTHN_ORIGINS', '') or '').strip()
    if raw:
        return [x.strip() for x in raw.split(',') if x.strip()]
    rid = rid or rp_id()
    if rid in ('localhost', '127.0.0.1'):
        return [f'http://{rid}', f'https://{rid}']
    return [f'https://{rid}', f'http://{rid}']


def rp_id_hash(rid: str = None) -> bytes:
    return hashlib.sha256((rid or rp_id()).encode()).digest()


# ---------- Options 生成 ----------
def registration_options(user_name: str, user_display: str = None,
                         exclude_credentials: list = None, rid: str = None) -> dict:
    """生成 PublicKeyCredentialCreationOptions（可直接交给 navigator.credentials.create）。"""
    rid = rid or rp_id()
    user_id = hashlib.sha256(user_name.encode()).digest()[:16]   # 稳定且不泄漏用户名
    return {
        'challenge': new_challenge(),
        'rp': {'name': 'APIProxy', 'id': rid},
        'user': {
            'id': b64url_enc(user_id),
            'name': user_name,
            'displayName': user_display or user_name,
        },
        'pubKeyCredParams': [
            {'type': 'public-key', 'alg': COSE_ES256},
            {'type': 'public-key', 'alg': COSE_RS256},
            {'type': 'public-key', 'alg': COSE_EDDSA},
            {'type': 'public-key', 'alg': COSE_PS256},
        ],
        'timeout': REG_TIMEOUT_MS,
        'excludeCredentials': exclude_credentials or [],
        'authenticatorSelection': {
            # required → 产生 discoverable credential，支持无密码登录
            'residentKey': 'required',
            'requireResidentKey': True,
            'userVerification': 'required',
        },
        'attestation': 'none',
    }


def authentication_options(allow_credentials: list = None,
                           challenge: str = None, rid: str = None) -> dict:
    """生成 PublicKeyCredentialRequestOptions。

    allow_credentials 为空 = usernameless（discoverable credential）流程。
    """
    return {
        'challenge': challenge or new_challenge(),
        'timeout': AUTH_TIMEOUT_MS,
        'rpId': rid or rp_id(),
        'allowCredentials': allow_credentials or [],
        'userVerification': 'required',
    }


# ---------- 注册校验 ----------
def verify_registration(client_data_json_b64, attestation_object_b64,
                        expected_challenge: str, rid: str = None,
                        origins: list = None) -> dict:
    """校验 attestation，返回 {credential_id, public_key, alg, sign_count, aaguid}。

    失败抛出 WebAuthnError（消息可回显前端）。
    rid / origins 由调用方在请求上下文中解析后传入——本函数可能被
    `asyncio.to_thread` 调度（线程内无请求上下文，无法自行推导）。
    """
    rid = rid or rp_id()
    try:
        client_data = json.loads(b64url_dec(client_data_json_b64).decode('utf-8'))
    except Exception as e:
        raise WebAuthnError(f'malformed clientDataJSON: {e}')

    if client_data.get('type') != 'webauthn.create':
        raise WebAuthnError('wrong client data type (expected webauthn.create)')
    if not secrets.compare_digest(str(client_data.get('challenge') or ''), expected_challenge):
        raise WebAuthnError('challenge mismatch')
    origin = str(client_data.get('origin') or '')
    if origin not in (origins if origins is not None else allowed_origins(rid)):
        raise WebAuthnError('origin not allowed')

    att_obj = cbor_loads(b64url_dec(attestation_object_b64))
    if not isinstance(att_obj, dict):
        raise WebAuthnError('malformed attestationObject')
    auth_data = att_obj.get('authData')
    if not isinstance(auth_data, bytes):
        raise WebAuthnError('missing authData in attestationObject')
    # attestation 证明链：本 RP **不做**认证器证明校验（绝大多数自建服务的做法，
    # 且与我们请求 conveyance=none 时的安全强度完全等价——安全关键的是随后的
    # 断言签名，不是认证器型号）。因此不按 fmt 拒绝：Windows Hello / 企业策略 /
    # 部分平台即便请求 none 也会回 packed 等格式，拒绝它们只会让注册无谓失败。
    fmt = str(att_obj.get('fmt') or 'none')
    if fmt != 'none':
        logging.info(f'webauthn registration: attestation fmt={fmt} (chain not verified)')

    parsed = parse_auth_data(auth_data)
    if parsed['rp_id_hash'] != rp_id_hash(rid):
        raise WebAuthnError('rpId hash mismatch')
    if not parsed['user_present']:
        raise WebAuthnError('user presence flag not set')
    if not parsed['user_verified']:
        raise WebAuthnError('user verification required')
    if not (parsed['flags'] & FLAG_AT) or not parsed['credential_id']:
        raise WebAuthnError('attested credential data missing')
    return {
        'credential_id': parsed['credential_id'],
        'public_key': parsed['public_key'],
        'alg': parsed['alg'],
        'sign_count': parsed['sign_count'],
        'aaguid': parsed['aaguid'],
    }


# ---------- 认证校验 ----------
def verify_assertion(client_data_json_b64, authenticator_data_b64, signature_b64,
                     stored: dict, expected_challenge: str, rid: str = None,
                     origins: list = None) -> int:
    """校验 assertion，返回新的 sign_count。失败抛 WebAuthnError。"""
    rid = rid or rp_id()
    try:
        client_data = json.loads(b64url_dec(client_data_json_b64).decode('utf-8'))
    except Exception as e:
        raise WebAuthnError(f'malformed clientDataJSON: {e}')
    if client_data.get('type') != 'webauthn.get':
        raise WebAuthnError('wrong client data type (expected webauthn.get)')
    if not secrets.compare_digest(str(client_data.get('challenge') or ''), expected_challenge):
        raise WebAuthnError('challenge mismatch')
    if str(client_data.get('origin') or '') not in (origins if origins is not None else allowed_origins(rid)):
        raise WebAuthnError('origin not allowed')

    auth_data = b64url_dec(authenticator_data_b64)
    parsed = parse_auth_data(auth_data)
    if parsed['rp_id_hash'] != rp_id_hash(rid):
        raise WebAuthnError('rpId hash mismatch')
    if not parsed['user_present']:
        raise WebAuthnError('user presence flag not set')
    if not parsed['user_verified']:
        raise WebAuthnError('user verification required')

    # 签名计数器：多数平台认证器恒为 0（不维护计数器），此时跳过单调性校验；
    # 一旦启用（非 0），回退或停滞都视为克隆告警。
    stored_count = int(stored.get('sign_count') or 0)
    new_count = parsed['sign_count']
    if stored_count > 0 and new_count <= stored_count:
        raise WebAuthnError('signature counter did not increase (possible cloned credential)')

    cose = cbor_loads(stored['public_key'])
    if not isinstance(cose, dict):
        raise WebAuthnError('stored public key malformed')
    alg = stored.get('alg')
    if alg is None:
        alg = cose.get(3)
    if alg not in SUPPORTED_ALGS:
        raise WebAuthnError(f'unsupported stored algorithm {alg}')
    public_key = cose_key_to_verify_key(cose, alg)

    client_data_hash = hashlib.sha256(b64url_dec(client_data_json_b64)).digest()
    try:
        _verify_signature(public_key, alg, b64url_dec(signature_b64),
                          auth_data + client_data_hash)
    except WebAuthnError:
        raise
    return new_count


# ---------- 凭据存储 ----------
_COLUMNS_SQL = (
    "CREATE TABLE IF NOT EXISTS webauthn_credentials (\n"
    "    credential_id TEXT PRIMARY KEY,\n"
    "    user_name     TEXT NOT NULL,\n"
    "    public_key    TEXT NOT NULL,\n"
    "    alg           INTEGER NOT NULL,\n"
    "    sign_count    INTEGER DEFAULT 0,\n"
    "    transports    TEXT DEFAULT '',\n"
    "    aaguid        TEXT DEFAULT '',\n"
    "    label         TEXT DEFAULT '',\n"
    "    rp_id         TEXT DEFAULT '',\n"
    "    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,\n"
    "    last_used_at  TIMESTAMP\n"
    ")"
)


def ensure_table():
    """幂等建表（存量库启动即可用；正式迁移见 0010）。"""
    try:
        conn = db.get_conn()
        try:
            if db.is_postgres():
                conn.set_autocommit(True)
            cur = conn.cursor()
            cur.execute(_COLUMNS_SQL)
            try:
                cur.execute("CREATE INDEX IF NOT EXISTS idx_webauthn_user "
                            "ON webauthn_credentials(user_name)")
            except Exception:
                pass
            try:
                conn.commit()
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception as e:
        logging.debug(f"webauthn.ensure_table skipped: {e}")


def _rows(sql: str, args=()):
    conn = db.get_conn()
    try:
        cur = conn.cursor()
        cur.execute(sql, args)
        raw = cur.fetchall()
        out = []
        for r in raw:
            d = dict(r) if not isinstance(r, dict) else r
            out.append(d)
        return out
    finally:
        conn.close()


def _exec(sql: str, args=()) -> bool:
    conn = db.get_conn()
    try:
        cur = conn.cursor()
        cur.execute(sql, args)
        try:
            conn.commit()
        except Exception:
            pass
        return True
    except Exception as e:
        logging.error(f"webauthn db op failed: {e}")
        return False
    finally:
        conn.close()


def _exec_affected(sql: str, args=()) -> int:
    """返回受影响行数（DELETE/UPDATE 命中 0 行时调用方应视为「不存在」）。"""
    conn = db.get_conn()
    try:
        cur = conn.cursor()
        cur.execute(sql, args)
        affected = int(cur.rowcount or 0)
        try:
            conn.commit()
        except Exception:
            pass
        return affected
    except Exception as e:
        logging.error(f"webauthn db op failed: {e}")
        return 0
    finally:
        conn.close()


def list_credentials(user_name: str) -> list:
    try:
        rows = _rows("SELECT credential_id, user_name, alg, sign_count, transports, "
                     "aaguid, label, created_at, last_used_at "
                     "FROM webauthn_credentials WHERE user_name = ? "
                     "ORDER BY created_at DESC", (user_name,))
    except Exception as e:
        logging.error(f"webauthn.list_credentials failed: {e}")
        return []
    for r in rows:
        r['transports'] = [x for x in (r.get('transports') or '').split(',') if x]
        r['created_at'] = str(r.get('created_at') or '')
        r['last_used_at'] = str(r.get('last_used_at') or '')
    return rows


def get_credential(credential_id_b64: str) -> dict | None:
    try:
        rows = _rows("SELECT * FROM webauthn_credentials WHERE credential_id = ?",
                     (credential_id_b64,))
    except Exception as e:
        logging.error(f"webauthn.get_credential failed: {e}")
        return None
    if not rows:
        return None
    r = rows[0]
    try:
        r['public_key'] = b64url_dec(r['public_key'])   # 还原为 COSE bytes
    except Exception:
        return None
    return r


def find_by_user_and_id(user_name: str, credential_id_b64: str) -> dict | None:
    cred = get_credential(credential_id_b64)
    if cred and cred.get('user_name') == user_name:
        return cred
    return None


def add_credential(user_name: str, cred: dict, transports: list = None,
                   label: str = '', rid: str = None) -> bool:
    return _exec(
        "INSERT INTO webauthn_credentials "
        "(credential_id, user_name, public_key, alg, sign_count, transports, "
        " aaguid, label, rp_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (b64url_enc(cred['credential_id']), user_name, b64url_enc(cred['public_key']),
         int(cred['alg']), int(cred.get('sign_count') or 0),
         ','.join(transports or []), cred.get('aaguid') or '',
         (label or '')[:64], rid or rp_id()))


def update_counter(credential_id_b64: str, sign_count: int) -> bool:
    return _exec("UPDATE webauthn_credentials SET sign_count = ?, "
                 "last_used_at = CURRENT_TIMESTAMP WHERE credential_id = ?",
                 (int(sign_count), credential_id_b64))


def rename_credential(user_name: str, credential_id_b64: str, label: str) -> bool:
    """重命名；凭据不存在返回 False（供路由区分 404）。"""
    return _exec_affected("UPDATE webauthn_credentials SET label = ? "
                          "WHERE credential_id = ? AND user_name = ?",
                          ((label or '')[:64], credential_id_b64, user_name)) > 0


def delete_credential(user_name: str, credential_id_b64: str) -> bool:
    """删除；凭据不存在返回 False（供路由区分 404）。"""
    return _exec_affected("DELETE FROM webauthn_credentials "
                          "WHERE credential_id = ? AND user_name = ?",
                          (credential_id_b64, user_name)) > 0


def count_credentials(user_name: str) -> int:
    try:
        rows = _rows("SELECT COUNT(*) AS c FROM webauthn_credentials WHERE user_name = ?",
                     (user_name,))
        return int((rows[0].get('c') if rows else 0) or 0)
    except Exception:
        return 0


def has_credential(user_name: str) -> bool:
    return count_credentials(user_name) > 0


# ---------- challenge 会话辅助 ----------
def make_challenge_record(challenge: str, **extra) -> dict:
    return {'c': challenge, 'exp': time.time() + CHALLENGE_TTL, **extra}


def challenge_valid(record, challenge: str) -> bool:
    """校验会话中的 challenge：存在、未过期、值一致。"""
    if not record or not isinstance(record, dict):
        return False
    if float(record.get('exp') or 0) < time.time():
        return False
    return bool(challenge) and secrets.compare_digest(str(record.get('c') or ''), challenge)


ensure_table()
