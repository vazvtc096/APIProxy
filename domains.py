"""多域访问：域名注册表 + 每域证书 / 签名 / 回调 / 站点标识。

设计目标
--------
一个进程同时服务多个域名。每个域名可以有自己的：

* TLS 证书与私钥（由 ``tls_front`` 按 SNI 选择）
* OAuth/JWT 签名密钥与 ``iss``（防止 A 域签发的 token 拿到 B 域用）
* WebAuthn RP ID / origin 白名单
* 支付回调基址、TOTP issuer、站点名、HSTS 策略、Cookie Domain
* 功能选择表达式（可选，叠加在全局选择之上）

配置（config.yaml）::

    domains:
      default: api.example.com       # Host 未命中时的落点
      strict: false                  # true = 未注册域名直接 404
      sites:
        - host: api.example.com
          aliases: [api2.example.com]
          cert: certs/api.crt
          key: certs/api.key
          callback_base: https://api.example.com
          site_name: APIProxy
          issuer: https://api.example.com
          jwt_secret: ""              # 留空 = 用全局 OAUTH_JWT_SECRET
          webauthn:
            rp_id: api.example.com
            origins: [https://api.example.com]
          hsts:
            enabled: true
            max_age: 31536000
            include_subdomains: true
            preload: false
          cookie_domain: ""
          features: ""

安全约束
--------
* ``X-Forwarded-Host`` 只在 **对端可信** 时采纳：回环 / 私网 / Cloudflare IP。
  任意客户端自带的 XFH 一律忽略，否则攻击者能把支付回调、OAuth issuer、
  WebAuthn origin 全部改到自己域名上。
* 未注册域名默认落到 ``default``（升级不炸）；``strict: true`` 时拒绝。
* 域名配置随 ``configs.reload()`` 热更新（注册了 reload hook）。
* 所有集合原地更新，避免 import 期持有引用的模块读到旧对象。
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

__all__ = [
    'DomainConfig', 'SITES', 'DEFAULT_HOST', 'STRICT',
    'reload', 'match', 'default', 'current', 'request_host',
    'cert_for_sni', 'signing_secret', 'issuer', 'callback_base',
    'webauthn_rp_id', 'webauthn_origins', 'hsts', 'site_name',
    'cookie_domain', 'features', 'public_base', 'status',
]

_HOST_RE = re.compile(r'^[a-z0-9.\-*]+$')


@dataclass
class DomainConfig:
    """单个域名的完整配置。字段缺省时调用方回退到全局配置。"""

    host: str
    aliases: tuple[str, ...] = ()
    cert: str = ''
    key: str = ''
    scheme: str = 'https'
    callback_base: str = ''
    site_name: str = ''
    issuer: str = ''
    jwt_secret: str = ''
    rp_id: str = ''
    origins: tuple[str, ...] = ()
    hsts: dict[str, Any] = field(default_factory=dict)
    cookie_domain: str = ''
    features: str = ''
    theme: str = ''

    def as_dict(self) -> dict[str, Any]:
        """管理端点用的脱敏视图（绝不返回 jwt_secret）。"""
        return {
            'host': self.host,
            'aliases': list(self.aliases),
            'cert': self.cert,
            'key': self.key,
            'scheme': self.scheme,
            'callback_base': self.callback_base,
            'site_name': self.site_name,
            'issuer': self.issuer,
            'jwt_secret_set': bool(self.jwt_secret),
            'rp_id': self.rp_id,
            'origins': list(self.origins),
            'hsts': dict(self.hsts),
            'cookie_domain': self.cookie_domain,
            'features': self.features,
            'theme': self.theme,
        }


# 原地更新：外部模块可能 ``from domains import SITES`` 持有引用
SITES: dict[str, DomainConfig] = {}
DEFAULT_HOST: str = ''
STRICT: bool = False

_lock = threading.RLock()
_alias_index: dict[str, str] = {}
_wildcards: tuple[tuple[str, str], ...] = ()
_loaded = False


# ---------------------------------------------------------------------------
# 配置解析
# ---------------------------------------------------------------------------
def _norm_host(value: Any) -> str:
    """规范化主机名：小写、去端口、去尾部点、去逗号前的代理链首项。"""
    s = str(value or '').strip().lower()
    if not s:
        return ''
    s = s.split(',')[0].strip()
    if s.startswith('['):                       # IPv6: [::1]:5000
        end = s.find(']')
        if end >= 0:
            return s[1:end].rstrip('.')
    if s.count(':') == 1:                       # host:port
        s = s.split(':', 1)[0]
    return s.rstrip('.')


def _str(value: Any, default: str = '') -> str:
    if value is None:
        return default
    return str(value).strip()


def _list(value: Any) -> tuple[str, ...]:
    if isinstance(value, (list, tuple, set)):
        return tuple(str(x).strip() for x in value if str(x).strip())
    s = _str(value)
    return tuple(x.strip() for x in re.split(r'[,\s;]+', s) if x.strip())


def _bool(value: Any, default: bool | None = None) -> bool | None:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _hsts(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    if 'enabled' in raw:
        out['enabled'] = _bool(raw.get('enabled'))
    if 'max_age' in raw:
        try:
            out['max_age'] = int(raw['max_age'])
        except (TypeError, ValueError):
            pass
    for key in ('include_subdomains', 'preload'):
        if key in raw:
            out[key] = _bool(raw.get(key))
    return out


def _sites_from(raw: Any) -> list[dict[str, Any]]:
    """兼容 sites 为列表或 {host: {...}} 字典两种写法。"""
    if isinstance(raw, (list, tuple)):
        return [dict(x) for x in raw if isinstance(x, dict)]
    if isinstance(raw, dict):
        out = []
        for host, cfg in raw.items():
            item = dict(cfg) if isinstance(cfg, dict) else {}
            item.setdefault('host', host)
            out.append(item)
        return out
    return []


def _build(raw: Any) -> None:
    global DEFAULT_HOST, STRICT, _wildcards

    node = raw if isinstance(raw, dict) else {}
    sites_in = _sites_from(node.get('sites'))

    built: dict[str, DomainConfig] = {}
    aliases: dict[str, str] = {}
    wild: list[tuple[str, str]] = []

    for item in sites_in:
        host = _norm_host(item.get('host') or item.get('domain'))
        if not host or not _HOST_RE.match(host):
            logger.warning('[domains] 忽略非法域名配置项：%r', item.get('host'))
            continue
        wa = item.get('webauthn') if isinstance(item.get('webauthn'), dict) else {}
        d = DomainConfig(
            host=host,
            aliases=tuple(_norm_host(x) for x in _list(item.get('aliases')) if _norm_host(x)),
            cert=_str(item.get('cert')),
            key=_str(item.get('key')),
            scheme=_str(item.get('scheme'), 'https') or 'https',
            callback_base=_str(item.get('callback_base')).rstrip('/'),
            site_name=_str(item.get('site_name')),
            issuer=_str(item.get('issuer')).rstrip('/'),
            jwt_secret=_str(item.get('jwt_secret') or item.get('jwt_signing_key')),
            rp_id=_str(wa.get('rp_id')),
            origins=_list(wa.get('origins')),
            hsts=_hsts(item.get('hsts')),
            cookie_domain=_str(item.get('cookie_domain')),
            features=_str(item.get('features')),
            theme=_str(item.get('theme')),
        )
        built[host] = d
        for alias in d.aliases:
            aliases[alias] = host
        if host.startswith('*.'):
            wild.append((host[2:], host))

    if not built:
        # 零配置：保持旧行为（所有域名共用全局配置）
        built['*'] = DomainConfig(host='*')
        default = '*'
    else:
        default = _norm_host(node.get('default')) or next(iter(built))
        if default not in built:
            logger.warning('[domains] default=%r 不在 sites 中，回退 %r', default, next(iter(built)))
            default = next(iter(built))

    with _lock:
        SITES.clear()
        SITES.update(built)
        _alias_index.clear()
        _alias_index.update(aliases)
        _wildcards = tuple(sorted(wild, key=lambda kv: -len(kv[0])))
        DEFAULT_HOST = default
        STRICT = bool(_bool(node.get('strict'), False))


def reload() -> None:
    """从 configs._RAW 重新读取域名表（配置热重载钩子）。"""
    global _loaded
    try:
        try:
            from . import configs
        except ImportError:      # tls_front 以顶层脚本方式运行时
            import configs       # type: ignore[no-redef]
        raw = getattr(configs, '_RAW', {}) or {}
        _build(raw.get('domains'))
        _loaded = True
    except Exception as e:  # 配置坏了不能让服务起不来
        logger.error('[domains] 配置解析失败，保留上一份：%s', e)


def _ensure_loaded() -> None:
    global _loaded
    if _loaded:
        return
    reload()
    try:
        from . import configs
        configs.add_reload_hook(lambda changed: reload())
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 查询
# ---------------------------------------------------------------------------
def match(host: str | None) -> DomainConfig | None:
    """按主机名找配置。支持别名与 ``*.example.com`` 子域通配。"""
    _ensure_loaded()
    key = _norm_host(host)
    if not key:
        return None
    with _lock:
        if key in SITES:
            return SITES[key]
        canonical = _alias_index.get(key)
        if canonical:
            return SITES.get(canonical)
        for suffix, owner in _wildcards:
            if key.endswith('.' + suffix):
                return SITES.get(owner)
        # 零配置部署：'*' 表示所有域名共用同一份（旧行为）
        if '*' in SITES:
            return SITES['*']
    return None


def default() -> DomainConfig:
    _ensure_loaded()
    with _lock:
        return SITES.get(DEFAULT_HOST) or DomainConfig(host='*')


def current() -> DomainConfig:
    """当前请求所属域名；非请求上下文回退默认域名。"""
    try:
        from quart import g
        d = getattr(g, 'apx_domain', None)
        if isinstance(d, DomainConfig):
            return d
    except Exception:
        pass
    return default()


def _trusted_remote(remote: str) -> bool:
    """远端的确是本机 / 私网 / Cloudflare 才允许它声明 X-Forwarded-Host。"""
    try:
        ip = ipaddress.ip_address(str(remote or '').strip())
        if ip.is_loopback or ip.is_private or ip.is_link_local:
            return True
    except ValueError:
        pass
    try:
        from . import cloudflare
        return cloudflare.is_cloudflare_ip(remote)
    except Exception:
        return False


def request_host() -> str:
    """当前请求对外主机名。

    优先级：可信代理声明的 X-Forwarded-Host > Host。但 Host 若是**已注册的
    公网域名**则优先 Host——防止客户端自带 XFH 覆盖真实域名（CF 隧道会原样
    透传自定义头，不能假设代理一定会剥掉）。
    """
    try:
        from quart import request
        host = _norm_host(request.headers.get('Host') or '')
        remote = request.remote_addr or ''
        if not _trusted_remote(remote):
            return host
        forwarded = _norm_host(request.headers.get('X-Forwarded-Host') or '')
        if not forwarded:
            return host
        # Host 本身就是注册域名（TLS 直连 / 正常反代）：不信 XFH 覆盖
        if host and match(host) is not None and '*' not in SITES:
            return host
        # Host 是回环/内网/未注册（CF 隧道回源常见）：采信代理声明
        return forwarded
    except Exception:
        return ''


def resolve_request() -> tuple[DomainConfig, bool]:
    """在 before_request 中调用：解析并缓存当前域名。

    返回 ``(domain, ok)``。``strict=true`` 且域名未注册时 ``ok=False``，
    调用方应直接返回 404。
    """
    host = request_host()
    d = match(host)
    if d is None:
        if STRICT:
            return default(), False
        d = default()
    try:
        from quart import g
        g.apx_domain = d
        g.apx_request_host = host
    except Exception:
        pass
    return d, True


def cert_for_sni(sni: str | None) -> tuple[str, str]:
    """SNI → (cert, key)。未注册 SNI 回退默认证书。"""
    d = match(sni) or default()
    base = os.path.dirname(os.path.abspath(__file__))
    cert = d.cert or os.path.join(base, 'certs', 'server.crt')
    key = d.key or os.path.join(base, 'certs', 'server.key')
    return cert, key


def signing_secret(domain: DomainConfig | None = None) -> str:
    """本域 OAuth/JWT 签名密钥；未单独配置则用全局密钥。"""
    d = domain or current()
    if d and d.jwt_secret:
        return d.jwt_secret
    try:
        from .configs import OAUTH_JWT_SECRET
        return OAUTH_JWT_SECRET or ''
    except Exception:
        return ''


def issuer(domain: DomainConfig | None = None) -> str:
    """本域 token issuer；空字符串表示沿用历史值 ``APIProxy``。"""
    d = domain or current()
    return (d.issuer if d else '') or ''


def callback_base(domain: DomainConfig | None = None) -> str:
    """本域支付回调基址；空字符串表示沿用全局 payment.callback_base。"""
    d = domain or current()
    return (d.callback_base if d else '') or ''


def webauthn_rp_id(domain: DomainConfig | None = None) -> str:
    d = domain or current()
    return (d.rp_id if d else '') or ''


def webauthn_origins(domain: DomainConfig | None = None) -> tuple[str, ...]:
    d = domain or current()
    return (d.origins if d else ()) or ()


def hsts(domain: DomainConfig | None = None) -> dict[str, Any]:
    d = domain or current()
    return dict(d.hsts) if d else {}


def site_name(domain: DomainConfig | None = None) -> str:
    d = domain or current()
    return (d.site_name if d else '') or ''


def cookie_domain(domain: DomainConfig | None = None) -> str:
    d = domain or current()
    return (d.cookie_domain if d else '') or ''


def features(domain: DomainConfig | None = None) -> str:
    """域名级功能选择表达式（供 feature_registry 叠加）。"""
    d = domain or current()
    return (d.features if d else '') or ''


def public_base(domain: DomainConfig | None = None) -> str:
    """本站对外基址（OIDC 回调 / 文档宏用）。优先 issuer，其次回调基址，
    最后按请求 Host 与域名 scheme 拼装。"""
    d = domain or current()
    for val in ((d.issuer if d else ''), (d.callback_base if d else '')):
        if val:
            return val.rstrip('/')
    host = request_host()
    if host:
        scheme = (d.scheme if d else 'https') or 'https'
        return f'{scheme}://{host}'
    try:
        from .configs import BASEURL
        return (BASEURL or '').rstrip('/')
    except Exception:
        return ''


def status() -> list[dict[str, Any]]:
    _ensure_loaded()
    with _lock:
        return [SITES[k].as_dict() for k in sorted(SITES)]
