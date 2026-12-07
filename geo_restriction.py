"""地域限制：按国家 / 省州 / 城市做黑名单或白名单访问控制。

支持三级粒度（规则之间是「或」关系，命中任意一条即算命中）：
    countries  ISO 3166-1 alpha-2，如 CN、US
    regions    ISO 3166-2 省/州代码，形如 CN-ZJ、US-CA
    cities     城市名，大小写不敏感，如 Hangzhou、San Francisco

位置数据来源（按可信度从高到低）：
1. Cloudflare 请求头 —— **仅在请求确实来自 Cloudflare 时采信**（该头客户端可伪造）：
   `CF-IPCountry`（所有套餐默认下发）、`CF-Region-Code` 与 `CF-IPCity`
   （需在 Cloudflare 控制台启用 Managed Transform「Add visitor location headers」，
   否则这两个头不存在，省州/城市规则不会命中）。
2. 本地 MaxMind GeoLite2（`geoip_db_path`，建议用 City 库）：可给出
   country / subdivisions / city 三级；用 Country 库时只有国家级。
3. 都没有 → 未知（按 `unknown` 策略 allow / block）。

判定顺序（任一命中即返回）：
- 未启用 → 放行
- 豁免：静态资源、健康检查、内部端点、控制台应急、回环/私网来源
- 未知国家 → unknown 策略
- blacklist：命中任意规则 → 拒绝
- whitelist：未命中任何规则 → 拒绝

运行时配置取自 `configs.GEO_RESTRICTION`（dict，可被 ops_settings 热更新）。
"""
import fnmatch
import ipaddress
import logging

from . import configs

# 无论如何都不受地域限制的路径（运维/健康检查/内部集群）
_EXEMPT_PREFIXES = (
    '/static/',
    '/internal/',
    '/ip-audit',
    '/api/console/',      # 应急控制台（自带密钥鉴权），保证被封地区仍能止血
)
_EXEMPT_PATHS = {
    '/health', '/healthz', '/api/health',
    '/favicon.ico', '/robots.txt',
}

# Cloudflare 对无法判定的来源返回 XX；Tor 返回 T1 —— 一律按未知处理
_UNKNOWN_CODES = {'', 'XX', 'T1'}

_mmdb_reader = None
_mmdb_path = None


# ---------------------------------------------------------------- 配置

def _raw() -> dict:
    return getattr(configs, 'GEO_RESTRICTION', None) or {}


def is_enabled() -> bool:
    return bool(_raw().get('enabled'))


def mode() -> str:
    m = str(_raw().get('mode') or 'blacklist').strip().lower()
    return m if m in ('blacklist', 'whitelist') else 'blacklist'


def unknown_policy() -> str:
    p = str(_raw().get('unknown') or 'allow').strip().lower()
    return p if p in ('allow', 'block') else 'allow'


def _split_items(value, allow_space=False):
    """把字符串/列表统一拆成条目列表（支持中英文逗号、分号、竖线）。

    allow_space=True 时额外按空白切分（国家/省州代码用；城市名含空格，不能切）。
    """
    if value is None:
        return []
    if isinstance(value, str):
        raw = [value]
    elif isinstance(value, (list, tuple, set)):
        raw = [str(v) for v in value]
    else:
        raw = [str(value)]
    out = []
    for chunk in raw:
        for sep in ('，', ';', '；', '|'):
            chunk = chunk.replace(sep, ',')
        parts = chunk.split(',')
        if allow_space:
            spaced = []
            for part in parts:
                spaced.extend(part.split())
            parts = spaced
        out.extend(parts)
    return [x.strip() for x in out if x and x.strip()]


def normalize_countries(value) -> list:
    """把 'cn, us,JP' 或 ['CN','US'] 规整为 ['CN','US','JP']（大写、去重、保序）。"""
    out, seen = [], set()
    for it in _split_items(value, allow_space=True):
        code = it.upper()
        # 仅接受 ASCII 两位字母（ISO 3166-1 alpha-2）；'中国' 这类也算 isalpha，必须排除
        if len(code) != 2 or not code.isascii() or not code.isalpha():
            continue
        if code in seen:
            continue
        seen.add(code)
        out.append(code)
    return out


def has_wildcard(text: str) -> bool:
    """规则里是否含通配符（`*` 任意长度、`?` 单个字符）。"""
    return '*' in (text or '') or '?' in (text or '')


def normalize_regions(value) -> list:
    """把 'cn-zj, US-CA' 规整为 ['CN-ZJ','US-CA']（ISO 3166-2 的 CC-RR 形式）。

    支持通配符：`US-*`（美国所有州）、`CN-ZJ*`（ZJ 开头）。国家部分必须是
    两位字母（不接受通配符，避免 `*-CA` 这种跨国歧义写法）。
    """
    out, seen = [], set()
    for it in _split_items(value, allow_space=True):
        code = it.upper().replace('_', '-').replace('/', '-').replace(' ', '')
        parts = [p for p in code.split('-') if p]
        if len(parts) != 2:
            continue
        cc, rr = parts
        if len(cc) != 2 or not cc.isascii() or not cc.isalpha():
            continue
        if not rr or len(rr) > 5:
            continue
        if not all(ch.isalnum() or ch in '*?' for ch in rr):
            continue
        key = f"{cc}-{rr}"
        if key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out


def normalize_cities(value) -> list:
    """城市名：去空白、去重（大小写不敏感），保留首次出现的写法。

    支持通配符：`San*`、`*zhou`、`S?n Francisco`。
    """
    out, seen = [], set()
    for it in _split_items(value):
        name = ' '.join(it.split())
        if not name or len(name) > 80:
            continue
        key = name.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(name)
    return out


def _sig_of(value):
    """把配置值转成可哈希签名（字符串不能按字符拆开）。"""
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    try:
        return tuple(value)
    except TypeError:
        return (str(value),)


_COMPILED = None
_COMPILED_SIG = None


def compiled() -> dict:
    """把规则规整成「精确集合 + 通配模式列表」，按配置签名缓存。

    配置由 ops_settings 热改（原地更新 dict），签名变化即自动重算，
    因此每次请求都能拿到最新规则，且不必重复做字符串规整。
    """
    global _COMPILED, _COMPILED_SIG
    cfg = _raw()
    sig = (_sig_of(cfg.get('countries')), _sig_of(cfg.get('regions')),
           _sig_of(cfg.get('cities')))
    if _COMPILED is not None and sig == _COMPILED_SIG:
        return _COMPILED

    region_list = normalize_regions(cfg.get('regions'))
    city_list = normalize_cities(cfg.get('cities'))
    data = {
        'countries': set(normalize_countries(cfg.get('countries'))),
        'region_exact': {r for r in region_list if not has_wildcard(r)},
        'region_glob': [r for r in region_list if has_wildcard(r)],
        'city_exact': {c.casefold() for c in city_list if not has_wildcard(c)},
        'city_glob': [c.casefold() for c in city_list if has_wildcard(c)],
    }
    _COMPILED, _COMPILED_SIG = data, sig
    return data


def countries() -> set:
    return set(compiled()['countries'])


def regions() -> set:
    c = compiled()
    return set(c['region_exact']) | set(c['region_glob'])


def cities() -> set:
    c = compiled()
    return set(c['city_exact']) | set(c['city_glob'])


# ---------------------------------------------------------------- 位置解析

def _cf_location_from(headers) -> dict:
    """从请求头取 Cloudflare 提供的位置（调用方负责确认链路可信）。"""
    def _get(name):
        try:
            return str(headers.get(name) or '').strip()
        except Exception:
            return ''

    country = _get('CF-IPCountry').upper()
    region = _get('CF-Region-Code').upper()
    city = _get('CF-IPCity')
    if country in _UNKNOWN_CODES:
        country = ''
    if not country:
        region = ''
    if region and country:
        region = f"{country}-{region}"
    return {'country': country, 'region': region, 'city': city}


def _cf_location() -> dict:
    """当前 HTTP 请求的位置；非 Cloudflare 链路返回空（防伪造头）。"""
    try:
        from quart import request
        from . import cloudflare
        if not cloudflare.is_cloudflare_request():
            return {'country': '', 'region': '', 'city': ''}
        return _cf_location_from(request.headers)
    except Exception:
        return {'country': '', 'region': '', 'city': ''}


def _mmdb_location(ip: str) -> dict:
    """本地 MaxMind 查询（可选）。City 库给三级，Country 库只有国家。"""
    global _mmdb_reader, _mmdb_path
    path = str(getattr(configs, 'GEOIP_DB_PATH', '') or '').strip()
    empty = {'country': '', 'region': '', 'city': ''}
    if not path or not ip:
        return empty
    try:
        if _mmdb_reader is None or _mmdb_path != path:
            import geoip2.database  # 可选依赖，未安装则跳过
            _mmdb_reader = geoip2.database.Reader(path)
            _mmdb_path = path
    except Exception as e:
        logging.debug(f"geoip reader open failed ({path}): {e}")
        return empty

    country = region = city = ''
    try:
        rec = _mmdb_reader.city(ip)
        country = (rec.country.iso_code or '').strip().upper()
        subs = getattr(rec, 'subdivisions', None) or []
        if subs:
            region = (subs.most_specific.iso_code or '').strip().upper()
        city = (rec.city.name or '').strip()
    except Exception:
        # Country 库 / 查不到城市：退回国家级查询
        try:
            rec = _mmdb_reader.country(ip)
            country = (rec.country.iso_code or '').strip().upper()
        except Exception as e:
            logging.debug(f"geoip lookup failed for {ip}: {e}")
            return empty

    if country in _UNKNOWN_CODES:
        return empty
    if region and country:
        region = f"{country}-{region}"
    else:
        region = ''
    return {'country': country, 'region': region, 'city': city}


def resolve_location(ip: str = '') -> dict:
    """解析客户端位置：{'country','region','city','source'}；拿不到时字段为空。

    仅使用本地可用数据（Cloudflare 头 / MaxMind），**不发网络请求**。
    需要在线兜底请用 `await resolve_location_for_check(ip)`。
    """
    loc = _cf_location()
    if loc.get('country'):
        loc['source'] = 'cloudflare'
        return loc
    loc = _mmdb_location(ip)
    if loc.get('country'):
        loc['source'] = 'mmdb'
        return loc
    return {'country': '', 'region': '', 'city': '', 'source': ''}


def resolve_country(ip: str = '') -> str:
    """仅取国家代码（兼容旧调用）。"""
    return resolve_location(ip).get('country') or ''


def _trusted_remote(remote: str) -> bool:
    """给定对端地址是否属于受信代理（与 cloudflare.is_cloudflare_request 同语义）。"""
    try:
        from . import cloudflare
        trusted = str(getattr(cloudflare, 'CLOUDFLARE_TRUSTED', 'auto') or 'auto').lower()
        if trusted == 'true':
            return True
        if trusted == 'false':
            return False
        return cloudflare.is_cloudflare_ip(remote or '')
    except Exception:
        return False


def resolve_location_ws(headers, remote: str, ip: str = '') -> dict:
    """WebSocket 场景的位置解析（WS 无 request 上下文，直接读握手头）。"""
    try:
        if _trusted_remote(remote):
            loc = _cf_location_from(headers)
            if loc.get('country'):
                loc['source'] = 'cloudflare'
                return loc
    except Exception:
        pass
    loc = _mmdb_location(ip or remote)
    if loc.get('country'):
        loc['source'] = 'mmdb'
        return loc
    return {'country': '', 'region': '', 'city': '', 'source': ''}


def resolve_country_ws(headers, remote: str, ip: str = '') -> str:
    """仅取国家代码（兼容旧调用）。"""
    return resolve_location_ws(headers, remote, ip).get('country') or ''


# ---------------------------------------------------------------- 在线查询（可选）

# 内置服务商的 URL 模板（{ip} 会被替换；custom 用配置里的 url_template）
_PROVIDER_TEMPLATES = {
    # ip-api 免费额度 45 次/分钟，region 字段即 ISO 3166-2 的省州代码
    'ip-api': ('http://ip-api.com/json/{ip}'
               '?fields=status,message,country,countryCode,region,regionName,city'),
    # ipapi.co 免费额度较低，region_code 是 ISO 3166-2 代码
    'ipapi': 'https://ipapi.co/{ip}/json/',
    # ipwho.is 免费、HTTPS，返回 country_code / region_code / city
    'ipwho': 'https://ipwho.is/{ip}',
    # ipinfo.io：country 是 ISO2，region 是**省州名称**（如 California），
    # 需靠 _REGION_NAME_TO_CODE 映射成 ISO 3166-2 代码；建议配 token（免费额度按月计）
    'ipinfo': 'https://ipinfo.io/{ip}/json?token={token}',
}

# ipinfo 这类只给省州「名称」的服务商：名称 -> ISO 3166-2 细分代码。
# 只收录最常用的四个国家/地区；未收录的国家/州名会被丢弃（不会误匹配）。
_REGION_NAME_TO_CODE = {
    'US': {
        'alabama': 'AL', 'alaska': 'AK', 'arizona': 'AZ', 'arkansas': 'AR',
        'california': 'CA', 'colorado': 'CO', 'connecticut': 'CT', 'delaware': 'DE',
        'florida': 'FL', 'georgia': 'GA', 'hawaii': 'HI', 'idaho': 'ID',
        'illinois': 'IL', 'indiana': 'IN', 'iowa': 'IA', 'kansas': 'KS',
        'kentucky': 'KY', 'louisiana': 'LA', 'maine': 'ME', 'maryland': 'MD',
        'massachusetts': 'MA', 'michigan': 'MI', 'minnesota': 'MN', 'mississippi': 'MS',
        'missouri': 'MO', 'montana': 'MT', 'nebraska': 'NE', 'nevada': 'NV',
        'new hampshire': 'NH', 'new jersey': 'NJ', 'new mexico': 'NM', 'new york': 'NY',
        'north carolina': 'NC', 'north dakota': 'ND', 'ohio': 'OH', 'oklahoma': 'OK',
        'oregon': 'OR', 'pennsylvania': 'PA', 'rhode island': 'RI',
        'south carolina': 'SC', 'south dakota': 'SD', 'tennessee': 'TN', 'texas': 'TX',
        'utah': 'UT', 'vermont': 'VT', 'virginia': 'VA', 'washington': 'WA',
        'west virginia': 'WV', 'wisconsin': 'WI', 'wyoming': 'WY',
        'district of columbia': 'DC',
    },
    'CN': {
        'beijing': 'BJ', 'tianjin': 'TJ', 'hebei': 'HE', 'shanxi': 'SX',
        'inner mongolia': 'NM', 'nei mongol': 'NM', 'liaoning': 'LN', 'jilin': 'JL',
        'heilongjiang': 'HL', 'shanghai': 'SH', 'jiangsu': 'JS', 'zhejiang': 'ZJ',
        'anhui': 'AH', 'fujian': 'FJ', 'jiangxi': 'JX', 'shandong': 'SD',
        'henan': 'HA', 'hubei': 'HB', 'hunan': 'HN', 'guangdong': 'GD',
        'guangxi': 'GX', 'hainan': 'HI', 'chongqing': 'CQ', 'sichuan': 'SC',
        'guizhou': 'GZ', 'yunnan': 'YN', 'tibet': 'XZ', 'xizang': 'XZ',
        'shaanxi': 'SN', 'gansu': 'GS', 'qinghai': 'QH', 'ningxia': 'NX',
        'xinjiang': 'XJ', 'taiwan': 'TW', 'hong kong': 'HK', 'macao': 'MO',
        'macau': 'MO',
    },
    'CA': {
        'alberta': 'AB', 'british columbia': 'BC', 'manitoba': 'MB',
        'new brunswick': 'NB', 'newfoundland and labrador': 'NL',
        'nova scotia': 'NS', 'northwest territories': 'NT', 'nunavut': 'NU',
        'ontario': 'ON', 'prince edward island': 'PE', 'quebec': 'QC',
        'saskatchewan': 'SK', 'yukon': 'YT',
    },
    'AU': {
        'new south wales': 'NSW', 'victoria': 'VIC', 'queensland': 'QLD',
        'western australia': 'WA', 'south australia': 'SA', 'tasmania': 'TAS',
        'australian capital territory': 'ACT', 'northern territory': 'NT',
    },
    'DE': {
        'baden-wurttemberg': 'BW', 'baden-württemberg': 'BW', 'bavaria': 'BY',
        'bayern': 'BY', 'berlin': 'BE', 'brandenburg': 'BB', 'bremen': 'HB',
        'hamburg': 'HH', 'hesse': 'HE', 'hessen': 'HE', 'lower saxony': 'NI',
        'niedersachsen': 'NI', 'mecklenburg-vorpommern': 'MV',
        'north rhine-westphalia': 'NW', 'nordrhein-westfalen': 'NW',
        'rhineland-palatinate': 'RP', 'rheinland-pfalz': 'RP', 'saarland': 'SL',
        'saxony': 'SN', 'sachsen': 'SN', 'saxony-anhalt': 'ST',
        'sachsen-anhalt': 'ST', 'schleswig-holstein': 'SH', 'thuringia': 'TH',
        'thuringen': 'TH', 'thüringen': 'TH',
    },
    'GB': {
        'england': 'ENG', 'scotland': 'SCT', 'wales': 'WLS',
        'northern ireland': 'NIR',
    },
}

_CACHE_PREFIX = 'geo:loc:'
_NEG_TTL_SECONDS = 600          # 查不到/失败：10 分钟内不重复打第三方


def _region_name_to_code(country: str, name: str) -> str:
    """省州「名称」→ ISO 3166-2 细分代码（只覆盖 US/CN/CA/AU）。"""
    table = _REGION_NAME_TO_CODE.get((country or '').upper())
    if not table or not name:
        return ''
    key = ' '.join(name.replace('.', ' ').split()).casefold()
    code = table.get(key)
    if code:
        return code
    for suffix in (' province', ' state', ' prefecture', ' region',
                   ' autonomous region', ' municipality'):
        if key.endswith(suffix):
            code = table.get(key[:-len(suffix)].strip())
            if code:
                return code
    return ''


def online_config() -> dict:
    return getattr(configs, 'GEO_LOOKUP', None) or {}


def online_enabled() -> bool:
    return bool(online_config().get('enabled'))


def _online_url(ip: str) -> str:
    cfg = online_config()
    provider = str(cfg.get('provider') or 'ip-api').strip().lower()
    if provider == 'custom':
        tpl = str(cfg.get('url_template') or '').strip()
    else:
        tpl = _PROVIDER_TEMPLATES.get(provider) or _PROVIDER_TEMPLATES['ip-api']
    if not tpl:
        return ''
    token = str(cfg.get('token') or '')
    url = tpl.replace('{ip}', ip).replace('{token}', token)
    if not token:
        # 没配 token 时清掉空的 token 参数（ipinfo 的 ?token= 会被判非法）
        import re
        url = re.sub(r'([?&])token=(?=&|$)', r'\1', url).rstrip('?&')
    # 只允许 http/https（防 file:// 之类被写进模板）
    low = url.lower()
    if not (low.startswith('http://') or low.startswith('https://')):
        return ''
    return url


def _pick(d: dict, *keys) -> str:
    for k in keys:
        v = d.get(k)
        if v not in (None, ''):
            return str(v).strip()
    return ''


def parse_online_payload(payload) -> dict:
    """把各家返回的 JSON 归一成 {'country','region','city'}。

    兼容常见字段名：country_code / countryCode / country、region_code /
    regionCode / region_iso_code / region、city。

    region 的处理：
    - 像代码（`ZJ` / `CN-ZJ`）→ 直接用；
    - 是名称（ipinfo 的 `California` / `Zhejiang`）→ 查内置映射表转成代码；
    - 两者都不成立 → 丢弃（宁缺毋滥，避免把省名当代码匹配）。
    ipinfo 的私有地址会返回 `bogon: true`，按「查不到」处理。
    """
    empty = {'country': '', 'region': '', 'city': ''}
    if not isinstance(payload, dict):
        return empty
    if str(payload.get('status') or '').lower() == 'fail':
        return empty
    if payload.get('success') is False:
        return empty
    if payload.get('bogon') is True:
        return empty
    if payload.get('error'):
        return empty

    country = _pick(payload, 'country_code', 'countryCode', 'countryCodeISO2',
                    'country', 'country_code_iso2').upper()
    if len(country) != 2 or not country.isascii() or not country.isalpha():
        country = ''
    if country in _UNKNOWN_CODES:
        country = ''

    region_raw = _pick(payload, 'region_code', 'regionCode', 'region_iso_code',
                       'region_iso', 'region').upper()
    region = ''
    if country and region_raw:
        code = region_raw.split('-')[-1]          # 兼容 "CN-ZJ" / "ZJ"
        if 1 <= len(code) <= 3 and code.isascii() and code.isalnum():
            region = f"{country}-{code}"
        else:
            mapped = _region_name_to_code(country, region_raw)
            if mapped:
                region = f"{country}-{mapped}"

    city = _pick(payload, 'city', 'city_name')
    if len(city) > 80:
        city = ''
    return {'country': country, 'region': region, 'city': city}


def _http_get_json(url: str, timeout: float) -> dict:
    """同步 GET + JSON（在线程里跑，避免阻塞事件循环）。"""
    import json
    import urllib.request
    req = urllib.request.Request(url, headers={
        'User-Agent': 'APIProxy/1.0 (+geo-lookup)',
        'Accept': 'application/json',
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(64 * 1024)
    data = json.loads(raw.decode('utf-8', 'replace'))
    return data if isinstance(data, dict) else {}


def _cache_get(ip: str):
    try:
        from . import cache_store
        return cache_store.cache_get_json(_CACHE_PREFIX + ip)
    except Exception:
        return None


def _cache_set(ip: str, value: dict, ttl: int):
    try:
        from . import cache_store
        cache_store.cache_set_json(_CACHE_PREFIX + ip, value, ttl)
    except Exception as e:
        logging.debug(f"geo lookup cache set failed: {e}")


async def lookup_online(ip: str) -> dict:
    """在线查询客户端位置（带缓存）。失败/未配置时返回空结果，绝不抛异常。

    仅对公网 IP 发起查询；结果缓存 cache_ttl_hours，失败/查不到缓存 10 分钟。
    """
    empty = {'country': '', 'region': '', 'city': '', 'source': ''}
    cfg = online_config()
    if not cfg.get('enabled'):
        return empty
    ip = (ip or '').strip()
    if not ip or is_local_ip(ip):
        return empty

    cached = _cache_get(ip)
    if isinstance(cached, dict):
        loc = {'country': cached.get('country') or '',
               'region': cached.get('region') or '',
               'city': cached.get('city') or '',
               'source': 'online' if cached.get('country') else ''}
        return loc

    url = _online_url(ip)
    if not url:
        return empty

    try:
        timeout = float(cfg.get('timeout') or 1.5)
    except (TypeError, ValueError):
        timeout = 1.5
    timeout = min(max(timeout, 0.2), 10.0)

    payload = {}
    try:
        import asyncio
        payload = await asyncio.wait_for(
            asyncio.to_thread(_http_get_json, url, timeout), timeout=timeout + 0.5)
    except Exception as e:
        logging.debug(f"geo online lookup failed for {ip}: {e}")

    parsed = parse_online_payload(payload)
    try:
        ttl_hours = int(cfg.get('cache_ttl_hours') or 24)
    except (TypeError, ValueError):
        ttl_hours = 24
    ttl_hours = min(max(ttl_hours, 1), 720)
    _cache_set(ip, parsed, ttl_hours * 3600 if parsed['country'] else _NEG_TTL_SECONDS)

    if not parsed['country']:
        return empty
    return {**parsed, 'source': 'online'}


async def resolve_location_for_check(ip: str = '', headers=None,
                                     remote: str = '') -> dict:
    """请求路径用的位置解析：本地优先（CF 头 / MaxMind），拿不到再在线查。

    headers 非空时按 WebSocket 场景处理（无 request 上下文）。
    """
    loc = (resolve_location_ws(headers, remote, ip) if headers is not None
           else resolve_location(ip))
    if loc.get('country'):
        return loc
    if not online_enabled():
        return loc
    return await lookup_online(ip)


# ---------------------------------------------------------------- 判定

def is_exempt_path(path: str) -> bool:
    p = path or ''
    if p in _EXEMPT_PATHS:
        return True
    return p.startswith(_EXEMPT_PREFIXES)


def is_local_ip(ip: str) -> bool:
    """回环 / 私网 / 链路本地（运维自身、集群内部）——地域限制一律豁免。"""
    try:
        addr = ipaddress.ip_address((ip or '').strip())
    except ValueError:
        return False
    return bool(addr.is_loopback or addr.is_private or addr.is_link_local)


def match_rule(loc: dict) -> str:
    """返回命中的规则级别：country / region / city / ''（未命中）。

    规则支持通配符：`US-*`（所有美国州）、`San*` / `*zhou`（城市）。
    """
    country = (loc.get('country') or '').upper()
    region = (loc.get('region') or '').upper()
    city = (loc.get('city') or '').strip()
    comp = compiled()
    if country and country in comp['countries']:
        return 'country'
    if region and (region in comp['region_exact']
                   or any(fnmatch.fnmatchcase(region, p) for p in comp['region_glob'])):
        return 'region'
    if city:
        cf = city.casefold()
        if cf in comp['city_exact'] or any(
                fnmatch.fnmatchcase(cf, p) for p in comp['city_glob']):
            return 'city'
    return ''


def check(ip: str, path: str, country: str | None = None,
          location: dict | None = None) -> dict:
    """判定本次请求是否放行。

    返回 {'allowed', 'reason', 'country', 'region', 'city', 'rule'}
    reason: disabled / exempt_path / local_ip / unknown / not_in_whitelist /
            blacklisted / allowed
    country/location 参数便于测试与 WS 场景直接传入已解析结果。
    """
    if not is_enabled():
        return {'allowed': True, 'reason': 'disabled', 'country': '',
                'region': '', 'city': '', 'rule': ''}
    if is_exempt_path(path):
        return {'allowed': True, 'reason': 'exempt_path', 'country': '',
                'region': '', 'city': '', 'rule': ''}
    if is_local_ip(ip):
        return {'allowed': True, 'reason': 'local_ip', 'country': '',
                'region': '', 'city': '', 'rule': ''}

    if location is None:
        if country is not None:
            location = {'country': (country or '').upper(), 'region': '', 'city': ''}
        else:
            location = resolve_location(ip)
    loc = {
        'country': (location.get('country') or '').upper(),
        'region': (location.get('region') or '').upper(),
        'city': location.get('city') or '',
    }
    base = {'country': loc['country'], 'region': loc['region'], 'city': loc['city']}

    if loc['country'] in _UNKNOWN_CODES:
        allowed = unknown_policy() == 'allow'
        return {'allowed': allowed, 'reason': 'unknown', 'rule': '', **base}

    rule = match_rule(loc)
    if mode() == 'whitelist':
        return {'allowed': bool(rule), 'rule': rule,
                'reason': 'allowed' if rule else 'not_in_whitelist', **base}
    return {'allowed': not rule, 'rule': rule,
            'reason': 'blacklisted' if rule else 'allowed', **base}


def describe() -> dict:
    """给管理端展示用的当前生效配置摘要。"""
    cfg = _raw()
    loc = _cf_location()
    source = 'cloudflare' if loc.get('country') else (
        'mmdb' if getattr(configs, 'GEOIP_DB_PATH', '') else 'unknown')
    return {
        'enabled': is_enabled(),
        'mode': mode(),
        'unknown': unknown_policy(),
        'countries': normalize_countries(cfg.get('countries')),
        'regions': normalize_regions(cfg.get('regions')),
        'cities': normalize_cities(cfg.get('cities')),
        'source': source,
        # 当前请求是否带得到省州/城市（Cloudflare 需开启 Managed Transform）
        'has_region': bool(loc.get('region')),
        'has_city': bool(loc.get('city')),
    }
