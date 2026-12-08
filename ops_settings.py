"""运维设置（管理端 WebUI 可调）：余额预警 + 数据备份 + 日志保留。

持久化在 DB 的 app_settings 表（key='ops_settings'，值为 JSON blob），
config.yaml 里的 balance_alert / db_backup / retention 段作为首次默认值——
DB 覆盖优先。保存即热生效（直接原地更新 configs.BALANCE_ALERT / DB_BACKUP /
RETENTION 字典，各消费方每次调用都重读，无需重启）。

表结构（幂等自建，不走 Alembic——与 pricing.reload_pricing_from_db
同样的"表缺失容忍"策略，SQLite/PG 双兼容）：
    CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
"""
import json
import logging

from . import configs

logger = logging.getLogger(__name__)

_KEY = 'ops_settings'

# section -> (字段 -> (类型, 范围))
# 类型: bool / int / float / str / range([lo, hi] 数值区间)
_SCHEMA = {
    'balance_alert': {
        'enabled': ('bool', None),
        'threshold': ('float', (0, 100000)),
        'cooldown_hours': ('int', (1, 720)),
        'email': ('bool', None),
    },
    'db_backup': {
        'enabled': ('bool', None),
        'hour': ('int', (0, 23)),
        'keep_days': ('int', (1, 365)),
    },
    # dir 不开放 WebUI：相对路径校验麻烦且收益低，保持 config.yaml 管理
    'retention': {
        'enabled': ('bool', None),
        'hour': ('int', (0, 23)),
        'usage_days': ('int', (0, 3650)),
        'audit_days': ('int', (0, 3650)),
        'batch': ('int', (100, 50000)),
    },
    'upstream_health': {
        'enabled': ('bool', None),
        'interval_seconds': ('int', (30, 86400)),
        'max_tokens': ('int', (1, 100)),
        'probe_model': ('str', (0, 200)),
    },
    'param_limits': {
        'enabled': ('bool', None),
        'max_tokens_cap': ('int', (0, 1000000)),
        'temperature_range': ('range', (-2, 10)),
        'top_p_range': ('range', (0, 5)),
    },
    'smtp': {
        'server': ('str', (0, 200)),
        'port': ('int', (1, 65535)),
        'user': ('str', (0, 200)),
        'pass': ('str', (0, 200)),
        'from': ('str', (0, 200)),
    },
    'napcat': {
        'enabled': ('bool', None),
        'base_url': ('str', (0, 200)),
        'token': ('str', (0, 200)),
        'user_ids': ('str', (0, 500)),    # 逗号分隔 QQ 号
        'group_ids': ('str', (0, 500)),   # 逗号分隔群号
    },
    'token_billing': {
        'enabled': ('bool', None),
        'cache_hit_ratio': ('float', (0.0, 1.0)),  # 缓存命中输入价/未命中价
    },
    # 地域限制：按国家 / 省州 / 城市黑白名单（回环/私网、静态资源、健康检查、控制台永不限制）
    'geo_restriction': {
        'enabled': ('bool', None),
        'mode': ('enum', ('blacklist', 'whitelist')),
        'unknown': ('enum', ('allow', 'block')),
        'countries': ('csv_country', (0, 500)),   # ISO 3166-1 alpha-2
        'regions': ('csv_region', (0, 1000)),     # ISO 3166-2，如 CN-ZJ
        'cities': ('csv_city', (0, 2000)),        # 城市名，大小写不敏感
    },
    # 地域在线查询：本地（CF 头 / MaxMind）拿不到国家时，调用第三方 IP 库兜底
    'geo_lookup': {
        'enabled': ('bool', None),
        'provider': ('enum', ('ip-api', 'ipapi', 'ipwho', 'ipinfo', 'custom')),
        'url_template': ('str', (0, 300)),
        'token': ('str', (0, 200)),
        'timeout': ('float', (0.2, 10)),
        'cache_ttl_hours': ('int', (1, 720)),
    },
    # 注册式 OAuth：授权有效期 / 应用图标上限 / 动态注册开关 / 单用户应用上限
    'oauth': {
        'grant_ttl_days': ('int', (1, 365)),
        'logo_max_kb': ('int', (16, 1024)),
        'registration_open': ('bool', None),
        'max_apps_per_user': ('int', (1, 200)),
    },
    # 多媒体计价（¥）：core_tasks 每次请求动态读 configs.MEDIA_PRICING，热改即时生效
    'media_pricing': {
        'image_per_unit': ('float', (0, 10000)),
        'audio_per_kb': ('float', (0, 1000)),
        'video_per_unit': ('float', (0, 100000)),
        'rerank_per_doc': ('float', (0, 1000)),
    },
    # 渠道调度：routing.py 的 _affinity_ttl() / _cooldown_max() 每次调用动态读
    'routing': {
        'affinity_ttl_seconds': ('int', (0, 86400)),
        'cooldown_max_seconds': ('int', (60, 86400)),
    },
    # 网关策略：这些是 configs 的标量而非字典，走 _SCALAR_TARGET 单独同步
    'gateway_policy': {
        'default_locale': ('locale', None),
        'health_detail_internal_only': ('bool', None),
        'metrics_allow_private': ('bool', None),
        'websearch_backend': ('enum', ('duckduckgo', 'serpapi', 'brave')),
    },
    # Playground 对话治理：playground_chat 每次读取都 getattr(configs, 'PLAYGROUND')
    'playground': {
        'context_limit': ('int', (0, 10000)),      # 0 = 不限制
        'msg_max_len': ('int', (0, 1000000)),      # 0 = 不限制
    },
    # 集群 LB 负载打分权重：cluster._load_score() 函数内动态读
    'cluster_weights': {
        'cpu': ('float', (0, 1)),
        'mem': ('float', (0, 1)),
        'conn': ('float', (0, 1)),
    },
    # 在线支付：只放开总开关与回调基址；methods 含渠道密钥，不进 WebUI
    'payment': {
        'enabled': ('bool', None),
        'callback_base': ('str', (0, 300)),
    },
}

# section -> configs 运行时字典属性名（smtp 特例：SMTP_SETTINGS）
_SECTION_TARGET = {
    'balance_alert': 'BALANCE_ALERT',
    'db_backup': 'DB_BACKUP',
    'retention': 'RETENTION',
    'upstream_health': 'UPSTREAM_HEALTH',
    'param_limits': 'PARAM_LIMITS',
    'smtp': 'SMTP_SETTINGS',
    'napcat': 'NAPCAT',
    'token_billing': 'TOKEN_BILLING',
    'geo_restriction': 'GEO_RESTRICTION',
    'geo_lookup': 'GEO_LOOKUP',
    'oauth': 'OAUTH_SETTINGS',
    'media_pricing': 'MEDIA_PRICING',
    'routing': 'ROUTING',
    'playground': 'PLAYGROUND',
    'cluster_weights': 'CLUSTER_WEIGHTS',
    'payment': 'PAYMENT',
}

# 标量 section：字段 -> configs 模块属性名。这类 section 没有可原地更新的
# 运行时字典，保存/加载覆盖时必须逐个 setattr（见 _apply_patch）。
_SCALAR_TARGET = {
    'gateway_policy': {
        'default_locale': 'DEFAULT_LOCALE',
        'health_detail_internal_only': 'HEALTH_DETAIL_INTERNAL_ONLY',
        'metrics_allow_private': 'METRICS_ALLOW_PRIVATE',
        'websearch_backend': 'WEBSEARCH_BACKEND',
    },
}

# 密钥类字段在管理端 GET 响应里的打码占位值。保存时收到该占位值（或留空）
# 一律跳过 = 不修改，防止把打码值当真值写回配置。
SECRET_MASK = '******'

# 在线支付渠道明细：section 名为 payment_<渠道>，字段写入
# configs.PAYMENT['methods'][<渠道>]。payments.registry 每次下单/回调都现读
# 该字典构造 Provider 实例，因此保存即热生效，无需重启。
# 类型语义：
#   str    普通文本（api_url / 商户号 / 币种等）
#   secret 密钥类字段——GET 打码为 SECRET_MASK，保存时占位值与空值跳过
#   enum   枚举（小写保存；各 Provider 读取时自行 .upper()/.lower() 归一）
_PAYMENT_CHANNELS = {
    'epay': {
        'enabled': ('bool', None),
        'api_url': ('str', (0, 300)),
        'pid': ('str', (0, 100)),
        'key': ('secret', (0, 200)),
        'channel': ('enum', ('alipay', 'wxpay', 'qqpay')),
        'api_type': ('enum', ('submit', 'mapi')),
    },
    'wechatpay': {
        'enabled': ('bool', None),
        'appid': ('str', (0, 100)),
        'mch_id': ('str', (0, 100)),
        'api_key': ('secret', (0, 200)),
        'trade_type': ('enum', ('native', 'mweb')),
    },
    'alipay': {
        'enabled': ('bool', None),
        'app_id': ('str', (0, 100)),
        'private_key': ('secret', (0, 4000)),
        'alipay_public_key': ('secret', (0, 4000)),
        'mode': ('enum', ('production', 'sandbox')),
    },
    'stripe': {
        'enabled': ('bool', None),
        'secret_key': ('secret', (0, 300)),
        'webhook_secret': ('secret', (0, 300)),
        'currency': ('str', (0, 10)),
    },
    'paypal': {
        'enabled': ('bool', None),
        'client_id': ('str', (0, 200)),
        'client_secret': ('secret', (0, 300)),
        'mode': ('enum', ('live', 'sandbox')),
        'currency': ('str', (0, 10)),
        'webhook_id': ('secret', (0, 200)),
    },
}

# section 名 -> 渠道名；各渠道 schema 并入 _SCHEMA 走同一条 save() 校验通道
PAYMENT_SECTIONS = {f'payment_{ch}': ch for ch in _PAYMENT_CHANNELS}
_SCHEMA.update({f'payment_{ch}': dict(fields)
                for ch, fields in _PAYMENT_CHANNELS.items()})

#: 渠道名 -> 密钥类字段集合（脱敏用）
PAYMENT_SECRET_FIELDS = {
    ch: {f for f, (typ, _rng) in fields.items() if typ == 'secret'}
    for ch, fields in _PAYMENT_CHANNELS.items()
}

#: 渠道名元组（管理端与测试引用）
PAYMENT_CHANNELS = tuple(_PAYMENT_CHANNELS)


def _payment_channel_of(section: str) -> str:
    """payment_<渠道> -> 渠道名；非渠道 section 返回 ''。"""
    return PAYMENT_SECTIONS.get(section, '')


def _payment_method_dict(ch: str) -> dict:
    """取（必要时建）某渠道的运行时配置字典。"""
    methods = configs.PAYMENT.setdefault('methods', {})
    target = methods.setdefault(ch, {})
    if not isinstance(target, dict):
        target = {}
        methods[ch] = target
    return target

_ensured = False


def ensure_table():
    """幂等建表（进程内只执行一次）。"""
    global _ensured
    if _ensured:
        return
    from . import db
    conn = db.get_conn()
    try:
        conn.cursor().execute(
            'CREATE TABLE IF NOT EXISTS app_settings ('
            'key TEXT PRIMARY KEY, value TEXT NOT NULL, '
            'updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)')
        conn.commit()
    finally:
        conn.close()
    _ensured = True


def get_blob(key: str, default=None):
    """读取 ``app_settings`` 下任意 key 的 JSON 值。

    与 ``get_overrides`` 共用同一张表，但允许别的子系统（模块开关状态等）
    用独立的 key 存放自己的状态，互不干扰。表缺失 / 记录不存在 / JSON 损坏
    一律返回 ``default``——运维设置读不到不该阻断任何业务。
    """
    try:
        ensure_table()
        from . import db
        conn = db.get_conn()
        try:
            cur = conn.cursor()
            cur.execute('SELECT value FROM app_settings WHERE key = ?', (key,))
            row = cur.fetchone()
        finally:
            conn.close()
        if not row:
            return default
        raw = row[0] if isinstance(row, (tuple, list)) else row['value']
        return json.loads(raw)
    except Exception as e:
        logger.debug(f"app_settings[{key}] read failed: {e}")
        return default


def save_blob(key: str, value) -> bool:
    """写入 ``app_settings`` 下任意 key 的 JSON 值（UPSERT）。

    SQLite 3.24+ 与 PostgreSQL 9.5+ 都支持 ``ON CONFLICT``，双后端同一份 SQL。
    失败返回 False 并记日志——调用方自己决定是致命还是可降级。
    """
    try:
        ensure_table()
        from . import db
        conn = db.get_conn()
        try:
            conn.cursor().execute(
                'INSERT INTO app_settings (key, value) VALUES (?, ?) '
                'ON CONFLICT(key) DO UPDATE SET value = excluded.value, '
                'updated_at = CURRENT_TIMESTAMP', (key, json.dumps(value)))
            conn.commit()
        finally:
            conn.close()
        return True
    except Exception as e:
        logger.error(f"app_settings[{key}] write failed: {e}")
        return False


def get_overrides() -> dict:
    """读取 DB 覆盖值（无则 {}）。表缺失/异常时返回 {} 不抛。"""
    try:
        ensure_table()
        from . import db
        conn = db.get_conn()
        try:
            cur = conn.cursor()
            cur.execute('SELECT value FROM app_settings WHERE key = ?', (_KEY,))
            row = cur.fetchone()
        finally:
            conn.close()
        if not row:
            return {}
        raw = row[0] if isinstance(row, (tuple, list)) else row['value']
        d = json.loads(raw)
        return d if isinstance(d, dict) else {}
    except Exception as e:
        logger.warning(f"ops_settings read failed: {e}")
        return {}


def apply_overrides():
    """启动时把 DB 覆盖值原地并入 configs（WebUI 保存过的值优先于 config.yaml）。"""
    ov = get_overrides()
    for section in list(_SECTION_TARGET) + list(_SCALAR_TARGET) + list(PAYMENT_SECTIONS):
        patch = ov.get(section)
        if not isinstance(patch, dict) or not patch:
            continue
        _apply_patch(section, patch)
        logger.info(f"ops_settings applied override: {section} -> "
                    f"{_mask(section, patch)}")


def _mask(section: str, values: dict) -> dict:
    """日志/日志脱敏：smtp.pass / napcat.token 等敏感字段不落明文。"""
    out = dict(values)
    if section == 'smtp' and 'pass' in out:
        out['pass'] = '[redacted]' if out['pass'] else ''
    if section == 'napcat' and 'token' in out:
        out['token'] = '[redacted]' if out['token'] else ''
    if section == 'geo_lookup' and 'token' in out:
        out['token'] = '[redacted]' if out['token'] else ''
    ch = _payment_channel_of(section)
    if ch:
        for f in PAYMENT_SECRET_FIELDS.get(ch, ()):
            if f in out:
                out[f] = '[redacted]' if out[f] else ''
    return out


def current(section: str) -> dict:
    """返回某 section 的当前生效值（字典 section 直接读，标量 section 组装）。

    供管理端 GET / PUT 响应使用；敏感字段由调用方另行脱敏。
    """
    if section in _SCALAR_TARGET:
        return {field: getattr(configs, attr, None)
                for field, attr in _SCALAR_TARGET[section].items()}
    ch = _payment_channel_of(section)
    if ch:
        # 渠道密钥类字段打码为占位值；GET 与 PUT 响应共用此出口
        cfg = (getattr(configs, 'PAYMENT', {}) or {}).get('methods', {}).get(ch) or {}
        out = {}
        for field, (typ, _rng) in _PAYMENT_CHANNELS[ch].items():
            v = cfg.get(field)
            if typ == 'secret':
                out[field] = SECRET_MASK if str(v or '') else ''
            elif typ == 'bool':
                out[field] = bool(v)
            else:
                out[field] = '' if v is None else v
        return out
    attr = _SECTION_TARGET.get(section)
    d = getattr(configs, attr, None) if attr else None
    out = dict(d) if isinstance(d, dict) else {}
    if section == 'payment':
        # methods 内含各支付渠道的密钥；管理端只回开关与回调基址
        return {'enabled': bool(out.get('enabled')),
                'callback_base': out.get('callback_base', '') or ''}
    return out


def _sync_derived(section: str, patch: dict) -> None:
    """改动后同步那些「另存一份」的下游状态。"""
    if section == 'gateway_policy' and 'default_locale' in patch:
        # i18n 模块自己缓存了 DEFAULT_LOCALE，光改 configs 不会生效
        try:
            from . import i18n
            i18n.reload_default_locale(patch['default_locale'])
        except Exception as e:  # noqa: BLE001
            logger.warning(f"ops_settings i18n reload failed: {e}")
    if section == 'payment' and 'enabled' in patch:
        # PAYMENT_ENABLED 是启动时算出的派生标量；字典改了它不会自己更新
        try:
            methods = (getattr(configs, 'PAYMENT', {}) or {}).get('methods') or {}
            configs.PAYMENT_ENABLED = bool(
                patch['enabled'] and any(
                    bool(m.get('enabled')) for m in methods.values()
                    if isinstance(m, dict)))
        except Exception as e:  # noqa: BLE001
            logger.warning(f"ops_settings payment flag sync failed: {e}")


def _apply_patch(section: str, patch: dict) -> None:
    """把已校验的 patch 写入运行时：字典原地 update，标量逐个 setattr。"""
    ch = _payment_channel_of(section)
    if ch:
        # 渠道配置写入嵌套的 PAYMENT['methods'][<渠道>]，再重算派生总开关
        _payment_method_dict(ch).update(patch)
        _sync_derived('payment', {'enabled': bool(configs.PAYMENT.get('enabled'))})
        return
    if section in _SCALAR_TARGET:
        for field, attr in _SCALAR_TARGET[section].items():
            if field in patch:
                setattr(configs, attr, patch[field])
    else:
        target = getattr(configs, _SECTION_TARGET.get(section, ''), None)
        if isinstance(target, dict):
            target.update(patch)
    _sync_derived(section, patch)


def _coerce(typ, v, rng):
    """按 schema 类型转换并校验单值，失败抛 ValueError/TypeError。"""
    if typ == 'bool':
        if isinstance(v, str):
            return v.lower() in ('1', 'true', 'yes', 'on')
        return bool(v)
    if typ == 'int':
        iv = int(float(v))
        if rng is not None and not (rng[0] <= iv <= rng[1]):
            raise ValueError(f'out of range {rng[0]}-{rng[1]}')
        return iv
    if typ == 'float':
        fv = float(v)
        if rng is not None and not (rng[0] <= fv <= rng[1]):
            raise ValueError(f'out of range {rng[0]}-{rng[1]}')
        return fv
    if typ in ('str', 'secret'):
        sv = str(v)
        limit = rng[1] if rng else 200
        if len(sv.strip()) > limit:
            raise ValueError(f'length out of range 0-{limit}')
        return sv.strip()[:limit]
    if typ == 'range':
        if not isinstance(v, (list, tuple)) or len(v) != 2:
            raise ValueError('must be [lo, hi]')
        lo, hi = float(v[0]), float(v[1])
        if lo > hi:
            raise ValueError('lo > hi')
        if rng is not None and not (rng[0] <= lo and hi <= rng[1]):
            raise ValueError(f'out of range [{rng[0]}, {rng[1]}]')
        return [lo, hi]
    if typ == 'enum':
        sv = str(v).strip().lower()
        if sv not in rng:
            raise ValueError(f'must be one of {list(rng)}')
        return sv
    if typ == 'locale':
        # 保留语言标签的规范大小写（enum 会 .lower() 破坏 zh-CN / en-US）
        from . import i18n
        loc = i18n.normalize_locale(str(v), None)
        if not loc:
            raise ValueError('must be one of zh-CN, en-US')
        return loc
    if typ in ('csv', 'csv_country', 'csv_region', 'csv_city'):
        # 规整为「大写/去重/保序」的条目列表；非法项忽略，不做静默截断
        from . import geo_restriction as _geo
        normalizer = {
            'csv': _geo.normalize_countries,
            'csv_country': _geo.normalize_countries,
            'csv_region': _geo.normalize_regions,
            'csv_city': _geo.normalize_cities,
        }[typ]
        items = normalizer(v)
        limit = rng[1] if rng else 500
        if sum(len(x) + 1 for x in items) > limit:
            raise ValueError(f'length out of range 0-{limit}')
        return items
    raise ValueError(f'unknown type {typ}')


def save(section: str, values: dict) -> tuple[bool, str]:
    """校验并保存一个 section，热生效。返回 (ok, error)。"""
    if section not in _SCHEMA:
        return False, f'unknown section: {section}'
    if not isinstance(values, dict):
        return False, 'values must be an object'
    schema = _SCHEMA[section]
    patch = {}
    secret_only_skip = False
    for field, (typ, rng) in schema.items():
        if field not in values:
            continue
        v = values[field]
        if typ == 'secret' and str(v or '').strip() in ('', SECRET_MASK):
            secret_only_skip = True
            continue    # 密钥留空 / 打码占位值 = 不修改
        try:
            v = _coerce(typ, v, rng)
        except (TypeError, ValueError) as e:
            return False, f'{field}: invalid {typ} ({e})'
        patch[field] = v
    if not patch:
        if secret_only_skip:
            return True, ''     # 只有打码占位值/空密钥 = 无变化，按成功 no-op 处理
        return False, 'no valid fields'

    ov = get_overrides()
    merged = dict(ov.get(section) or {})
    merged.update(patch)
    ov[section] = merged
    try:
        ensure_table()
        from . import db
        conn = db.get_conn()
        try:
            conn.cursor().execute(
                'INSERT INTO app_settings (key, value) VALUES (?, ?) '
                'ON CONFLICT(key) DO UPDATE SET value = excluded.value, '
                'updated_at = CURRENT_TIMESTAMP', (_KEY, json.dumps(ov)))
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        return False, f'db write failed: {e}'

    # 热生效：字典原地 update / 标量 setattr（消费方每次重读）
    _apply_patch(section, patch)
    logger.info(f"ops_settings saved: {section} -> {_mask(section, patch)}")
    return True, ''
