# -*- coding: utf-8 -*-
"""配置加载（支持 .json / .yaml(.yml) / .toml，并可选用同目录 .env）。

查找顺序（同目录下，先命中先用）：
    config.toml > config.yaml > config.yml > config.json
也可用环境变量 APIPROXY_CONFIG 指定配置文件绝对路径。
若无任何配置文件，则全部走环境变量 / 内置默认值（纯环境变量部署）。

兼容性：
- 仍导出历史扁平变量名（SMTP_SERVER、WAF_ENABLED、BASEURL、APIKEY ...），
  其余模块无需改动 import。
- 新增 UPSTREAMS（多上游 API Key 列表）与 PRICING（按模型 / 时段的计费表）。
- 顶层标量键可用环境变量 APIPROXY_<大写键名> 覆盖（便于在容器里注入密钥）；
  环境变量同样可以【引入】配置文件中不存在的键，因此没有 config.yaml 也能启动。
"""
from pathlib import Path
import os
import re
import json
import logging

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv():
    """可选加载同目录 .env（stdlib 实现，不引入新依赖）。

    规则：
      - 仅在对应环境变量【未设置】时注入（真实环境变量优先于 .env）；
      - 支持 KEY=VALUE、可选 export 前缀、单/双引号包裹、未加引号时的 " #" 行内注释；
      - 文件缺失或解析异常一律静默跳过，绝不影响启动。
    """
    path = BASE_DIR / ".env"
    if not path.exists():
        return
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        else:
            pos = val.find(" #")
            if pos != -1:
                val = val[:pos].rstrip()
        os.environ.setdefault(key, val)
        # 同时注入 APIPROXY_<KEY>：configs 里走 _get() 的配置项（SMTP_* 等）
        # 只认 _RAW，而 _RAW 的环境变量合并只收集 APIPROXY_ 前缀的键。
        # 若只写裸键，这些配置在 .env 里写了也不生效（真实踩过：SMTP_SERVER=127.0.0.1:25 不识别）。
        os.environ.setdefault("APIPROXY_" + key.upper(), val)


_load_dotenv()


def _load_raw():
    """按扩展名解析配置文件，返回 (dict, Path|None)。"""
    candidates = []
    env_cfg = os.getenv("APIPROXY_CONFIG")
    if env_cfg:
        candidates.append(Path(env_cfg))
    for name in ("config.toml", "config.yaml", "config.yml", "config.json"):
        candidates.append(BASE_DIR / name)

    for p in candidates:
        if p.exists():
            text = p.read_text(encoding="utf-8")
            suffix = p.suffix.lower()
            try:
                if suffix == ".json":
                    return json.loads(text), p
                if suffix in (".yaml", ".yml"):
                    import yaml  # PyYAML
                    return yaml.safe_load(text) or {}, p
                if suffix == ".toml":
                    import tomllib  # Python 3.11+ 标准库
                    return tomllib.loads(text), p
            except Exception as e:
                logging.critical(f"Failed to parse config file {p}: {e}")
                raise SystemExit(2) from e
    # 没有任何配置文件：回退到全部默认值（下方各 _get 默认值）
    return {}, None


_RAW, _CFG_PATH = _load_raw()
CONFIG_PATH = _CFG_PATH


def _raw_lookup(key):
    """在配置字典里按键取值（先精确、后大小写不敏感）。

    配置文件里键名大小写并不统一（`baseurl` / `SESSION_SECRET` 混用），
    而环境变量注入的键名一律大写，故这里做一次大小写不敏感兜底。
    """
    v = _RAW.get(key, None)
    if v is not None:
        return v
    lk = str(key).lower()
    for k, val in _RAW.items():
        if str(k).lower() == lk:
            return val
    return None


def _get(key, default=None):
    v = _raw_lookup(key)
    return v if v is not None else default


def _get_bool(key, default=False):
    v = _raw_lookup(key)
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _get_int(key, default=0):
    try:
        v = _raw_lookup(key)
        return int(v) if v is not None else default
    except (TypeError, ValueError):
        return default


def _get_float(key, default=0.0):
    try:
        v = _raw_lookup(key)
        return float(v) if v is not None else default
    except (TypeError, ValueError):
        return default


def _env_str(name, key, default=""):
    """优先读裸环境变量，回退到配置文件值。"""
    v = os.getenv(name)
    if v is not None:
        return v
    return _get(key, default)


def _env_bool(name, key, default=False):
    v = os.getenv(name)
    if v is not None:
        return str(v).strip().lower() in ("1", "true", "yes", "on")
    return _get_bool(key, default)


def _env_int(name, key, default=0):
    v = os.getenv(name)
    if v is not None:
        try:
            return int(v)
        except (TypeError, ValueError):
            return default
    return _get_int(key, default)


# 顶层标量键可用环境变量 APIPROXY_<键名> 覆盖（便于在容器里注入密钥）。
# 两个方向都要覆盖：
#   1) 配置文件中【已存在】的键 → 环境变量覆盖它；
#   2) 配置文件中【不存在】的键 → 环境变量把它引入。
# 第 2 条是"纯环境变量部署"（无 config.yaml，例如全新 clone 只放了 .env）能启动的关键：
# 旧实现只遍历 _RAW 里已有的键，导致没有 config.yaml 时 APIPROXY_OAUTH_JWT_SECRET
# 等密钥被完全忽略，预检 fail-closed 直接拒启。
# 不处理嵌套结构 upstreams / pricing（上游 Key 单独走 APIPROXY_UPSTREAM_<NAME>_API_KEY）。
for _k in list(_RAW.keys()):
    if str(_k).lower() in ("upstreams", "pricing"):
        continue
    _env = os.getenv("APIPROXY_" + str(_k).upper())
    if _env is not None:
        _RAW[_k] = _env

for _env_name, _env_val in list(os.environ.items()):
    if not _env_name.startswith("APIPROXY_"):
        continue
    _cfg_key = _env_name[len("APIPROXY_"):]
    if not _cfg_key or _cfg_key.upper() == "CONFIG":
        continue  # APIPROXY_CONFIG 是指定配置文件路径的指引，不是配置键
    if _cfg_key.lower() in ("upstreams", "pricing"):
        continue
    _RAW.setdefault(_cfg_key, _env_val)


# ---------- 基础 ----------
DB_PATH = os.getenv("DB_PATH", _get("DB_PATH", str(BASE_DIR / "users.db")))
# 数据库后端：sqlite（默认）| postgres。DATABASE_URL 仅在 postgres 时使用
#（格式：postgresql://user:pass@host:5432/dbname）
DB_TYPE = os.getenv("DB_TYPE", _get("DB_TYPE", "sqlite")).strip().lower()
DATABASE_URL = os.getenv("DATABASE_URL", _get("DATABASE_URL", "")) or ""
# Redis（可选）：用于限流/缓存加速。未配置则回退 SQLite。
# 格式：redis://[:password@]host:6379/0
REDIS_URL = os.getenv("REDIS_URL", _get("REDIS_URL", "")) or ""

# ---------- 时区偏移（展示层，数据库存储不变） ----------
# 数据库里 timestamp without time zone 存的是「本地墙钟时刻」（PG 会话时区 +
# Python datetime.now() 本地），即服务器本地时区的时刻。
# Quart 默认 jsonify 会把 naive datetime 序列化成 GMT 格式，前端 new Date() 再按
# UTC 转本地，导致展示偏移错误。这里把 naive 时间标注成服务器本地时区后返回。
# 默认 None = 自动检测当前系统本地时区；也可显式指定小时数（如 8）覆盖。
TIMEZONE_OFFSET_HOURS = _env_int("TIMEZONE_OFFSET_HOURS", "TIMEZONE_OFFSET_HOURS", None)

# ---------- 服务绑定（命令行 --host / --port / --debug 可覆盖） ----------
BIND_HOST = _env_str("BIND_HOST", "BIND_HOST", "0.0.0.0")        # HTTP/HTTPS 监听地址（env > config.yaml > 默认）
PORT = int(os.getenv("PORT", "5000"))                # 单机模式 HTTP 端口
DEBUG = os.getenv("DEBUG", "false").strip().lower() == "true"  # 调试模式（生产禁止）

# ---------- 分布式集群（服务发现 + 智能路由） ----------
# 架构：LB（负载均衡器）唯一对外固定端口 + 注册中心（TCP 或组播）；
#       Worker（服务端）注册/上报指标，超时未发现 LB 自动关闭。
# 传输层（CLUSTER_TRANSPORT）：
#   multicast（默认）：UDP 组播，仅限局域网/同网段；
#   tcp：单播注册中心（LB 监听 CLUSTER_TCP_PORT，Worker 主动连 LB），跨网段可用。
CLUSTER_ENABLED = _env_bool("CLUSTER_ENABLED", "CLUSTER_ENABLED", False)
CLUSTER_ROLE = _env_str("CLUSTER_ROLE", "CLUSTER_ROLE", "worker").strip().lower()  # lb | worker
CLUSTER_TRANSPORT = _env_str("CLUSTER_TRANSPORT", "CLUSTER_TRANSPORT", "multicast").strip().lower()  # multicast | tcp
CLUSTER_GROUP = _env_str("CLUSTER_GROUP", "CLUSTER_GROUP", "239.255.0.1")          # 组播地址（multicast）
CLUSTER_PORT = _env_int("CLUSTER_PORT", "CLUSTER_PORT", 5005)                       # 组播端口（multicast）
CLUSTER_TCP_PORT = _env_int("CLUSTER_TCP_PORT", "CLUSTER_TCP_PORT", 5006)          # TCP 注册端口（tcp 模式，LB 监听）
CLUSTER_LB_HOST = _env_str("CLUSTER_LB_HOST", "CLUSTER_LB_HOST", "")               # Worker 连接 LB 的地址（tcp 模式，留空则取本机 IP）
CLUSTER_VNET = _env_bool("CLUSTER_VNET", "CLUSTER_VNET", False)  # 虚拟网络模式（用 VirtualRouter 模拟跨网段，tcp 传输层走 WrappedSocket）
CLUSTER_INTERVAL = _env_int("CLUSTER_INTERVAL", "CLUSTER_INTERVAL", 5)              # 心跳间隔（秒）
CLUSTER_LB_PORT = _env_int("CLUSTER_LB_PORT", "CLUSTER_LB_PORT", 8000)              # LB 对外固定端口
CLUSTER_NODE_PORT = _env_int("CLUSTER_NODE_PORT", "CLUSTER_NODE_PORT", 0)           # Worker 服务端口（0=随机）
CLUSTER_WORKER_TIMEOUT = _env_int("CLUSTER_WORKER_TIMEOUT", "CLUSTER_WORKER_TIMEOUT", 180)  # Worker 超时自杀秒数
CLUSTER_WEIGHTS = {
    "cpu": 0.4, "mem": 0.3, "conn": 0.3,   # 资源占用权重（cpu/mem/连接数）
}
# ---------- 自适应模式（服务注册中心自动选举 LB/Worker） ----------
# CLUSTER_MODE = auto（默认）| lb | worker
#   auto  ：启动时自动探测并选举角色（统一服务注册中心，零配置自组织）
#   lb / worker：沿用旧静态角色（兼容显式指定 CLUSTER_ROLE 的部署）
# 兼容逻辑：若显式设置了 CLUSTER_ROLE=lb|worker 而未设置 CLUSTER_MODE，则沿用该角色。
_CLUSTER_MODE_ENV = os.getenv("CLUSTER_MODE")
_CLUSTER_MODE_RAW = _RAW.get("CLUSTER_MODE")
if _CLUSTER_MODE_ENV:
    CLUSTER_MODE = _CLUSTER_MODE_ENV.strip().lower()
elif _CLUSTER_MODE_RAW is not None:
    CLUSTER_MODE = str(_CLUSTER_MODE_RAW).strip().lower()
elif _RAW.get("CLUSTER_ROLE") is not None or os.getenv("CLUSTER_ROLE"):
    CLUSTER_MODE = str(_RAW.get("CLUSTER_ROLE") or os.getenv("CLUSTER_ROLE")).strip().lower()
else:
    CLUSTER_MODE = "auto"
CLUSTER_BOOTSTRAP_WAIT = _env_int("CLUSTER_BOOTSTRAP_WAIT", "CLUSTER_BOOTSTRAP_WAIT", 3)  # 选举/发现窗口（秒）
CLUSTER_STATIC_ROLE = None  # 由启动参数 --static-role 注入；None=动态选举，{worker,lb}=强制指定
CLUSTER_SECRET = _env_str("CLUSTER_SECRET", "CLUSTER_SECRET", "")  # 集群节点间消息鉴权共享密钥（空=不鉴权，仅限可信内网）
BASEURL = _get("baseurl", "") or ""
APIKEY = _get("apikey", "") or ""

SESSION_SECRET = _get("SESSION_SECRET", "") or ""
TOKEN_SECRET = _get("TOKEN_SECRET", "") or ""
OAUTH_JWT_SECRET = _get("OAUTH_JWT_SECRET", "") or ""
# 默认关闭：匿名动态注册会让任意访客往 oauth_clients 里写行，多 IP 即可绕过限流刷表。
# 即便显式打开，/oauth/register 也强制要求登录（见 routes/oauth_routes.py）。
OAUTH_REGISTRATION_OPEN = _get_bool("OAUTH_REGISTRATION_OPEN", False)

# ---------- 注册式 OAuth 运行时参数 ----------
# 与 SMTP_SETTINGS 同模式：config.yaml / 环境变量给初值，系统设置页热改后原地生效。
# 消费方一律读这个字典，不要再读上面那个标量快照（热改会漂移）。
OAUTH_SETTINGS = {
    "grant_ttl_days": min(max(_get_int("OAUTH_GRANT_TTL_DAYS", 7), 1), 365),
    "logo_max_kb": min(max(_get_int("OAUTH_LOGO_MAX_KB", 256), 16), 1024),
    "registration_open": OAUTH_REGISTRATION_OPEN,
    "max_apps_per_user": min(max(_get_int("OAUTH_MAX_APPS_PER_USER", 20), 1), 200),
}

# ---------- 挂载点（mount path） ----------
# 服务被反向代理挂在域名的某个子路径下时（例如 https://example.com/apiproxy/），
# 浏览器发出的请求、页面里的资源引用、跳转 Location 都会带上该前缀；
# 而应用内部路由始终按根路径书写。此配置就是把两者对齐的「挂载点」。
# 不填 / 填 "/" = 挂在域名根（历史行为，零影响）。
_MOUNT_SEG_RE = re.compile(r"^[A-Za-z0-9._~-]+$")


def normalize_mount_path(value) -> str:
    """把 MOUNT_PATH 规范化为 ""（挂在根）或 "/a/b"（无尾斜杠）。

    接受 "proxy"、"/proxy"、"/proxy/"、"https://host/proxy/" 等写法。
    含 ".."、空格、?、# 等非法内容时告警并降级为挂在根（不阻断启动）。
    """
    raw = "" if value is None else str(value).strip()
    if not raw or raw in ("/", "."):
        return ""
    if "://" in raw:
        from urllib.parse import urlparse as _urlparse
        raw = _urlparse(raw).path or ""
    segs = [s for s in raw.split("/") if s not in ("", ".")]
    if not segs:
        return ""
    for s in segs:
        if s == "..":
            logging.warning(f"MOUNT_PATH 含 '..'，已忽略（按根路径处理）：{value!r}")
            return ""
        if not _MOUNT_SEG_RE.match(s):
            logging.warning(f"MOUNT_PATH 含非法字符，已忽略（按根路径处理）：{value!r}")
            return ""
    return "/" + "/".join(segs)


MOUNT_PATH = normalize_mount_path(_get("MOUNT_PATH", "") or "")

# ---------- SMTP ----------
# SMTP_SETTINGS 为运行时可变字典（系统设置页 WebUI 热改）；下面的 SMTP_* 常量
# 仅为兼容旧引用的 import 时快照，热路径应读 SMTP_SETTINGS / smtp_configured()。
SMTP_SETTINGS = {
    "server": _get("SMTP_SERVER", "smtp.163.com"),
    "port": _get_int("SMTP_PORT", 465),
    "user": _get("SMTP_USER", "") or "",
    "pass": _get("SMTP_PASS", "") or "",
    "from": _get("SMTP_FROM", "APIProxy"),
    # 认证策略：auto（默认，有账号密码就认证，否则只允许本机/内网中继不认证）
    #           always / never
    "auth": (_get("SMTP_AUTH", "auto") or "auto").strip().lower(),
}

# 本机 / 内网地址：这些中继（如 127.0.0.1:25 的 postfix）通常不做 SMTP AUTH，
# 旧实现要求「用户名 + 密码都非空」才算已配置，导致这类部署被判为未配置。
_LOCAL_RELAY_HOSTS = frozenset({"localhost", "localhost.localdomain", "::1", "[::1]", "0.0.0.0"})


def _is_local_relay_host(host: str) -> bool:
    """是否本机 / 内网中继地址（免认证 SMTP 的典型场景）。

    用 ipaddress 做语义判断，**不用字符串前缀**去比 IP —— 后者是历史安全
    缺陷（按字面量前缀判断会把伪造域名当成回环地址放行）。
    """
    import ipaddress

    h = (host or "").strip().lower().strip("[]")
    if not h:
        return False
    if h in _LOCAL_RELAY_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return bool(ip.is_loopback or ip.is_private or ip.is_link_local)


def smtp_requires_auth() -> bool:
    """是否需要 SMTP 认证（随设置页热改实时变化）。

    auto：给了用户名和密码就认证；没给则视为免认证中继。
    """
    s = SMTP_SETTINGS or {}
    mode = str(s.get("auth") or "auto").lower()
    if mode in ("always", "true", "1", "yes", "on"):
        return True
    if mode in ("never", "false", "0", "no", "off"):
        return False
    return bool(s.get("user") and s.get("pass"))


def smtp_configured() -> bool:
    """SMTP 是否已配置（随设置页热改实时变化）。

    判定规则：
      1. server 必须非空（占位默认值也算，代表愿意发信）；
      2. 有用户名 + 密码 → 已配置（需认证的公网邮箱）；
      3. 没凭据时，只有「本机 / 内网中继」或显式 SMTP_AUTH=never 才视为已配置，
         避免只改端口却仍指向 smtp.163.com 时误报可用。
    """
    s = SMTP_SETTINGS or {}
    server = str(s.get("server") or "").strip()
    if not server:
        return False
    if s.get("user") and s.get("pass"):
        return True
    mode = str(s.get("auth") or "auto").lower()
    if mode in ("never", "false", "0", "no", "off"):
        return True
    return _is_local_relay_host(server)


SMTP_SERVER = SMTP_SETTINGS["server"]
SMTP_PORT = SMTP_SETTINGS["port"]
SMTP_USER = SMTP_SETTINGS["user"]
SMTP_PASS = SMTP_SETTINGS["pass"]
SMTP_FROM = SMTP_SETTINGS["from"]
# SMTP 是否已配置（兼容旧引用的 import 时快照，勿在热路径使用）
SMTP_CONFIGURED = smtp_configured()

# ---------- Cloudflare Turnstile（注册 / 找回密码人机验证） ----------
# 两个键配齐即启用；不配置时完全不影响原有滑块 / 邮箱验证码流程。
# .env 里可直接写裸键（TURNSTILE_SITE_KEY=...），_load_dotenv 会同步注入
# APIPROXY_<KEY> 供 _RAW 合并，_get 才能读到。
TURNSTILE_SITE_KEY = _get("TURNSTILE_SITE_KEY", "") or ""
TURNSTILE_SECRET_KEY = _get("TURNSTILE_SECRET_KEY", "") or ""
TURNSTILE_ENABLED = _get_bool("TURNSTILE_ENABLED", bool(TURNSTILE_SECRET_KEY))
# 校验请求本身失败（网络不可达 / 5xx）时是否放行；默认拒绝（fail-closed）
TURNSTILE_FAIL_OPEN = _get_bool("TURNSTILE_FAIL_OPEN", False)
TURNSTILE_VERIFY_URL = _get("TURNSTILE_VERIFY_URL", "") or ""
TURNSTILE_TIMEOUT = _get_float("TURNSTILE_TIMEOUT", 8.0)

# ---------- Debug Console 远程控制台 ----------
DEBUG_CONSOLE_ENABLED = _get_bool("DEBUG_CONSOLE_ENABLED", True)
DEBUG_CONSOLE_SECRET = _get("DEBUG_CONSOLE_SECRET", "") or ""
DEBUG_CONSOLE_RSA_KEY_SIZE = _get_int("DEBUG_CONSOLE_RSA_KEY_SIZE", 2048)

# 传输层：本地 IPC（unix domain socket / 回环 TCP），不再对外监听。
# 空 = 自动：POSIX 用 <数据目录>/debug-console.sock，Windows 用 127.0.0.1:<port>。
DEBUG_CONSOLE_SOCKET = _get("DEBUG_CONSOLE_SOCKET", "") or ""
DEBUG_CONSOLE_TCP_PORT = _env_int("APIPROXY_DEBUG_CONSOLE_TCP_PORT",
                                  "DEBUG_CONSOLE_TCP_PORT", 5001)

# Web 形态的浏览器终端：**默认关闭**。
#
# Debug Console 是最高权限面（SYSTEM/root 等价：改余额、封号、删用户、强停进程）。
# 把它挂在公网 Web 上意味着这条链路要同时对抗：会话劫持、CSRF、XSS、反向代理
# 配置错误、以及「管理员忘了关」——任何一处失守就是整机权限。而它本身并不需要
# 远程可用：运维就在同一台机器上。
#
# 因此默认只提供**本地 IPC 客户端**（`python -m APIProxy.apxctl`，走 unix socket
# 或回环 TCP）。确实需要浏览器终端时显式打开，并自行确保只在本机/内网可达。
DEBUG_CONSOLE_WEB_ENABLED = _env_bool("APIPROXY_DEBUG_CONSOLE_WEB_ENABLED",
                                      "DEBUG_CONSOLE_WEB_ENABLED", False)

# ---------- Console 运维控制台（取代 Debug Console 的游戏化命名）----------
# 复用 Debug Console 的开关与密钥：CONSOLE 是 Debug Console 的运维面重命名，鉴权共用一把最高权限密钥。
CONSOLE_ENABLED = DEBUG_CONSOLE_ENABLED
CONSOLE_SECRET = DEBUG_CONSOLE_SECRET

# ---------- Prometheus /metrics 端点 ----------
# 指标含用量、费用、上游错误等业务信息，默认不再对公网开放：
#   - 配置 METRICS_TOKEN 时，要求 Authorization: Bearer <token>（或 ?token=）；
#   - 未配置时，仅放行回环与私网（RFC1918/ULA）来源（本机 Prometheus、容器内网）。
# 经 Cloudflare 隧道访问时 get_client_ip() 会还原为真实公网 IP，故公网抓取一律被拒。
METRICS_TOKEN = _env_str("APIPROXY_METRICS_TOKEN", "METRICS_TOKEN", "") or ""
METRICS_ALLOW_PRIVATE = _env_bool("APIPROXY_METRICS_ALLOW_PRIVATE", "METRICS_ALLOW_PRIVATE", True)

# ---------- 健康自检明细端点 ----------
# /api/health/endpoints 与 /health/ui 会回传【完整 GET 路由表 + 各端点状态】，
# 属侦察面。默认仅回环/私网可见；确需公网访问时置 False，或改由反代鉴权。
# 注意：/health 与 /ready 保持公开（供 LB / 探针使用）。
HEALTH_DETAIL_INTERNAL_ONLY = _env_bool(
    "APIPROXY_HEALTH_DETAIL_INTERNAL_ONLY", "HEALTH_DETAIL_INTERNAL_ONLY", True)

# ---------- WebAuthn / 通行密钥 ----------
# RP_ID 是与浏览器约定的站点标识（必须是注册时所用域名的「可注册后缀」，
# 不带 scheme 与端口）。经反代/隧道对外时，浏览器看到的域名与内部 Host 可能不同，
# 此时必须显式配置，否则注册会失败（SecurityError）。
WEBAUTHN_RP_ID = _env_str("APIPROXY_WEBAUTHN_RP_ID", "WEBAUTHN_RP_ID", "") or ""
# Origin 白名单（逗号分隔，形如 https://api.example.com）。clientDataJSON 里的
# origin 必须命中此白名单。**绝不从请求头推导** —— 客户端可伪造 Origin 头并
# 提交一致的 clientDataJSON，用请求头做预期等于没有校验。
WEBAUTHN_ORIGINS = _env_str("APIPROXY_WEBAUTHN_ORIGINS", "WEBAUTHN_ORIGINS", "") or ""

# ---------- HTTPS/SSL ----------
# ---------- IP 直接访问策略 ----------
# 裸 IP 访问时 TLS 证书无法匹配（证书签给域名），session cookie 可能经明文 HTTP 泄漏。
# allow  = 不限制（旧行为）
# secure = 允许访问，但 session cookie 强制带 Secure 属性（浏览器不再经明文 HTTP 收发 cookie）
# deny   = 直接拒绝服务（403）；IP_ACCESS_LOCAL_EXEMPT 豁免回环地址（127.0.0.0/8 与 ::1）
IP_ACCESS_MODE = _get("IP_ACCESS_MODE", "deny")                       # allow | secure | deny | audit
IP_ACCESS_LOCAL_EXEMPT = _get_bool("IP_ACCESS_LOCAL_EXEMPT", True)    # deny/audit 模式豁免本地回环
# audit 模式参数：申请 1 小时过期；批准后签发的临时 Token 绑定 IP，默认 24 小时有效
IP_AUDIT_PENDING_TTL_HOURS = _env_int("APIPROXY_IP_AUDIT_PENDING_TTL_HOURS", "IP_AUDIT_PENDING_TTL_HOURS", 1)
IP_AUDIT_TOKEN_TTL_HOURS = _env_int("APIPROXY_IP_AUDIT_TOKEN_TTL_HOURS", "IP_AUDIT_TOKEN_TTL_HOURS", 24)
IP_AUDIT_MAX_PENDING = _env_int("APIPROXY_IP_AUDIT_MAX_PENDING", "IP_AUDIT_MAX_PENDING", 200)
# ---------- HTTPS/SSL ----------
SSL_ENABLED = _get_bool("SSL_ENABLED", False)
# 生产服务器开关：HTTP 模式是否用 Hypercorn（ASGI）启动，而不是 Quart 自带的 Werkzeug 开发服务器。
# HTTPS 模式本就使用 Hypercorn，此开关仅影响 HTTP 模式。可用 --hypercorn 覆盖。
HYPERCORN_ENABLED = _get_bool("HYPERCORN_ENABLED", False)
# config.yaml 里的 hypercorn: 段（服务器参数：backlog/keep_alive_timeout/graceful_timeout 等，
# 键名即 hypercorn.config.Config 属性名）。优先级最高：覆盖代码默认值与环境变量。
HYPERCORN_CONFIG: dict = _get("hypercorn", {}) or {}
if not isinstance(HYPERCORN_CONFIG, dict):
    HYPERCORN_CONFIG = {}
SSL_CERT = _get("SSL_CERT", "") or ""
SSL_KEY = _get("SSL_KEY", "") or ""
HTTPS_PORT = _get_int("HTTPS_PORT", 5443)

# ---------- HSTS（HTTP Strict Transport Security） ----------
# 默认行为与历史版本一致：仅当 SSL_ENABLED=true 时下发 HSTS 头。
# 部署在 Cloudflare 等边缘 HTTPS（源站仍 HTTP）后面时，浏览器侧是 HTTPS，
# 可把 HSTS_ENABLED 显式设为 true 强制下发（浏览器对纯 HTTP 响应会忽略该头）。
# HSTS_ENABLED: None = 跟随 SSL_ENABLED；显式 true/false = 强制开/关。
# 注意：这些键不走顶层 APIPROXY_* 通用覆盖循环（该循环只覆盖配置文件中已存在的
# 键），因此这里显式读环境变量，保证注释掉配置项时仍可用环境变量开关。
_HSTS_ENV = os.getenv("APIPROXY_HSTS_ENABLED")
_HSTS_RAW = _RAW.get("HSTS_ENABLED")
if _HSTS_ENV is not None:
    HSTS_ENABLED = _HSTS_ENV.strip().lower() in ("1", "true", "yes", "on")
elif _HSTS_RAW is not None:
    HSTS_ENABLED = _get_bool("HSTS_ENABLED", False)
else:
    HSTS_ENABLED = None
HSTS_MAX_AGE = _env_int("APIPROXY_HSTS_MAX_AGE", "HSTS_MAX_AGE", 31536000)  # 1 年（RFC 建议值）
HSTS_INCLUDE_SUBDOMAINS = _env_bool("APIPROXY_HSTS_INCLUDE_SUBDOMAINS", "HSTS_INCLUDE_SUBDOMAINS", True)
HSTS_PRELOAD = _env_bool("APIPROXY_HSTS_PRELOAD", "HSTS_PRELOAD", False)    # 提交 hstspreload.org 前再开

# ---------- 静态资源缓存 ----------
# /static/ 响应的 Cache-Control max-age 秒数；0 = 不设置（维持旧行为）。
# 静态文件无版本号，设短一点（10 分钟）避免改了 css/js 后浏览器读到旧缓存。
STATIC_CACHE_MAX_AGE = _env_int("APIPROXY_STATIC_CACHE_MAX_AGE", "STATIC_CACHE_MAX_AGE", 600)
# Hypercorn worker 回收：每处理 N 个请求后自动重启该 worker（缓解长周期内存泄漏）。
# 0 = 关闭；仅在 HTTPS 模式且 workers > 1 时生效。可用 --web-max-requests 覆盖。
WEB_MAX_REQUESTS = _get_int("WEB_MAX_REQUESTS", 0)

# ---------- WAF（Web 应用防火墙）与行为监测 ----------
WAF_ENABLED = _get_bool("WAF_ENABLED", True)
WAF_DISABLE_IF_CLOUDFLARE = _get_bool("WAF_DISABLE_IF_CLOUDFLARE", True)
WAF_MAX_BODY_BYTES = _get_int("WAF_MAX_BODY_BYTES", 1048576)
_WAF_ALLOWED_HOSTS_RAW = _get("WAF_ALLOWED_HOSTS", "") or ""
if isinstance(_WAF_ALLOWED_HOSTS_RAW, list):
    WAF_ALLOWED_HOSTS = [str(h).strip() for h in _WAF_ALLOWED_HOSTS_RAW if str(h).strip()]
else:
    WAF_ALLOWED_HOSTS = [h.strip() for h in str(_WAF_ALLOWED_HOSTS_RAW).split(",") if h.strip()]
WAF_GLOBAL_RPM = _get_int("WAF_GLOBAL_RPM", 180)
WAF_VIOLATIONS_RPM = _get_int("WAF_VIOLATIONS_RPM", 10)
WAF_BAN_MINUTES = _get_int("WAF_BAN_MINUTES", 60)

# ---------- IDS / IPS（入侵检测与防御系统）----------
# 与 WAF 互补：WAF 管 Web 应用层攻击，IDS/IPS 管入侵行为层面
# （漏洞利用载荷、端点扫描、认证暴破等）。详见 ids_ips.py。
IDS_IPS_ENABLED = _get_bool("IDS_IPS_ENABLED", True)        # 总开关（默认开启）
IDS_IPS_MODE = _get("IDS_IPS_MODE", "prevent")             # detect=仅告警 | prevent=拦截+自动封禁
IDS_IPS_BAN_ON_CRITICAL = _get_bool("IDS_IPS_BAN_ON_CRITICAL", True)  # 命中严重签名即封禁 IP
IDS_IPS_BAN_MINUTES = _get_int("IDS_IPS_BAN_MINUTES", 60)  # 自动封禁时长（分钟）
IDS_IPS_SCAN_PATHS = _get_int("IDS_IPS_SCAN_PATHS", 15)    # 端点扫描：窗口内不同 404 路径阈值
IDS_IPS_SCAN_WINDOW = _get_int("IDS_IPS_SCAN_WINDOW", 60)  # 端点扫描窗口（秒）
IDS_IPS_AUTHFAIL_THRESHOLD = _get_int("IDS_IPS_AUTHFAIL_THRESHOLD", 20)  # 暴破：窗口内 401/403 次数阈值
IDS_IPS_AUTHFAIL_WINDOW = _get_int("IDS_IPS_AUTHFAIL_WINDOW", 300)       # 暴破窗口（秒）
IDS_IPS_BLOCK_SCORE = _get_int("IDS_IPS_BLOCK_SCORE", 100)  # 累计风险分超此值（prevent）自动封禁
IDS_IPS_DETECT_SCORE = _get_int("IDS_IPS_DETECT_SCORE", 40) # 累计风险分超此值（detect）升级告警
IDS_IPS_PARAM_FLOOD = _get_int("IDS_IPS_PARAM_FLOOD", 200)  # 单请求参数数量上限

# ---------- 序列异常检测（Tiny GRU / Tiny Transformer）----------
# 识别「异常的接口访问顺序」：用轻量序列模型对设备/账号的 API 调用顺序做 next-token
# 预测，把预测不到的下一步量化为 surprise 分数，持续显著高于该设备自身基线即判定异常。
# 详见 seq_anomaly.py。默认 detect-only（仅记录告警），不拦截正常流量。
SEQ_ANOMALY_ENABLED = _get_bool("SEQ_ANOMALY_ENABLED", True)       # 总开关
SEQ_ANOMALY_BACKEND = _get("SEQ_ANOMALY_BACKEND", "auto")         # auto | torch | numpy | python
SEQ_ANOMALY_MODEL = _get("SEQ_ANOMALY_MODEL", "gru")              # gru | transformer | both
SEQ_ANOMALY_TRACK_BY = _get("SEQ_ANOMALY_TRACK_BY", "account")    # account | ip | session
SEQ_ANOMALY_WINDOW = _get_int("SEQ_ANOMALY_WINDOW", 8)           # 近期 token 窗口长度
SEQ_ANOMALY_HIDDEN = _get_int("SEQ_ANOMALY_HIDDEN", 16)          # 隐藏维度
SEQ_ANOMALY_ANOMALY_FACTOR = _get_float("SEQ_ANOMALY_ANOMALY_FACTOR", 2.5)  # 超基线*factor 判异常
SEQ_ANOMALY_MIN_SAMPLES = _get_int("SEQ_ANOMALY_MIN_SAMPLES", 5) # 至少多少样本后开始判定
SEQ_ANOMALY_BLOCK_ON_ANOMALY = _get_bool("SEQ_ANOMALY_BLOCK_ON_ANOMALY", False)  # 异常即拦截(谨慎)
SEQ_ANOMALY_PERSIST = _get_bool("SEQ_ANOMALY_PERSIST", True)     # 落盘快照（重启不丢基线）
SEQ_ANOMALY_PERSIST_PATH = _get("SEQ_ANOMALY_PERSIST_PATH", "<data>/seq_anomaly.json") or ""

# ---------- JA3 / JA4 客户端指纹（追溯类）----------
# 稳定标识 TLS 客户端实现，跨 IP/账号关联同一攻击者。代理透传优先，否则合成近似指纹。
# 详见 ja3.py。
JA3_ENABLED = _get_bool("JA3_ENABLED", True)                     # 总开关
JA3_FLAG_NOVEL = _get_bool("JA3_FLAG_NOVEL", True)              # 陌生指纹告警
JA3_SYNTHETIC_FALLBACK = _get_bool("JA3_SYNTHETIC_FALLBACK", True)  # 无 TLS 可见性时合成指纹
JA3_TRUST_CLOUDFLARE = _get_bool("JA3_TRUST_CLOUDFLARE", True)  # 信任 Cloudflare 边缘透传的真实 JA3/JA4 (cf-ja3-hash/cf-ja4)

# ---------- JA3 维度限流 + 凭证填充检测（攻击识别层）----------
# 复用 JA3 指纹识别「换 IP 但 TLS 栈不变」的脚本流量 / 批量试账号的 stuffing 扫描器。
# 详见 ja3_threat.py。默认 detect-only：只判定+告警，是否拦截由 *_BLOCK 开关控制。
JA3_RL_ENABLED = _get_bool("JA3_RL_ENABLED", True)              # JA3 维度限流总开关
JA3_RL_WINDOW = _get_int("JA3_RL_WINDOW", 60)                   # 滑动窗口（秒）
JA3_RL_MAX_REQ = _get_int("JA3_RL_MAX_REQ", 120)               # 窗口内同 JA3 请求数上限（超即限流）
JA3_RL_MAX_IPS = _get_int("JA3_RL_MAX_IPS", 8)                 # 窗口内同 JA3 出现的不同 IP 数上限（超即判分布式）
JA3_RL_BLOCK = _get_bool("JA3_RL_BLOCK", False)                # 触发后是否直接 429（默认关，仅记录）

CRED_STUFFING_ENABLED = _get_bool("CRED_STUFFING_ENABLED", True)       # 凭证填充检测总开关
CRED_STUFFING_WINDOW = _get_int("CRED_STUFFING_WINDOW", 300)          # 滑动窗口（秒）
CRED_STUFFING_MAX_USERS = _get_int("CRED_STUFFING_MAX_USERS", 10)     # 窗口内同 JA3 尝试的不同账号数上限
CRED_STUFFING_DEPLOY_HONEYPOT = _get_bool("CRED_STUFFING_DEPLOY_HONEYPOT", True)  # 命中即布设蜜罐诱捕
CRED_STUFFING_BLOCK = _get_bool("CRED_STUFFING_BLOCK", False)         # 命中是否封 IP（默认关，仅告警+蜜罐）
# 合成指纹（syn- 前缀）会把同浏览器/同 UA 的所有用户聚成同一个哈希，跨用户聚合
# 会造成 JA3 限流与凭证填充的大规模误报（NAT/校园网下多人共用同指纹）。默认把
# 合成指纹排除在「JA3 维度限流」与「凭证填充判定」之外（仅保留登记追溯）；
# 拿到真实 JA3（CF Enterprise 或自建反代透传）后可按需开启。
JA3_RL_APPLY_SYNTHETIC = _get_bool("JA3_RL_APPLY_SYNTHETIC", False)           # 限流是否纳入合成指纹
CRED_STUFFING_APPLY_SYNTHETIC = _get_bool("CRED_STUFFING_APPLY_SYNTHETIC", False)  # 填充判定是否纳入合成指纹

# ---------- 自动化/bot 评分 + 同 Token 多 JA3/IP 并发检测（攻击识别层·综合）----------
# 聚合 JA3（合成/陌生）+ 序列异常 surprise + Cloudflare cf-bot-score + 会话指纹绑定，
# 给出 0~100 机器人分；并直接识别「同一会话 token 出现在多个不同 TLS 栈(多 JA3)/
# 多个不同 IP」这种会话被盗用强特征。详见 bot_score.py。默认 detect-only。
BOT_SCORE_ENABLED = _get_bool("BOT_SCORE_ENABLED", True)             # 总开关
BOT_SCORE_THRESHOLD = _get_int("BOT_SCORE_THRESHOLD", 60)            # >= 此分判为 bot
BOT_SCORE_BLOCK = _get_bool("BOT_SCORE_BLOCK", False)               # 判 bot 后是否 429（默认关）
BOT_SCORE_MAX_SESSIONS = _get_int("BOT_SCORE_MAX_SESSIONS", 20000)  # 绑定表 LRU 上限（防内存膨胀）

# ---------- 蜜罐账号（诱捕自动化登录）----------
# 当自动化程序尝试登录（尤其不存在的用户）时，动态创建临时诱饵账号将其诱入、全程留痕，
# 真实用户不受影响。详见 honeypot.py。
HONEYPOT_ENABLED = _get_bool("HONEYPOT_ENABLED", True)           # 总开关
HONEYPOT_ON_UNKNOWN_USER = _get_bool("HONEYPOT_ON_UNKNOWN_USER", True)   # 自动化+用户不存在→布设
HONEYPOT_ON_AUTOMATION_LOGIN = _get_bool("HONEYPOT_ON_AUTOMATION_LOGIN", False)  # 自动化登录真实账号(默认关)
HONEYPOT_FAKE_BALANCE = _get_float("HONEYPOT_FAKE_BALANCE", 0.0) # 诱饵假余额
HONEYPOT_TTL_MIN = _get_int("HONEYPOT_TTL_MIN", 60)             # 蜜罐生存时长（分钟）
HONEYPOT_MAX_PER_IP = _get_int("HONEYPOT_MAX_PER_IP", 3)        # 每 IP 活跃蜜罐上限
HONEYPOT_TRAP_ACTIONS = _get_bool("HONEYPOT_TRAP_ACTIONS", True)  # 蜜罐会话限制敏感操作并留痕

# ---------- 全局熔断开关（Kill Switch，应急止血）----------
# 与 sec_set 逐项开关互补的「最后一道闸」：激活后全站对外请求立即 503。
# 纯内存状态（重启自动解除），支持 TTL 到期自动解除；本机回环/内网默认豁免；
# /api/console/exec 永远放行以便远程管理员 kill_off。详见 kill_switch.py。
# CLI：kill_on [ttl_min] [reason...] / kill_off / kill_status
KILL_SWITCH_ALLOW_PRIVATE = _get_bool("KILL_SWITCH_ALLOW_PRIVATE", True)  # 回环/内网豁免

# ---------- 响应侧泄露防护（Leak Guard，LLM 出口扫描）----------
# LLM 回复内容不受网关控制：出站前正则扫描 API Key / JWT / 私钥块 / PII。
# monitor = 仅告警留痕（默认零误伤）；redact = critical 命中脱敏后返回。
# 流式按 delta 扫描 + 跨块拼接缓冲（TAIL_CHARS）。详见 leak_guard.py。
# CLI：leak_status / leak_list
LEAK_GUARD_ENABLED = _get_bool("LEAK_GUARD_ENABLED", True)
LEAK_GUARD_MODE = _get("LEAK_GUARD_MODE", "monitor")                # monitor | redact
LEAK_GUARD_TAIL_CHARS = _get_int("LEAK_GUARD_TAIL_CHARS", 64)       # 流式跨块拼接缓冲
LEAK_GUARD_MAX_FINDINGS = _get_int("LEAK_GUARD_MAX_FINDINGS", 200)  # 内存留痕上限（LRU）

# ---------- WAF 命中联动（喂给行为/追溯层）----------
# WAF 拦截的请求序列进 seq_anomaly 独立 attack: 命名空间（攻击路径画像，
# 不污染正常基线）；同 JA3 反复被 WAF 拦截计入指纹风险分（ja3_threat_list）。
WAF_FEED_SEQ_ANOMALY = _get_bool("WAF_FEED_SEQ_ANOMALY", True)
WAF_FEED_JA3_THREAT = _get_bool("WAF_FEED_JA3_THREAT", True)

# ---------- 上网行为管理（Web 行为过滤 + 全站上网行为审计）----------
# 与 WAF/IDS 互补：WAF 管攻击、IDS 管入侵，本模块管「员工/用户上网内容合规」。
# 详见 web_filter.py。
WEB_FILTER_ENABLED = _get_bool("WEB_FILTER_ENABLED", True)       # 总开关（默认开启）
WEB_FILTER_MODE = _get("WEB_FILTER_MODE", "block")             # monitor=仅记录 | block=拦截违规分类
WEB_FILTER_LOG_ALL = _get_bool("WEB_FILTER_LOG_ALL", True)     # 是否记录所有访问（行为审计留痕）
WEB_FILTER_BYPASS_ADMIN = _get_bool("WEB_FILTER_BYPASS_ADMIN", True)  # 管理员豁免内容过滤（仍记日志）
# 默认封禁分类（逗号分隔）：恶意/钓鱼/赌博/成人/代理匿名
_WEB_FILTER_BLOCK_RAW = _get("WEB_FILTER_BLOCK", "malware,phishing,gambling,adult,proxy")
if isinstance(_WEB_FILTER_BLOCK_RAW, list):
    WEB_FILTER_BLOCK = [str(c).strip().lower() for c in _WEB_FILTER_BLOCK_RAW if str(c).strip()]
else:
    WEB_FILTER_BLOCK = [c.strip().lower() for c in str(_WEB_FILTER_BLOCK_RAW).split(",") if c.strip()]

# ---------- 堡垒机（特权访问管理 PAM，可选）----------
# 记录所有特权操作（Console 运维命令 + 管理路由访问），可开启高危命令审批工作流。
# 详见 bastion.py。
BASTION_ENABLED = _get_bool("BASTION_ENABLED", True)            # 总开关（默认开启，仅记录）
BASTION_RECORD_ADMIN_ROUTES = _get_bool("BASTION_RECORD_ADMIN_ROUTES", True)  # 记录管理路由访问
BASTION_APPROVAL_ENABLED = _get_bool("BASTION_APPROVAL_ENABLED", False)  # 高危命令审批（默认关，避免阻断运维）
_BASTION_RISK_RAW = _get("BASTION_RISK_COMMANDS",
                         "ban_ip,unban_ip,ids_block,ids_unblock,maintenance_on,drain,resume,flush_cache,ban_account,unban_account")
if isinstance(_BASTION_RISK_RAW, list):
    BASTION_RISK_COMMANDS = [str(c).strip().lower() for c in _BASTION_RISK_RAW if str(c).strip()]
else:
    BASTION_RISK_COMMANDS = [c.strip().lower() for c in str(_BASTION_RISK_RAW).split(",") if c.strip()]

# ---------- 日志审计服务器（统一审计 + 查询/导出）----------
# 作为全站审计的「统一收口」：安全/WAF/IDS、上网行为、堡垒机、认证事件写入 audit_log，
# 提供统一查询/导出，并支持集群内 Worker→LB 转发与可选 syslog/SIEM 外发。
# 详见 audit_server.py。
AUDIT_ENABLED = _get_bool("AUDIT_ENABLED", True)                # 总开关（默认开启）
AUDIT_RETENTION_DAYS = _get_int("AUDIT_RETENTION_DAYS", 90)    # 审计保留天数（0=永久）
AUDIT_FORWARD_TO_LB = _get_bool("AUDIT_FORWARD_TO_LB", False)  # 集群 Worker 是否把审计转发给 LB
AUDIT_SYSLOG_TARGET = _get("AUDIT_SYSLOG_TARGET", "") or ""    # 可选外发目标：syslog://host:port 或 https://siem...（空=不转发）

# ---------- 认证服务器（集中式认证 / 令牌自省）----------
# 复用 core_session/core_auth：对外提供令牌自省、会话校验、吊销接口；集群模式下
# Worker 可委托 LB 的认证服务器校验会话，避免各自依赖本地库。详见 auth_server.py。
AUTH_SERVER_ENABLED = _get_bool("AUTH_SERVER_ENABLED", True)
AUTH_SERVER_INTROSPECTION = _get_bool("AUTH_SERVER_INTROSPECTION", True)  # 是否开放 /api/auth/introspect

# 公告是否仍额外投递到「admin 好友」聊天会话（旧行为）。
# True = 兼容旧版（用户在「消息」里也能看到公告）；False = 仅投递到通知铃铛，
# admin 不再作为虚拟好友出现在聊天列表里。
ANNOUNCEMENT_DELIVER_TO_CHAT = _get_bool("ANNOUNCEMENT_DELIVER_TO_CHAT", True)

# ---------- Console 精细化权限（目标 3.2）----------
# 命令分 3 个权限层级（数值越大权限越高）：
#   0 = info  只读 / 查询（status / list / query 类）
#   1 = op    非破坏性运维（reload / loglevel / unban / announce ...）
#   2 = admin 高危 / 破坏性（ban / flush_cache / maintenance_on / drain ...）
CONSOLE_MAX_TIER = _get_int("CONSOLE_MAX_TIER", 2)   # 主 Debug Console/Console 密钥授予的最高层级（默认 admin 全权）
DEBUG_CONSOLE_DEFAULT_TIER = _get_int("DEBUG_CONSOLE_DEFAULT_TIER", 1)  # 业务 Debug Console 命令默认层级
# 可选：为额外「受限密钥」指定更低层级，格式 JSON：{"<key>": <tier>}
# 例如只给监控账号一把 tier=0 的密钥，仅能跑只读查询。
_CONSOLE_KEY_TIERS_RAW = _get("CONSOLE_KEY_TIERS", "") or ""
try:
    if isinstance(_CONSOLE_KEY_TIERS_RAW, dict):
        CONSOLE_KEY_TIERS = {str(k): int(v) for k, v in _CONSOLE_KEY_TIERS_RAW.items()}
    elif _CONSOLE_KEY_TIERS_RAW:
        CONSOLE_KEY_TIERS = {str(k): int(v) for k, v in json.loads(_CONSOLE_KEY_TIERS_RAW).items()}
    else:
        CONSOLE_KEY_TIERS = {}
except Exception:
    CONSOLE_KEY_TIERS = {}

# ---------- 启动自检 / 接口监控（目标 4.1）----------
# 每次启动（以及可经 Console `selftest` 手动触发）对全部 GET 路由做冒烟探测，
# 结果写入统一缓存（默认 10 分钟 TTL），供 /api/health/* 与页面不稳定提示使用。
SELFTEST_ENABLED = _get_bool("SELFTEST_ENABLED", True)
SELFTEST_CACHE_TTL = _get_int("SELFTEST_CACHE_TTL", 600)        # 结果缓存秒数（10 分钟）
SELFTEST_BLACKLIST = _get("SELFTEST_BLACKLIST", "") or ""       # 逗号分隔前缀，跳过这些端点
SELFTEST_WHITELIST = _get("SELFTEST_WHITELIST", "") or ""       # 逗号分隔前缀，仅测这些（空=全部 GET）

# ---------- Cloudflare 真实客户端 IP ----------
_CFT = str(_get("CLOUDFLARE_TRUSTED", "auto")).strip().strip('"').strip("'").lower()
CLOUDFLARE_TRUSTED = _CFT if _CFT in ("auto", "true", "false") else "auto"
CLOUDFLARE_IP_REFRESH_ENABLED = _get_bool("CLOUDFLARE_IP_REFRESH_ENABLED", True)
try:
    CLOUDFLARE_IP_REFRESH_HOURS = float(_get("CLOUDFLARE_IP_REFRESH_HOURS", 24))
except (TypeError, ValueError):
    CLOUDFLARE_IP_REFRESH_HOURS = 24.0


# ---------- 多上游 API Key（自定义名称 / 优先级 / 禁用模型） ----------
def _resolve_upstream_api_key(name: str, configured_key: str) -> str:
    """解析上游 API Key：配置文件中有值则用配置值，否则从环境变量注入。

    环境变量命名规则：APIPROXY_UPSTREAM_<NAME>_API_KEY
    其中 <NAME> 为上游名称的 大写 + 下划线 转换（如 deepseek-main → DEEPSEEK_MAIN）。
    """
    if configured_key:
        return configured_key
    env_var = "APIPROXY_UPSTREAM_" + name.upper().replace("-", "_") + "_API_KEY"
    return os.getenv(env_var, "") or ""


def _normalize_model_configs(raw):
    """把「按模型的配置」规整为 {model: {能力字段...}}。

    兼容三种写法：
      1. model_configs: {"gpt-4o": {"modalities": [...], "thinking": true}}
      2. models: [{"name": "gpt-4o", "modalities": [...]}, ...]
      3. models: ["gpt-4o", ...]（纯字符串 -> 无特殊能力，默认 text/无思考）

    除模态/思考外，还透传工具调用翻译层用到的可选字段：
      tool_calls             : false 表示该模型不支持原生 Function Calling
      tool_prompt_placement  : system | user | both（结构化工具提示词注入位置）
      tool_translate         : 显式强制开/关翻译层
    """
    out = {}
    def _one(name, cfg):
        name = str(name or "").strip()
        if not name:
            return
        cfg = cfg if isinstance(cfg, dict) else {}
        mods = [str(x).strip() for x in (cfg.get("modalities") or ["text"]) if str(x).strip()]
        one = {
            "modalities": mods or ["text"],
            "thinking": bool(cfg.get("thinking", False)),
            "thinking_efforts": [str(x).strip() for x in (cfg.get("thinking_efforts") or []) if str(x).strip()],
        }
        # 可选字段：只在显式配置时写入，避免让默认结构变得嘈杂
        if "tool_calls" in cfg:
            one["tool_calls"] = bool(cfg["tool_calls"])
        if "tool_prompt_placement" in cfg:
            p = str(cfg["tool_prompt_placement"] or "").strip().lower()
            one["tool_prompt_placement"] = p if p in ("system", "user", "both") else "system"
        if "tool_translate" in cfg:
            one["tool_translate"] = bool(cfg["tool_translate"])
        out[name] = one
    if isinstance(raw, dict):
        for m, cfg in raw.items():
            _one(m, cfg)
    elif isinstance(raw, list):
        for it in raw:
            if isinstance(it, dict):
                _one(it.get("name"), it)
    return out


def _normalize_upstreams(raw):
    """把配置中的 upstreams 规整为统一结构列表。"""
    ups = []
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            # 渠道权重（对齐 NewAPI）：同优先级内按权重加权随机，0 = 不参与调度
            try:
                weight = int(item.get("weight", 1))
            except (TypeError, ValueError):
                weight = 1
            # 结构化工具提示词注入位置，非法值一律回退 system
            _pp = str(item.get("tool_prompt_placement") or "system").lower()
            if _pp not in ("system", "user", "both"):
                _pp = "system"
            ups.append({
                "name": name,
                "base_url": str(item.get("base_url") or BASEURL or "").strip(),
                "api_key": _resolve_upstream_api_key(name, str(item.get("api_key") or "").strip()),
                "priority": int(item.get("priority", 100)),
                "weight": max(0, weight),
                "enabled": bool(item.get("enabled", True)),
                "disabled_models": [str(m).strip() for m in (item.get("disabled_models") or []) if str(m).strip()],
                # 多模态声明：vision: true 的上游才允许接收图片/音频请求
                # （modality 预检测用；DB upstreams 表未加载该列时一律 False）
                "vision": bool(item.get("vision", False)),
                # 按模型的模态/思考能力（config.yaml 可写 model_configs，或 models 的 dict 形式）
                "model_configs": _normalize_model_configs(item.get("model_configs") or item.get("models")),
                # 原始模式：上游把思考内联在正文 <think>...</think> 里，出口改写为标准形状
                "raw_mode": bool(item.get("raw_mode", False)),
                # 工具调用能力：false = 不支持原生 Function Calling，改走双向翻译层
                "tool_calls": bool(item.get("tool_calls", True)),
                # 结构化工具提示词注入位置：system | user | both
                "tool_prompt_placement": _pp,
            })
    # 若未配置任何 upstreams，用顶层 baseurl/apikey 兜底成单上游
    if not ups:
        if BASEURL or APIKEY:
            ups.append({
                "name": "default",
                "base_url": BASEURL,
                "api_key": APIKEY,
                "priority": 1,
                "weight": 1,
                "enabled": True,
                "disabled_models": [],
                "raw_mode": False,
                "tool_calls": True,
                "tool_prompt_placement": "system",
                "model_configs": {},
            })
    return ups


UPSTREAMS = _normalize_upstreams(_RAW.get("upstreams"))
# 始终保证 BASEURL/APIKEY 指向第一个可用上游（兼容 api_caller 等旧代码）
if UPSTREAMS:
    BASEURL = BASEURL or UPSTREAMS[0]["base_url"]
    APIKEY = APIKEY or UPSTREAMS[0]["api_key"]

# ---------- 计费表（按模型 / 时段；可选 model@upstream 绑定） ----------
PRICING = _RAW.get("pricing", {}) or {}

# ---------- 上游定时健康探测（可关闭；routing.py 使用） ----------
_health_raw = _RAW.get("upstream_health", {}) or {}
UPSTREAM_HEALTH = {
    "enabled": bool(_health_raw.get("enabled", False)),
    "interval_seconds": max(30, int(_health_raw.get("interval_seconds", 300))),
    "max_tokens": max(1, min(100, int(_health_raw.get("max_tokens", 1)))),
    "probe_model": str(_health_raw.get("probe_model") or "").strip() or None,
}

# ---------- 渠道调度（routing.py：亲和性粘滞 + 冷却退避） ----------
_route_raw = _RAW.get("routing", {}) or {}
ROUTING = {
    # 渠道亲和性：同一 (用户, 模型) 在 TTL 秒内粘住同一渠道（提高上游 KV cache
    # 命中率与多轮对话连续性，对齐 NewAPI 渠道亲和）；0 = 关闭
    "affinity_ttl_seconds": max(0, int(_route_raw.get("affinity_ttl_seconds", 300))),
    # 冷却退避上限：连续多轮失败后冷却时长指数翻倍（60→120→240…），
    # 封顶该秒数（等价 NewAPI「自动禁用」的摘除效果，恢复仍自动）；设 60 = 固定不退避
    "cooldown_max_seconds": max(60, int(_route_raw.get("cooldown_max_seconds", 3600))),
}

# ---------- 国际化（i18n.py：zh-CN / en-US） ----------
# 未登录 / 无偏好时的兜底语言；用户显式切换（?lang= 或 /api/locale）会写入 cookie，
# cookie 优先级高于本默认值。
DEFAULT_LOCALE = (_env_str("APIPROXY_DEFAULT_LOCALE", "DEFAULT_LOCALE", "zh-CN")
                  or "zh-CN").strip()

# ---------- WebSearch 后端 ----------
# 历史上 tools/websearch.py 直接读裸环境变量 WEBSEARCH_BACKEND；这里收进 configs，
# 让运维 WebUI 能热改（仍兼容旧的裸环境变量写法）。
WEBSEARCH_BACKEND = (_env_str("APIPROXY_WEBSEARCH_BACKEND", "WEBSEARCH_BACKEND", "")
                     or os.environ.get("WEBSEARCH_BACKEND") or "duckduckgo").strip().lower()

# ---------- 多媒体计价（images / audio 端点；¥ 计价） ----------
_media_raw = (PRICING.get("media") or {}) if isinstance(PRICING, dict) else {}
MEDIA_PRICING = {
    "image_per_unit": float(_media_raw.get("image_per_unit", 0.1)),   # 每张图
    "audio_per_kb": float(_media_raw.get("audio_per_kb", 0.002)),     # 每 KB 音频
    "video_per_unit": float(_media_raw.get("video_per_unit", 1.0)),   # 每段视频（按 n 计）
    "rerank_per_doc": float(_media_raw.get("rerank_per_doc", 0.0001)),  # rerank 每文档
}

# ---------- 余额预警（扣费后余额低于阈值 -> 站内通知 + 邮件，冷却期去重） ----------
_bal_alert_raw = _RAW.get("balance_alert", {}) or {}
BALANCE_ALERT = {
    "enabled": bool(_bal_alert_raw.get("enabled", True)),
    "threshold": float(_bal_alert_raw.get("threshold", 5.0)),          # 余额低于该值（¥）触发
    "cooldown_hours": max(1, int(_bal_alert_raw.get("cooldown_hours", 24))),  # 同一用户两次提醒最小间隔
    "email": bool(_bal_alert_raw.get("email", True)),                  # 是否同时发邮件（需 SMTP）
}

# ---------- 地域限制（按国家黑白名单；管理端可热改，WebUI 保存值优先） ----------
_geo_raw = _RAW.get("geo_restriction", {}) or {}
GEO_RESTRICTION = {
    "enabled": bool(_geo_raw.get("enabled", False)),                   # 默认关闭
    "mode": str(_geo_raw.get("mode", "blacklist")).strip().lower(),    # blacklist | whitelist
    "countries": _geo_raw.get("countries", []) or [],                  # ISO 3166-1 alpha-2，如 CN
    "regions": _geo_raw.get("regions", []) or [],                      # ISO 3166-2，如 CN-ZJ / US-CA
    "cities": _geo_raw.get("cities", []) or [],                        # 城市名，大小写不敏感
    "unknown": str(_geo_raw.get("unknown", "allow")).strip().lower(),  # 未知国家：allow | block
}
# 本地 MaxMind GeoLite2 库路径（不经 Cloudflare 时用；空 = 不启用）
GEOIP_DB_PATH = str(_RAW.get("geoip_db_path", "") or "")

# ---------- 地域在线查询（本地拿不到国家时兜底；默认关闭，涉及把客户端 IP 发给第三方） ----------
_geo_lookup_raw = _RAW.get("geo_lookup", {}) or {}
GEO_LOOKUP = {
    "enabled": bool(_geo_lookup_raw.get("enabled", False)),
    # ip-api | ipapi | ipwho | custom（custom 用 url_template，支持 {ip} / {token}）
    "provider": str(_geo_lookup_raw.get("provider", "ip-api")).strip().lower(),
    "url_template": str(_geo_lookup_raw.get("url_template", "") or ""),
    "token": str(_geo_lookup_raw.get("token", "") or ""),
    "timeout": float(_geo_lookup_raw.get("timeout", 1.5)),            # 单次查询超时（秒）
    "cache_ttl_hours": int(_geo_lookup_raw.get("cache_ttl_hours", 24)),  # 结果缓存时长
}

# ---------- PostgreSQL 定时备份（pg_backup.py 使用；仅 DB_TYPE=postgres 时生效） ----------
_db_backup_raw = _RAW.get("db_backup", {}) or {}
DB_BACKUP = {
    "enabled": bool(_db_backup_raw.get("enabled", True)),
    "hour": int(_db_backup_raw.get("hour", 3)),                        # 每天几点备份（本地时间）
    "keep_days": int(_db_backup_raw.get("keep_days", 14)),             # 备份保留天数
    "dir": str(_db_backup_raw.get("dir", "backups")),                  # 输出目录（相对项目根）
}

# ---------- 日志保留策略（retention.py 使用；usage_logs/audit_log 定期清理） ----------
_ret_raw = _RAW.get("retention", {}) or {}
RETENTION = {
    "enabled": bool(_ret_raw.get("enabled", True)),
    "hour": int(_ret_raw.get("hour", 4)),                              # 每天几点执行（本地时间）
    "usage_days": int(_ret_raw.get("usage_days", 90)),                 # usage_logs 保留天数，0 = 不清理
    "audit_days": int(_ret_raw.get("audit_days", 180)),                # audit_log 保留天数，0 = 不清理
    "batch": int(_ret_raw.get("batch", 5000)),                         # 单批删除行数
}

# ---------- NapCat（OneBot 11）QQ 消息推送（notify.py 使用） ----------
# 事件源：余额预警（balance_alert）+ 上游进冷却/恢复（routing）。均异步旁路。
_nap_raw = _RAW.get("napcat", {}) or {}
NAPCAT = {
    "enabled": bool(_nap_raw.get("enabled", False)),
    "base_url": str(_nap_raw.get("base_url", "http://127.0.0.1:3000")).rstrip("/"),
    "token": str(_nap_raw.get("token", "")),
    "user_ids": str(_nap_raw.get("user_ids", "")),     # 接收消息的 QQ 号，逗号分隔
    "group_ids": str(_nap_raw.get("group_ids", "")),   # 接收消息的群号，逗号分隔
}

# ---------- 真实 token 计费（core_billing.reconcile_token_billing 使用） ----------
# enabled=False 时沿用字符口径（chars/3 近似 token）；开启后响应完成时按
# 上游真实 usage 多退少补，缓存命中输入按 cache_hit_ratio 折扣计价。
_tb_raw = _RAW.get("token_billing", {}) or {}
TOKEN_BILLING = {
    "enabled": bool(_tb_raw.get("enabled", False)),
    "cache_hit_ratio": float(_tb_raw.get("cache_hit_ratio", 0.1)),  # 缓存命中输入价/未命中价
}

# ---------- 请求参数治理（max_tokens 上限 + temperature/top_p 范围，parampolicy.py） ----------
_pl_raw = _RAW.get("param_limits", {}) or {}
try:
    _pl_temp_range = [float(x) for x in (_pl_raw.get("temperature_range") or [0, 2])]
    _pl_topp_range = [float(x) for x in (_pl_raw.get("top_p_range") or [0, 1])]
except (TypeError, ValueError):
    _pl_temp_range, _pl_topp_range = [0.0, 2.0], [0.0, 1.0]
PARAM_LIMITS = {
    "enabled": bool(_pl_raw.get("enabled", True)),
    "max_tokens_cap": int(_pl_raw.get("max_tokens_cap", 16384)),       # 0 = 不限制
    "temperature_range": _pl_temp_range,
    "top_p_range": _pl_topp_range,
}

# ---------- Playground（调用模型页，playground_chat.py） ----------
_pg_raw = _RAW.get("playground", {}) or {}
PLAYGROUND = {
    # 随请求携带的历史消息条数上限；0 = 不限制（超长由上游模型报错，状态码原样透传）
    "context_limit": int(_pg_raw.get("context_limit", 0)),
    # 单条消息落库最大字符数；0 = 不限制
    "msg_max_len": int(_pg_raw.get("msg_max_len", 0)),
    # 发送时自动注入的平台身份提示词（告诉模型它来自 APIProxy 的对话调试台、
    # 有哪些能力）。与会话自定义 system_prompt 叠加，不覆盖。
    # 设为空字符串可关闭；config.yaml 的 playground.env_prompt 或环境变量可覆盖。
    "env_prompt": str(_pg_raw.get("env_prompt",
        "你正在 APIProxy 的「对话」调试台中为用户提供帮助。APIProxy 是一个 LLM API 网关，"
        "支持多模型切换、流式输出、工具调用（联网搜索、网页抓取）以及按量计费。"
        "你通过统一的 OpenAI 兼容接口被调用，用户可随时切换模型；"
        "如被问及自身来源或能力，请据此如实说明，不要伪装成其他产品。")),
}

# ---------- 在线支付（可配置多支付方式） ----------
# 渠道配置见 config.yaml 的 payments.methods.<type> 段（epay/wechatpay/alipay/
# stripe/paypal），各渠道 enabled 独立控制。是否「真正可用」还需渠道必填项齐备，
# 统一由 payments.registry.enabled(PAYMENT) 判定。
_payment = _RAW.get("payments", {}) or {}
_payment_methods = {
    k: dict(v or {})
    for k, v in (_payment.get("methods") or {}).items()
    if isinstance(v, dict)
}
PAYMENT = {
    "enabled": bool(_payment.get("enabled", True)),
    # 回调 / 返回地址基址（网关需公网可达）；未配置时回退 BASEURL
    "callback_base": str(_payment.get("callback_base") or BASEURL or "").rstrip("/"),
    "methods": _payment_methods,
}
# 粗粒度开关（全局 enabled 且至少一个渠道勾选 enabled）；精确判定用 payments.enabled()
PAYMENT_ENABLED = bool(PAYMENT["enabled"] and any(
    bool(m.get("enabled")) for m in _payment_methods.values()))


# ---------- 启动时密钥检查 ----------
def check_secrets() -> list[str]:
    """检查敏感密钥配置状态，返回缺失项的警告消息列表。"""
    warnings = []
    # 上游 API key 不在配置文件中检查：上游需运行时动态扩展，由 DB
    # （upstreams.reload_upstreams_from_db）管理，启动时 startup_refresh()
    # 会实际拉取模型目录验证可用性；config.yaml 仅作为 DB 为空时的种子。
    if not OAUTH_JWT_SECRET:
        warnings.append(
            "OAUTH_JWT_SECRET is empty. OAuth token signing is disabled (fail-closed). "
            "Set it via config.yaml or env var APIPROXY_OAUTH_JWT_SECRET."
        )
    if not SMTP_CONFIGURED:
        warnings.append(
            "SMTP not configured (SMTP_USER/SMTP_PASS empty). "
            "Email verification and password reset will be unavailable."
        )
    return warnings


# ---------- 命令行覆盖 ----------
def apply_cli_overrides(overrides: dict) -> None:
    """把命令行覆盖项写回本模块，并修正受影响的派生值。

    overrides: {配置项名(大写, 如 'CLUSTER_ENABLED'): value}
    仅处理 value 非 None 的项；布尔项来自 argparse.BooleanOptionalAction，
    已是 bool，直接写入即可。调用时机：configs 已导入、各模块尚未读取前
    （即在 __main__.main() 的 preflight_checks() 之前）。
    """
    g = globals()
    provided = set()
    for k, v in overrides.items():
        if v is None:
            continue
        g[k] = v
        provided.add(k)

    # 派生值修正
    if provided & {"SMTP_USER", "SMTP_PASS"}:
        g["SMTP_CONFIGURED"] = bool(g.get("SMTP_USER") and g.get("SMTP_PASS"))

    if "OAUTH_REGISTRATION_OPEN" in provided:
        # 热路径读的是 OAUTH_SETTINGS，CLI 覆盖必须同步过去
        g["OAUTH_SETTINGS"]["registration_open"] = bool(g["OAUTH_REGISTRATION_OPEN"])

    if "WAF_ALLOWED_HOSTS" in provided:
        raw = g["WAF_ALLOWED_HOSTS"]
        if isinstance(raw, (list, tuple)):
            g["WAF_ALLOWED_HOSTS"] = [str(h).strip() for h in raw if str(h).strip()]
        else:
            g["WAF_ALLOWED_HOSTS"] = [h.strip() for h in str(raw).split(",") if h.strip()]

    if "CLOUDFLARE_TRUSTED" in provided:
        cft = str(g["CLOUDFLARE_TRUSTED"]).strip().lower()
        g["CLOUDFLARE_TRUSTED"] = cft if cft in ("auto", "true", "false") else "auto"

    # 列表型字段（逗号分隔字符串 → list）
    for _lst_key in ("WEB_FILTER_BLOCK", "BASTION_RISK_COMMANDS",
                     "SELFTEST_BLACKLIST", "SELFTEST_WHITELIST"):
        if _lst_key in provided:
            raw = g[_lst_key]
            if isinstance(raw, (list, tuple)):
                g[_lst_key] = [str(x).strip() for x in raw if str(x).strip()]
            else:
                g[_lst_key] = [x.strip() for x in str(raw).split(",") if x.strip()]

    # Console 受限密钥表（JSON 字符串 → dict）
    if "CONSOLE_KEY_TIERS" in provided:
        raw = g["CONSOLE_KEY_TIERS"]
        try:
            _parsed = json.loads(raw) if isinstance(raw, str) else raw
            g["CONSOLE_KEY_TIERS"] = {str(k): int(v) for k, v in _parsed.items()}
        except Exception:
            logger.warning("无法解析 CONSOLE_KEY_TIERS，忽略：%r", raw)
            g["CONSOLE_KEY_TIERS"] = {}

    # 角色 / 模式解析（与模块加载逻辑保持一致）
    if "CLUSTER_MODE" in provided:
        g["CLUSTER_MODE"] = str(g["CLUSTER_MODE"]).strip().lower()
    elif "CLUSTER_ROLE" in provided:
        g["CLUSTER_MODE"] = str(g["CLUSTER_ROLE"]).strip().lower()

    # 上游兜底（--baseurl / --apikey）：仅当配置文件中无 upstreams 时，
    # 用覆盖后的 BASEURL/APIKEY 重建默认单上游，使兜底生效。
    if provided & {"BASEURL", "APIKEY"} and not _RAW.get("upstreams"):
        g["UPSTREAMS"] = _normalize_upstreams(None)


if __name__ == "__main__":
    print(f"Config file : {CONFIG_PATH}")
    print(f"Upstreams   : {[ (u['name'], u['priority'], u['enabled']) for u in UPSTREAMS ]}")
    print(f"SMTP_CONFIGURED: {SMTP_CONFIGURED}")
    print(f"Pricing models  : {list((PRICING.get('models') or {}).keys())}")
    for w in check_secrets():
        print(f"  WARNING: {w}")
