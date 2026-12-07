# -*- coding: utf-8 -*-
"""运行环境切换（`-e` / `-env` / `--environment`）。

用途：一条命令切到隔离环境，避免开发/测试时打到真实数据。

    python -m APIProxy -e dev        # 隔离：独立 sqlite 库、独立端口/锁/配置
    python -m APIProxy -e prod       # 生产：沿用 config.yaml 与真实库

为什么必须由 `__main__.py` 在**最顶部**调用：
    `configs.py` 在 import 阶段就把 `DB_TYPE` / `DB_PATH` / `REDIS_URL` / `PORT`
    固化成模块常量，`db.py` 又在自己的 import 阶段据此定下 `_POSTGRES` 分支。
    任何晚于 import 的"写回 configs"都改不动已经绑定的行为——所以本模块只依赖
    标准库，且必须在任何项目模块被 import 之前执行。

隔离环境（development / testing）保证：
    1. 配置走独立的 `config.<env>.yaml`（首次启动自动从 config.yaml.example 生成），
       真实 `config.yaml` 里的上游 Key / SMTP / 支付凭据一律不加载；
    2. 数据库强制 sqlite，落在 `data/<env>/users.db`，绝不指向 `users.db`；
    3. Redis 置空（回退本地实现），避免读写真实 Redis 的限流/会话数据；
    4. 实例锁独立（`data/<env>/.apiproxy.lock`），可与生产实例同时运行；
    5. 端口默认 5002（testing 5099）。不能取 5001：Debug Console 历史上在
       debug_console.py 里把端口硬编码成 5001 且绑 0.0.0.0，同端口会与主服务
       重叠监听（Windows 上 0.0.0.0 与 127.0.0.1 可并存，结果是同一个端口上
       两个服务抢请求）。现在 Console 已改为本机 IPC（unix socket / 回环 TCP，
       不再对外监听），但 5001 仍按保留端口处理，避免与旧部署冲突；
    6. 关闭集群选举与 Debug Console 常驻服务，避免组播串台/端口冲突。

`verify_loaded_config()` 在 configs 导入之后再做一次硬校验：隔离环境的 DB 若
指向真实库，直接拒启（exit 3），不靠人记。
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

DEFAULT_BASE_DIR = Path(__file__).resolve().parent

#: 规范环境名（其余写法都只是别名）
ENVIRONMENTS = ("development", "production", "testing")

#: 别名表。含常见手误（devlopment / devlop），一律归一到规范名。
ALIASES = {
    "development": "development",
    "devlopment": "development",
    "devlop": "development",
    "develop": "development",
    "dev": "development",
    "local": "development",
    "production": "production",
    "prod": "production",
    "prd": "production",
    "live": "production",
    "testing": "testing",
    "test": "testing",
    "ci": "testing",
}

#: 可接受的命令行写法（`-env` 必须单列，argparse 会把它解析成 `-e nv`）
FLAGS = ("-e", "-env", "--environment", "--env")

_PROFILES = {
    "development": {"port": 5002, "isolated": True},
    "testing": {"port": 5099, "isolated": True},
    "production": {"port": None, "isolated": False},
}

#: 最近一次 apply 的结果，供 verify / 启动横幅使用
_ACTIVE: dict | None = None


class EnvironmentError_(ValueError):
    """环境名非法。"""


def resolve(name: str) -> str:
    """把别名归一为规范环境名；非法名抛 ValueError（附可选值）。"""
    key = str(name or "").strip().lower()
    if key in ALIASES:
        return ALIASES[key]
    raise EnvironmentError_(
        f"未知环境 {name!r}；可选：{' / '.join(ENVIRONMENTS)}"
        f"（别名：{', '.join(sorted(ALIASES))}）"
    )


def parse_argv(argv: list[str]) -> tuple[str | None, list[str]]:
    """从 argv 中摘出环境参数，返回 (环境名, 剩余参数)。

    支持 `-e dev` / `-e=dev` / `-env dev` / `-env=dev` / `--environment dev` /
    `--environment=dev`。未知环境名直接 SystemExit(2)，不猜。
    """
    name: str | None = None
    rest: list[str] = []
    i = 0
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            rest.extend(argv[i:])
            break
        hit = None
        for flag in FLAGS:
            if tok == flag:
                if i + 1 >= n:
                    raise SystemExit(f"{flag} 需要参数值，例如 {flag} dev")
                hit = argv[i + 1]
                i += 2
                break
            if tok.startswith(flag + "="):
                hit = tok[len(flag) + 1:]
                i += 1
                break
        if hit is None:
            rest.append(tok)
            i += 1
            continue
        try:
            name = resolve(hit)
        except EnvironmentError_ as e:
            raise SystemExit(str(e)) from None
    return name, rest


def _random_secret() -> str:
    return secrets.token_hex(32)


def _write_config(path: Path, base_dir: Path, canonical: str, prof: dict) -> None:
    """生成隔离环境配置文件（以 config.yaml.example 为模板，缺失则用最小集）。"""
    template = base_dir / "config.yaml.example"
    data: dict = {}
    if template.exists():
        try:
            import yaml

            data = yaml.safe_load(template.read_text(encoding="utf-8")) or {}
        except Exception:
            data = {}
    if not isinstance(data, dict):
        data = {}

    db_path = base_dir / "data" / canonical / "users.db"
    port = prof["port"]

    # 覆盖掉模板里指向真实基础设施的值（模板的 DB_TYPE=postgres / Redis=6379）
    data.update({
        "DB_TYPE": "sqlite",
        "DATABASE_URL": "",
        "DB_PATH": str(db_path),
        "REDIS_URL": "",
        "PORT": port,
        "BIND_HOST": "127.0.0.1",
        "BASEURL": f"http://127.0.0.1:{port}",
        "SSL_ENABLED": False,
        "HSTS_ENABLED": False,
        "CLUSTER_ENABLED": False,
        "DEBUG_CONSOLE_ENABLED": False,
        "IP_ACCESS_MODE": "allow",
        # 每个环境独立的签名密钥：重启后会话仍有效，且与生产互不通用
        "OAUTH_JWT_SECRET": _random_secret(),
        "SESSION_SECRET": _random_secret(),
    })
    if isinstance(data.get("payment"), dict):
        data["payment"]["enabled"] = False

    header = (
        f"# 自动生成：APIProxy {canonical} 环境配置（python -m APIProxy -e {canonical}）\n"
        "# 与 config.yaml 完全隔离：真实上游 Key / SMTP / 支付凭据不会加载。\n"
        "# 需要在本环境接真实上游时，自行在本文件填测试用 Key（别填生产 Key）。\n"
        "# 删除本文件后下次启动会重新生成（届时会话密钥会变）。\n"
    )
    try:
        import yaml

        body = yaml.safe_dump(data, allow_unicode=True, sort_keys=False)
    except Exception:
        import json

        body = json.dumps(data, ensure_ascii=False, indent=2)

    path.write_text(header + body, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def apply(name: str, base_dir: str | os.PathLike | None = None,
          env: dict | None = None) -> dict:
    """应用环境到 `env`（默认 os.environ），返回可展示的摘要。

    `env` 参数是为了可测试：单测传 dict 即可，不污染进程环境。
    """
    global _ACTIVE
    base = Path(base_dir) if base_dir else DEFAULT_BASE_DIR
    target = os.environ if env is None else env
    canonical = resolve(name)
    prof = _PROFILES[canonical]

    target["APIPROXY_ENVIRONMENT"] = canonical

    if not prof["isolated"]:
        # 生产：沿用现有 config.yaml（或 APIPROXY_CONFIG 指定的文件）与真实库，
        # 只做标记，不覆盖任何 DB / Redis / 端口设置。
        summary = {
            "environment": canonical,
            "isolated": False,
            "config": target.get("APIPROXY_CONFIG") or str(base / "config.yaml"),
            "db_type": target.get("DB_TYPE") or "（沿用配置文件）",
            "db_path": target.get("DB_PATH") or str(base / "users.db"),
            "redis": target.get("REDIS_URL") or "（沿用配置文件）",
            "port": target.get("PORT") or "（沿用配置文件）",
            "lock": target.get("APIPROXY_LOCK_FILE") or "（默认）",
        }
        _ACTIVE = summary
        return summary

    env_dir = base / "data" / canonical
    env_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = base / f"config.{canonical}.yaml"
    if not cfg_path.exists():
        _write_config(cfg_path, base, canonical, prof)

    db_path = env_dir / "users.db"
    lock_path = env_dir / ".apiproxy.lock"

    # 无条件覆盖：外部 shell 里遗留的 DB_TYPE=postgres / DATABASE_URL / REDIS_URL
    # 正是最容易把 dev 打到真库的路径，这里不给它机会。
    target["APIPROXY_CONFIG"] = str(cfg_path)
    target["DB_TYPE"] = "sqlite"
    target["DATABASE_URL"] = ""
    target["DB_PATH"] = str(db_path)
    target["REDIS_URL"] = ""
    target["SQLITE_JOURNAL_MODE"] = "delete"
    target["APIPROXY_LOCK_FILE"] = str(lock_path)
    target["PORT"] = str(prof["port"])

    summary = {
        "environment": canonical,
        "isolated": True,
        "config": str(cfg_path),
        "db_type": "sqlite",
        "db_path": str(db_path),
        "redis": "关闭（回退本地实现）",
        "port": str(prof["port"]),
        "lock": str(lock_path),
    }
    _ACTIVE = summary
    return summary


def setup_from_argv(argv: list[str] | None = None,
                    base_dir: str | os.PathLike | None = None) -> dict | None:
    """供 __main__.py 顶部调用：解析 `-e` 并应用，同时把该参数从 sys.argv 摘掉。"""
    args = list(sys.argv[1:] if argv is None else argv)
    name, rest = parse_argv(args)
    if name is None:
        return None
    try:
        summary = apply(name, base_dir=base_dir)
    except EnvironmentError_ as e:  # 理论上 parse_argv 已拦，兜底
        raise SystemExit(str(e)) from None
    if argv is None:
        sys.argv = [sys.argv[0], *rest]
    return summary


def active() -> dict | None:
    return _ACTIVE


def verify_loaded_config(base_dir: str | os.PathLike | None = None) -> None:
    """configs 导入后做硬校验：隔离环境的 DB 不许指向真实库，否则拒启。"""
    if not _ACTIVE or not _ACTIVE.get("isolated"):
        return
    base = Path(base_dir) if base_dir else DEFAULT_BASE_DIR
    from . import configs

    def _norm(p) -> str:
        try:
            return os.path.normcase(str(Path(str(p)).resolve()))
        except Exception:
            return os.path.normcase(str(p))

    real_db = _norm(base / "users.db")
    got_db = _norm(configs.DB_PATH)
    problems = []
    if configs.DB_TYPE not in ("sqlite",):
        problems.append(f"DB_TYPE={configs.DB_TYPE}（隔离环境只允许 sqlite）")
    if got_db == real_db:
        problems.append(f"DB_PATH 指向真实库 {configs.DB_PATH}")
    if configs.DATABASE_URL:
        problems.append("DATABASE_URL 非空（隔离环境必须为空）")
    if configs.REDIS_URL:
        problems.append(f"REDIS_URL={configs.REDIS_URL}（隔离环境必须为空）")
    if problems:
        raise SystemExit(
            "环境隔离校验失败，已拒绝启动（防止误写真实数据）：\n  - "
            + "\n  - ".join(problems)
            + "\n请检查是否在 shell 里 export 了 DB_TYPE / DATABASE_URL / REDIS_URL。"
        )


def banner(summary: dict | None) -> str:
    """生成启动横幅（多行文本）。"""
    if not summary:
        return "运行环境: 未指定（默认配置，可能指向真实数据；用 -e dev 隔离）"
    lines = [
        f"运行环境: {summary['environment']}"
        + ("" if summary.get("isolated") else "（真实数据）"),
        f"  配置    : {summary['config']}",
        f"  数据库  : {summary['db_type']}  {summary['db_path']}",
        f"  Redis   : {summary['redis']}",
        f"  端口    : {summary['port']}",
        f"  实例锁  : {summary['lock']}",
    ]
    return "\n".join(lines)
