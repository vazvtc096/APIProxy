# -*- coding: utf-8 -*-
"""运行环境切换（environments.py）的回归测试。

重点不是"函数能跑"，而是"隔离环境真的碰不到真实数据"：
  1. 别名归一（含 devlopment / devlop 这类手误写法）
  2. 命令行摘参：-e / -env / --environment，四种写法都要能认出，剩余参数不能丢
  3. apply 后 DB 必为 sqlite 且落在 data/<env>/，Redis 清空，端口、锁文件独立
  4. 生成的 config.<env>.yaml 不含 postgres 连接串
  5. verify_loaded_config 在 DB 指向真实库时拒启（这是最后一道闸）
  6. prod 不覆盖任何 DB / 端口设置（否则会把生产改瘸）

从 E:/Code 运行：
    PYTHONPATH='E:/Code' python -m pytest APIProxy/tests/test_environments.py -q
"""
import os

import pytest

from APIProxy import environments as envmod


# ---------- 别名归一 ----------

@pytest.mark.parametrize("raw,expected", [
    ("development", "development"),
    ("devlopment", "development"),   # 常见拼写错误
    ("devlop", "development"),
    ("dev", "development"),
    ("DEV", "development"),
    ("  dev  ", "development"),
    ("local", "development"),
    ("production", "production"),
    ("prod", "production"),
    ("live", "production"),
    ("testing", "testing"),
    ("ci", "testing"),
])
def test_resolve_aliases(raw, expected):
    assert envmod.resolve(raw) == expected


def test_resolve_rejects_unknown():
    with pytest.raises(ValueError) as ei:
        envmod.resolve("staging")
    msg = str(ei.value)
    assert "development" in msg and "production" in msg


# ---------- 命令行摘参 ----------

@pytest.mark.parametrize("argv", [
    ["-e", "dev"],
    ["-e=dev"],
    ["-env", "dev"],
    ["-env=dev"],
    ["--environment", "dev"],
    ["--environment=dev"],
    ["--env", "dev"],
])
def test_parse_argv_all_forms(argv):
    name, rest = envmod.parse_argv(argv)
    assert name == "development"
    assert rest == []


def test_parse_argv_keeps_other_args():
    name, rest = envmod.parse_argv(["-e", "dev", "--port", "6000", "--debug"])
    assert name == "development"
    assert rest == ["--port", "6000", "--debug"]


def test_parse_argv_without_env_flag():
    name, rest = envmod.parse_argv(["--port", "6000"])
    assert name is None
    assert rest == ["--port", "6000"]


def test_parse_argv_respects_double_dash():
    name, rest = envmod.parse_argv(["--", "-e", "dev"])
    assert name is None
    assert rest == ["--", "-e", "dev"]


def test_parse_argv_missing_value():
    with pytest.raises(SystemExit):
        envmod.parse_argv(["-e"])


def test_parse_argv_unknown_env():
    with pytest.raises(SystemExit):
        envmod.parse_argv(["-e", "staging"])


# ---------- apply：隔离效果 ----------

def test_apply_development_isolates(tmp_path):
    env = {}
    s = envmod.apply("dev", base_dir=tmp_path, env=env)

    assert s["environment"] == "development"
    assert s["isolated"] is True
    assert env["DB_TYPE"] == "sqlite"
    assert env["DATABASE_URL"] == ""
    assert env["REDIS_URL"] == ""
    assert env["PORT"] == "5002"
    assert env["APIPROXY_ENVIRONMENT"] == "development"
    # DB 必须落在 data/development 下，且不是仓库根的 users.db
    db = os.path.normcase(os.path.abspath(env["DB_PATH"]))
    assert db.startswith(os.path.normcase(os.path.abspath(str(tmp_path))))
    assert os.path.basename(db) == "users.db"
    assert "development" in db
    # 锁文件独立，否则与生产实例互锁直接 exit 2
    assert env["APIPROXY_LOCK_FILE"] != ""
    assert "development" in os.path.normcase(env["APIPROXY_LOCK_FILE"])
    # 配置文件已生成
    assert os.path.isfile(env["APIPROXY_CONFIG"])


def test_apply_overrides_hostile_env(tmp_path):
    """shell 里遗留的 postgres 配置必须被压掉（最容易打到真库的路径）。"""
    env = {
        "DB_TYPE": "postgres",
        "DATABASE_URL": "postgresql://u:p@127.0.0.1:5432/apiproxy",
        "REDIS_URL": "redis://127.0.0.1:6379/0",
        "PORT": "5000",
    }
    envmod.apply("dev", base_dir=tmp_path, env=env)
    assert env["DB_TYPE"] == "sqlite"
    assert env["DATABASE_URL"] == ""
    assert env["REDIS_URL"] == ""
    assert env["PORT"] == "5002"


def test_generated_config_is_sqlite(tmp_path):
    env = {}
    envmod.apply("dev", base_dir=tmp_path, env=env)
    text = open(env["APIPROXY_CONFIG"], encoding="utf-8").read()
    assert "DB_TYPE: sqlite" in text
    assert "127.0.0.1:6379" not in text          # 模板里的真实 Redis 地址必须被清掉
    assert "postgresql://" not in text           # 模板里的 postgres 连接串必须被清掉
    assert "OAUTH_JWT_SECRET:" in text


def test_apply_production_does_not_touch_db(tmp_path):
    env = {
        "DB_TYPE": "postgres",
        "DATABASE_URL": "postgresql://u:p@127.0.0.1:5432/apiproxy",
        "PORT": "5000",
    }
    s = envmod.apply("prod", base_dir=tmp_path, env=env)
    assert s["isolated"] is False
    assert env["DB_TYPE"] == "postgres"
    assert env["PORT"] == "5000"
    assert "APIPROXY_CONFIG" not in env          # 不强行改配置来源
    assert not (tmp_path / "config.production.yaml").exists()


# ---------- verify_loaded_config：最后一道闸 ----------

def test_verify_rejects_real_db(tmp_path, monkeypatch):
    from APIProxy import configs

    env = {}
    envmod.apply("dev", base_dir=tmp_path, env=env)
    monkeypatch.setattr(configs, "DB_TYPE", "sqlite")
    monkeypatch.setattr(configs, "DB_PATH", str(tmp_path / "users.db"))
    monkeypatch.setattr(configs, "DATABASE_URL", "")
    monkeypatch.setattr(configs, "REDIS_URL", "")
    with pytest.raises(SystemExit) as ei:
        envmod.verify_loaded_config(base_dir=tmp_path)
    assert "真实库" in str(ei.value)


def test_verify_rejects_postgres(tmp_path, monkeypatch):
    from APIProxy import configs

    env = {}
    envmod.apply("dev", base_dir=tmp_path, env=env)
    monkeypatch.setattr(configs, "DB_TYPE", "postgres")
    monkeypatch.setattr(configs, "DB_PATH", str(tmp_path / "data" / "development" / "users.db"))
    monkeypatch.setattr(configs, "DATABASE_URL", "")
    monkeypatch.setattr(configs, "REDIS_URL", "")
    with pytest.raises(SystemExit):
        envmod.verify_loaded_config(base_dir=tmp_path)


def test_verify_passes_when_isolated(tmp_path, monkeypatch):
    from APIProxy import configs

    env = {}
    envmod.apply("dev", base_dir=tmp_path, env=env)
    monkeypatch.setattr(configs, "DB_TYPE", "sqlite")
    monkeypatch.setattr(configs, "DB_PATH", env["DB_PATH"])
    monkeypatch.setattr(configs, "DATABASE_URL", "")
    monkeypatch.setattr(configs, "REDIS_URL", "")
    envmod.verify_loaded_config(base_dir=tmp_path)  # 不抛即通过


def test_verify_noop_without_env(tmp_path, monkeypatch):
    """没指定 -e 时不干预（保持历史行为）。"""
    monkeypatch.setattr(envmod, "_ACTIVE", None)
    envmod.verify_loaded_config(base_dir=tmp_path)


# ---------- 横幅 ----------

def test_banner_mentions_isolation(tmp_path):
    s = envmod.apply("dev", base_dir=tmp_path, env={})
    text = envmod.banner(s)
    assert "development" in text
    assert "sqlite" in text
    assert "5002" in text


def test_banner_when_no_env():
    assert "-e dev" in envmod.banner(None)
