# -*- coding: utf-8 -*-
"""对话页发送时的平台身份提示词注入（compose_system_prompt）。"""
from APIProxy.routes.playground import compose_system_prompt


ENV = "你正在 APIProxy 的对话调试台中提供帮助。"

# env_prompt 显式传入，避免测试依赖 config.yaml 的实际取值
def test_env_prompt_prepended_before_custom():
    out = compose_system_prompt("你是船长。", env_prompt=ENV)
    assert out.index(ENV) < out.index("你是船长。")
    assert "你是船长。" in out


def test_env_prompt_only_when_no_custom():
    assert compose_system_prompt("", env_prompt=ENV) == ENV


def test_custom_only_when_env_disabled():
    assert compose_system_prompt("你是船长。", env_prompt="") == "你是船长。"


def test_both_empty_returns_empty():
    assert compose_system_prompt("", env_prompt="") == ""


def test_file_context_appended():
    out = compose_system_prompt("人设", "附件正文", env_prompt=ENV)
    assert "以下是用户随消息提供的附件内容：" in out
    assert out.index("人设") < out.index("附件正文")


def test_file_context_without_prompts():
    out = compose_system_prompt("", "附件正文", env_prompt="")
    assert "附件正文" in out


def test_file_context_truncated():
    out = compose_system_prompt("", "A" * 70000, env_prompt="")
    assert len(out) < 61000


def test_none_inputs():
    assert compose_system_prompt(None, None, env_prompt="") == ""


def test_env_prompt_none_reads_config_default():
    # None = 未指定，读 configs.PLAYGROUND.env_prompt 的默认值
    out = compose_system_prompt("", env_prompt=None)
    assert "APIProxy" in out
