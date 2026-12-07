# -*- coding: utf-8 -*-
"""SMTP 配置识别：.env 裸键映射 + 本机/内网免认证中继。

背景（真实 bug）：用户在 .env 里写 `SMTP_SERVER=127.0.0.1` / `SMTP_PORT=25`，
但 configs 里 SMTP_* 走 `_get()` → 只读 `_RAW`（配置文件 + APIPROXY_* 环境变量），
裸键进了 os.environ 却从未被合并 → 界面一直显示「SMTP 未配置」。
同时旧判定要求「用户名 + 密码都非空」，本机 postfix 这类免认证中继必然被判未配置。
"""

import pytest

from APIProxy import configs


def test_local_relay_hosts():
    for host in ('127.0.0.1', 'localhost', '::1', '[::1]', '10.0.0.5',
                 '192.168.1.10', '172.16.3.4', '172.31.255.1'):
        assert configs._is_local_relay_host(host) is True, host
    for host in ('smtp.163.com', '8.8.8.8', '172.32.0.1', ''):
        assert configs._is_local_relay_host(host) is False, host


def test_configured_for_local_relay_without_credentials(monkeypatch):
    monkeypatch.setattr(configs, 'SMTP_SETTINGS', {
        'server': '127.0.0.1', 'port': 25, 'user': '', 'pass': '',
        'from': 'APIProxy', 'auth': 'auto',
    }, raising=False)
    assert configs.smtp_configured() is True
    assert configs.smtp_requires_auth() is False


def test_not_configured_for_public_relay_without_credentials(monkeypatch):
    monkeypatch.setattr(configs, 'SMTP_SETTINGS', {
        'server': 'smtp.163.com', 'port': 25, 'user': '', 'pass': '',
        'from': 'APIProxy', 'auth': 'auto',
    }, raising=False)
    assert configs.smtp_configured() is False


def test_auth_required_when_credentials_present(monkeypatch):
    monkeypatch.setattr(configs, 'SMTP_SETTINGS', {
        'server': 'smtp.163.com', 'port': 465, 'user': 'u@163.com', 'pass': 'p',
        'from': 'APIProxy', 'auth': 'auto',
    }, raising=False)
    assert configs.smtp_configured() is True
    assert configs.smtp_requires_auth() is True


def test_explicit_never_disables_auth(monkeypatch):
    monkeypatch.setattr(configs, 'SMTP_SETTINGS', {
        'server': '127.0.0.1', 'port': 25, 'user': '', 'pass': '',
        'from': 'APIProxy', 'auth': 'never',
    }, raising=False)
    assert configs.smtp_configured() is True
    assert configs.smtp_requires_auth() is False


def test_dotenv_bare_key_maps_to_prefixed_env(monkeypatch, tmp_path):
    """核心回归：.env 里的裸键必须同步注入 APIPROXY_<KEY>，_get 才读得到。"""
    (tmp_path / '.env').write_text(
        'SMTP_SERVER=127.0.0.1\nSMTP_PORT=25\nTURNSTILE_SITE_KEY=sitesite\n',
        encoding='utf-8')
    monkeypatch.setattr(configs, 'BASE_DIR', tmp_path, raising=False)
    monkeypatch.delenv('SMTP_SERVER', raising=False)
    monkeypatch.delenv('APIPROXY_SMTP_SERVER', raising=False)
    monkeypatch.delenv('APIPROXY_SMTP_PORT', raising=False)
    monkeypatch.delenv('APIPROXY_TURNSTILE_SITE_KEY', raising=False)

    configs._load_dotenv()

    import os
    assert os.environ.get('SMTP_SERVER') == '127.0.0.1'
    assert os.environ.get('APIPROXY_SMTP_SERVER') == '127.0.0.1'
    assert os.environ.get('APIPROXY_SMTP_PORT') == '25'
    assert os.environ.get('APIPROXY_TURNSTILE_SITE_KEY') == 'sitesite'
