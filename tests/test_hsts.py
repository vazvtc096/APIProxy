# -*- coding: utf-8 -*-
"""HSTS 下发条件。

历史缺陷：只在 `SSL_ENABLED=true`（或显式 HSTS_ENABLED）时下发。而本项目生产是
Cloudflare 隧道 → 回源 HTTP，源站 `SSL_ENABLED=false`，于是公网明明走 HTTPS
却从不发 STS 头，等于放弃防降级/防劫持。

现在额外接受「可信代理声明了 https」，但**不信任任意客户端的** X-Forwarded-Proto。
"""

import pytest

from APIProxy.middleware import security_middleware as sm


@pytest.mark.asyncio
async def test_hsts_forced_on(client, monkeypatch):
    monkeypatch.setattr(sm, 'HSTS_ENABLED', True)
    r = await client.get('/health')
    assert 'Strict-Transport-Security' in r.headers
    assert 'max-age=' in r.headers['Strict-Transport-Security']


@pytest.mark.asyncio
async def test_hsts_forced_off(client, monkeypatch):
    monkeypatch.setattr(sm, 'HSTS_ENABLED', False)
    r = await client.get('/health')
    assert 'Strict-Transport-Security' not in r.headers


@pytest.mark.asyncio
async def test_hsts_sent_when_trusted_proxy_reports_https(client, monkeypatch):
    """Cloudflare 隧道场景：源站无 TLS，但代理声明 https → 必须下发。"""
    from APIProxy import cloudflare
    monkeypatch.setattr(sm, 'HSTS_ENABLED', None)
    monkeypatch.setattr(sm, 'SSL_ENABLED', False)
    monkeypatch.setattr(cloudflare, 'is_cloudflare_request', lambda: True)
    monkeypatch.setattr(cloudflare, 'is_loopback_client', lambda: False)

    r = await client.get('/health', headers={'X-Forwarded-Proto': 'https'})
    assert 'Strict-Transport-Security' in r.headers


@pytest.mark.asyncio
async def test_hsts_not_sent_for_untrusted_forwarded_proto(client, monkeypatch):
    """不可信来源伪造 X-Forwarded-Proto 不得影响安全策略。"""
    from APIProxy import cloudflare
    monkeypatch.setattr(sm, 'HSTS_ENABLED', None)
    monkeypatch.setattr(sm, 'SSL_ENABLED', False)
    monkeypatch.setattr(cloudflare, 'is_cloudflare_request', lambda: False)
    monkeypatch.setattr(cloudflare, 'is_loopback_client', lambda: False)

    r = await client.get('/health', headers={'X-Forwarded-Proto': 'https'})
    assert 'Strict-Transport-Security' not in r.headers


@pytest.mark.asyncio
async def test_hsts_absent_on_plain_http(client, monkeypatch):
    from APIProxy import cloudflare
    monkeypatch.setattr(sm, 'HSTS_ENABLED', None)
    monkeypatch.setattr(sm, 'SSL_ENABLED', False)
    monkeypatch.setattr(cloudflare, 'is_cloudflare_request', lambda: False)
    monkeypatch.setattr(cloudflare, 'is_loopback_client', lambda: False)

    r = await client.get('/health')
    assert 'Strict-Transport-Security' not in r.headers
