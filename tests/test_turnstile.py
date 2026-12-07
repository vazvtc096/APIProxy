# -*- coding: utf-8 -*-
"""Cloudflare Turnstile 服务端校验：启用判定、token 缺失、fail-open/closed。"""

import pytest

from APIProxy import configs, turnstile


class _FakeResp:
    def __init__(self, payload, raise_exc=None):
        self._payload = payload
        self._raise = raise_exc

    def raise_for_status(self):
        if self._raise:
            raise self._raise

    def json(self):
        return self._payload


class _FakeClient:
    def __init__(self, resp=None, exc=None):
        self._resp = resp
        self._exc = exc
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, data=None, **kw):
        self.calls.append((url, data))
        if self._exc:
            raise self._exc
        return self._resp


def _set_cfg(monkeypatch, **kw):
    for k, v in kw.items():
        monkeypatch.setattr(configs, k, v, raising=False)


def test_disabled_without_secret(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='', TURNSTILE_ENABLED=False)
    assert turnstile.is_enabled() is False


def test_enabled_with_secret(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='s3cret', TURNSTILE_ENABLED=True)
    assert turnstile.is_enabled() is True


def test_explicit_disable_wins(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='s3cret', TURNSTILE_ENABLED=False)
    assert turnstile.is_enabled() is False


@pytest.mark.asyncio
async def test_disabled_pass_through(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='', TURNSTILE_ENABLED=False)
    ok, err = await turnstile.verify('', '1.2.3.4')
    assert ok is True and err == ''


@pytest.mark.asyncio
async def test_missing_token_rejected(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='s3cret', TURNSTILE_ENABLED=True)
    ok, err = await turnstile.verify('   ', '1.2.3.4')
    assert ok is False and err == 'missing_token'


@pytest.mark.asyncio
async def test_success(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='s3cret', TURNSTILE_ENABLED=True,
             TURNSTILE_VERIFY_URL='https://verify.test/siteverify')
    fake = _FakeClient(_FakeResp({'success': True}))
    monkeypatch.setattr(turnstile.httpx, 'AsyncClient', lambda **kw: fake)
    ok, err = await turnstile.verify('tok', '1.2.3.4')
    assert ok is True and err == ''
    assert fake.calls and fake.calls[0][1]['response'] == 'tok'
    assert fake.calls[0][1]['remoteip'] == '1.2.3.4'


@pytest.mark.asyncio
async def test_rejected_token(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='s3cret', TURNSTILE_ENABLED=True)
    fake = _FakeClient(_FakeResp({'success': False, 'error-codes': ['invalid-input-response']}))
    monkeypatch.setattr(turnstile.httpx, 'AsyncClient', lambda **kw: fake)
    ok, err = await turnstile.verify('tok', '')
    assert ok is False and err == 'verify_failed'


@pytest.mark.asyncio
async def test_unreachable_fail_closed(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='s3cret', TURNSTILE_ENABLED=True,
             TURNSTILE_FAIL_OPEN=False)
    fake = _FakeClient(exc=RuntimeError('network down'))
    monkeypatch.setattr(turnstile.httpx, 'AsyncClient', lambda **kw: fake)
    ok, err = await turnstile.verify('tok', '')
    assert ok is False and err == 'verify_unreachable'


@pytest.mark.asyncio
async def test_unreachable_fail_open(monkeypatch):
    _set_cfg(monkeypatch, TURNSTILE_SECRET_KEY='s3cret', TURNSTILE_ENABLED=True)
    monkeypatch.setattr(turnstile, 'FAIL_OPEN', True)
    fake = _FakeClient(exc=RuntimeError('network down'))
    monkeypatch.setattr(turnstile.httpx, 'AsyncClient', lambda **kw: fake)
    ok, err = await turnstile.verify('tok', '')
    assert ok is True and err == ''
    monkeypatch.setattr(turnstile, 'FAIL_OPEN', False)
