"""多域访问：域名匹配、SNI 证书、跨域签名隔离与域名级配置。"""
import os

import pytest

from APIProxy import configs, domains


SAMPLE = {
    'default': 'a.test',
    'strict': False,
    'sites': [
        {
            'host': 'a.test',
            'aliases': ['www.a.test'],
            'cert': 'certs/server.crt',
            'key': 'certs/server.key',
            'issuer': 'https://a.test',
            'jwt_secret': 'secret-a-32-bytes-minimum-length',
            'callback_base': 'https://a.test',
            'site_name': 'Alpha',
            'webauthn': {
                'rp_id': 'a.test',
                'origins': ['https://a.test'],
            },
            'hsts': {'enabled': False, 'max_age': 1234},
        },
        {
            'host': 'b.test',
            'cert': 'certs/debug_console_cert.pem',
            'key': 'certs/debug_console_key.pem',
            'issuer': 'https://b.test',
            'jwt_secret': 'secret-b-32-bytes-minimum-length',
            'callback_base': 'https://b.test/pay',
            'hsts': {'enabled': True, 'max_age': 31536000},
        },
        {
            'host': '*.wild.test',
            'cert': 'certs/server.crt',
            'key': 'certs/server.key',
        },
    ],
}


@pytest.fixture
def multi_domain():
    previous = configs._RAW.get('domains')
    configs._RAW['domains'] = SAMPLE
    domains.reload()
    yield
    if previous is None:
        configs._RAW.pop('domains', None)
    else:
        configs._RAW['domains'] = previous
    domains.reload()


@pytest.fixture
def single_domain():
    previous = configs._RAW.get('domains')
    configs._RAW.pop('domains', None)
    domains.reload()
    yield
    if previous is not None:
        configs._RAW['domains'] = previous
    domains.reload()


def test_zero_config_preserves_legacy_behavior(single_domain):
    assert [d['host'] for d in domains.status()] == ['*']
    d = domains.match('anything.example.com')
    assert d is not None and d.host == '*'
    cert, key = domains.cert_for_sni('anything.example.com')
    assert cert.endswith(os.path.join('certs', 'server.crt'))
    assert key.endswith(os.path.join('certs', 'server.key'))
    assert domains.signing_secret() == configs.OAUTH_JWT_SECRET


def test_host_matching_alias_wildcard_and_case(multi_domain):
    assert domains.match('A.TEST:443').host == 'a.test'
    assert domains.match('www.a.test').host == 'a.test'
    assert domains.match('deep.wild.test').host == '*.wild.test'
    assert domains.match('wild.test') is None       # 通配不匹配根域
    assert domains.match('evil.test') is None


def test_strict_mode_rejects_unregistered(multi_domain):
    configs._RAW['domains']['strict'] = True
    domains.reload()
    assert domains.STRICT is True
    assert domains.match('evil.test') is None


def test_status_never_exposes_signing_secret(multi_domain):
    blob = str(domains.status())
    assert 'secret-a-32' not in blob
    assert 'secret-b-32' not in blob
    a = next(d for d in domains.status() if d['host'] == 'a.test')
    assert a['jwt_secret_set'] is True


def test_sni_selects_separate_ssl_contexts(multi_domain):
    from APIProxy import tls_front
    before = dict(tls_front._ctx_cache)
    try:
        a = tls_front._context_for_sni('a.test')
        b = tls_front._context_for_sni('b.test')
        fallback = tls_front._context_for_sni('unknown.test')
        assert a is not b
        assert a is fallback
        assert tls_front._context_for_sni('deep.wild.test') is a
    finally:
        tls_front._ctx_cache.clear()
        tls_front._ctx_cache.update(before)


def test_tls_front_strips_client_domain_headers():
    from APIProxy import tls_front
    head = (b'GET / HTTP/1.1\r\nHost: a.test\r\n'
            b'X-Forwarded-Host: evil.test\r\nX-APX-SNI: evil.test\r\n\r\n')
    out = tls_front._rewrite_request_head(head, 'ja3', 'hash', '1.2.3.4', 'a.test')
    low = out.lower()
    assert b'evil.test' not in low
    assert b'x-forwarded-host: a.test' in low
    assert b'x-apx-sni: a.test' in low


def test_domain_context_in_request(app, multi_domain, monkeypatch):
    # 测试客户端的 remote_addr 为空；真实部署里回环 / CF IP 才可信
    monkeypatch.setattr(domains, '_trusted_remote', lambda remote: True)
    async def probe(host, forwarded=None):
        headers = {'Host': host}
        if forwarded:
            headers['X-Forwarded-Host'] = forwarded
        async with app.test_request_context('/', headers=headers):
            d, ok = domains.resolve_request()
            return d.host, ok, domains.request_host()

    import asyncio
    assert asyncio.run(probe('a.test'))[0] == 'a.test'
    # 注册过的 Host 优先，不被客户端自带的 XFH 覆盖
    assert asyncio.run(probe('a.test', 'b.test'))[2] == 'a.test'
    # 未注册 Host（隧道回源常见）才采信可信代理声明
    assert asyncio.run(probe('internal:5000', 'b.test'))[2] == 'b.test'


def test_oauth_tokens_are_domain_scoped(app, multi_domain, monkeypatch):
    from APIProxy import oauth, webauthn

    async def probe():
        async with app.test_request_context('/', headers={'Host': 'a.test'}):
            domains.resolve_request()
            assert webauthn.rp_id() == 'a.test'
            assert webauthn.allowed_origins() == ['https://a.test']
            token_a, _, _ = oauth.sign_access_token('cli', 'u1', 'bob', 'openid')
            assert oauth.decode_access_token(token_a)['iss'] == 'https://a.test'
        async with app.test_request_context('/', headers={'Host': 'b.test'}):
            domains.resolve_request()
            assert oauth.decode_access_token(token_a) is None    # 密钥不同
            token_b, _, _ = oauth.sign_access_token('cli', 'u1', 'bob', 'openid')
            assert oauth.decode_access_token(token_b)['iss'] == 'https://b.test'

    import asyncio
    asyncio.run(probe())


def test_shared_secret_still_isolated_by_issuer(app, multi_domain, monkeypatch):
    """两域共用密钥时，issuer 是最后一道跨域隔离。"""
    from APIProxy import oauth

    configs._RAW['domains'] = {'sites': [
        {'host': 'a.test', 'issuer': 'https://a.test', 'jwt_secret': 'shared-key'},
        {'host': 'b.test', 'issuer': 'https://b.test', 'jwt_secret': 'shared-key'},
    ]}
    domains.reload()

    async def probe():
        async with app.test_request_context('/', headers={'Host': 'a.test'}):
            domains.resolve_request()
            token, _, _ = oauth.sign_access_token('cli', 'u1', 'bob', 'openid')
        async with app.test_request_context('/', headers={'Host': 'b.test'}):
            domains.resolve_request()
            assert oauth.decode_access_token(token) is None

    import asyncio
    asyncio.run(probe())


def test_payment_callback_uses_current_domain(app, multi_domain):
    from APIProxy.payments.epay import EpayProvider

    async def probe():
        provider = EpayProvider(name='epay', config={})
        async with app.test_request_context('/', headers={'Host': 'a.test'}):
            domains.resolve_request()
            assert provider.notify_url() == 'https://a.test/api/recharge/callback/epay'
        async with app.test_request_context('/', headers={'Host': 'b.test'}):
            domains.resolve_request()
            assert provider.notify_url() == 'https://b.test/pay/api/recharge/callback/epay'

    import asyncio
    asyncio.run(probe())


def test_hsts_domain_override(app, multi_domain):
    async def probe():
        c = app.test_client()
        async with app.test_app() as ta:
            c = ta.test_client()
            r = await c.get('/health', headers={'Host': 'a.test'})
            assert r.headers.get('Strict-Transport-Security') is None  # 域配置 enabled=false
            r = await c.get('/health', headers={'Host': 'b.test'})
            sts = r.headers.get('Strict-Transport-Security') or ''
            assert 'max-age=31536000' in sts

    import asyncio
    asyncio.run(probe())


def test_domains_reload_picks_up_config_change(multi_domain):
    configs._RAW['domains']['sites'][1]['callback_base'] = 'https://b2.test'
    domains.reload()
    assert domains.match('b.test').callback_base == 'https://b2.test'
