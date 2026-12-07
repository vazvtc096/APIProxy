# -*- coding: utf-8 -*-
"""登录回跳地址的安全处理（开放重定向防护 + 挂载点前缀剥离）。"""

import pytest

from APIProxy import web_urls


@pytest.mark.parametrize('raw', [
    'https://evil.example/phish',
    'http://evil.example',
    '//evil.example/phish',
    '/\\evil.example',
    '/\\\\evil.example',
    'javascript:alert(1)',
    'data:text/html,<script>1</script>',
    'evil.example/path',
    '',
    '/dashboard\nX-Injected: 1',
    '/dash board',
    '/' + 'a' * 3000,
    None,
    123,
])
def test_rejects_unsafe_next(raw):
    assert web_urls.safe_next(raw, '') == ''


@pytest.mark.parametrize('raw,expected', [
    ('/dashboard', '/dashboard'),
    ('/plans', '/plans'),
    ('/oauth/authorize?client_id=default&state=x', '/oauth/authorize?client_id=default&state=x'),
    ('  /settings  ', '/settings'),
])
def test_accepts_site_relative(raw, expected):
    assert web_urls.safe_next(raw) == expected


def test_default_when_invalid():
    assert web_urls.safe_next('https://evil.example', '/dashboard') == '/dashboard'


def test_strip_mount_prefix(monkeypatch):
    """客户端可能把带挂载前缀的地址塞进 next；内部路由只认根路径。"""
    from APIProxy import configs
    monkeypatch.setattr(configs, 'MOUNT_PATH', '/apiproxy', raising=False)
    assert web_urls._strip_mount('/apiproxy/dashboard') == '/dashboard'
    assert web_urls._strip_mount('/apiproxy') == '/'
    assert web_urls._strip_mount('/dashboard') == '/dashboard'
    # 只有完整段匹配才剥，/apiproxyx 不能被误剥
    assert web_urls._strip_mount('/apiproxyx/dashboard') == '/apiproxyx/dashboard'


def test_safe_next_strips_mount(monkeypatch):
    from APIProxy import configs
    monkeypatch.setattr(configs, 'MOUNT_PATH', '/apiproxy', raising=False)
    assert web_urls.safe_next('/apiproxy/settings') == '/settings'
