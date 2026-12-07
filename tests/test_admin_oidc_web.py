"""外部登录（OIDC）提供方管理页：/admin/oidc + CRUD 接口。

接口早就存在，缺的是浏览器入口；这里同时守住「client_secret 绝不回显」。
"""
import os
import uuid

import pytest
from conftest import CSRF_TOKEN

# 仓库根（= APIProxy 包目录）。**不要**写死本地绝对路径：CI 在 Linux runner 上
# 没有 E:/Code，硬编码会让整个测试文件在 CI 永远失败。
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _payload():
    return {
        'name': 'oidc_test_' + uuid.uuid4().hex[:8],
        'display_name': '测试登录',
        'issuer': 'https://issuer.example.com',
        'authorization_endpoint': 'https://issuer.example.com/auth',
        'token_endpoint': 'https://issuer.example.com/token',
        'userinfo_endpoint': 'https://issuer.example.com/userinfo',
        'client_id': 'test-client',
        'client_secret': 'a-real-secret-value',
        'enabled': True,
        'auto_create': False,
        'button_order': 3,
    }


@pytest.mark.asyncio
async def test_admin_oidc_page_renders(admin_client):
    resp = await admin_client.get('/admin/oidc')
    assert resp.status_code == 200, await resp.get_data(as_text=True)
    html = await resp.get_data(as_text=True)
    assert '外部登录（OIDC）' in html
    assert '/api/admin/oidc/providers' in html
    assert 'class="sidebar"' in html            # 统一侧边栏
    assert 'id="modal"' in html


@pytest.mark.asyncio
async def test_oidc_page_requires_admin(client):
    resp = await client.get('/admin/oidc')
    assert resp.status_code in (302, 303)


@pytest.mark.asyncio
async def test_sidebar_links_to_oidc_page(client):
    """侧边栏把入口挂在了管理区。"""
    src = open(os.path.join(_ROOT, 'templates', '_sidebar.html'), encoding='utf-8').read()
    assert 'href="/admin/oidc"' in src
    assert "active_page == 'oidc'" in src


@pytest.mark.asyncio
async def test_provider_crud_and_secret_is_never_returned(admin_client):
    hdr = {'X-CSRF-Token': CSRF_TOKEN}
    payload = _payload()
    pid = None
    try:
        created = await admin_client.post('/api/admin/oidc/providers',
                                          json=payload, headers=hdr)
        assert created.status_code == 201, await created.get_data(as_text=True)
        body = await created.get_json()
        pid = body['provider']['id']
        assert 'client_secret' not in body['provider']

        listed = await (await admin_client.get('/api/admin/oidc/providers')).get_json()
        row = next(p for p in listed['providers'] if p['id'] == pid)
        assert 'client_secret' not in row
        assert row['has_client_secret'] is True
        assert row['client_id'] == 'test-client'

        updated = await admin_client.put(
            '/api/admin/oidc/providers/' + pid,
            json={'display_name': '改名后', 'enabled': False}, headers=hdr)
        assert updated.status_code == 200, await updated.get_data(as_text=True)
        assert (await updated.get_json())['provider']['display_name'] == '改名后'
    finally:
        if pid:
            await admin_client.delete('/api/admin/oidc/providers/' + pid, headers=hdr)


@pytest.mark.asyncio
async def test_create_requires_name(admin_client):
    resp = await admin_client.post('/api/admin/oidc/providers',
                                   json={'display_name': '缺标识'},
                                   headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 400
