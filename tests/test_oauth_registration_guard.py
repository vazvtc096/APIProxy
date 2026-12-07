"""匿名注册通道已封死：必须登录 + 默认关闭 + 单用户数量上限。

回归背景：/oauth/register 原先完全匿名且默认开放，只靠 60s/3 的 IP 限流，
多 IP 即可无限往 oauth_clients 写行。
"""
import pytest
from conftest import ADMIN_USER, CSRF_TOKEN

from APIProxy import configs, oauth
from APIProxy.core import async_db_query

REDIRECT = "https://example.com/cb"
META = {'client_name': 'guard-test', 'redirect_uris': [REDIRECT], 'scopes': 'api'}


@pytest.mark.asyncio
async def test_anonymous_register_always_401(client, monkeypatch):
    """即使开关被打开，未登录也必须 401。"""
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'registration_open', True)
    resp = await client.post('/oauth/register', json=META)
    assert resp.status_code == 401
    assert (await resp.get_json())['error'] == 'unauthorized'


@pytest.mark.asyncio
async def test_logged_in_but_switch_off(admin_client, monkeypatch):
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'registration_open', False)
    resp = await admin_client.post('/oauth/register', json=META,
                                   headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_logged_in_and_enabled_binds_owner(admin_client, monkeypatch):
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'registration_open', True)
    resp = await admin_client.post('/oauth/register', json=META,
                                   headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 201, await resp.get_data(as_text=True)
    cid = (await resp.get_json())['client_id']
    try:
        rows = await async_db_query(
            "SELECT owner_name FROM oauth_clients WHERE client_id = ?", (cid,))
        assert rows[0]['owner_name'] == ADMIN_USER, '注册的客户端必须绑定归属'
    finally:
        await oauth.delete_client(async_db_query, cid)


@pytest.mark.asyncio
async def test_dynamic_register_respects_per_user_cap(admin_client, monkeypatch):
    """上限按当前已有数量动态设置，避免依赖其它测试留下的记录。"""
    current = await oauth.count_owner_clients(async_db_query, ADMIN_USER)
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'max_apps_per_user', current + 1)
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'registration_open', True)

    first = await admin_client.post('/oauth/register', json=META,
                                    headers={'X-CSRF-Token': CSRF_TOKEN})
    assert first.status_code == 201
    cid = (await first.get_json())['client_id']
    try:
        second = await admin_client.post('/oauth/register', json=META,
                                         headers={'X-CSRF-Token': CSRF_TOKEN})
        assert second.status_code == 403
        assert (await second.get_json())['error'] == 'app_limit_reached'
    finally:
        await oauth.delete_client(async_db_query, cid)


@pytest.mark.asyncio
async def test_my_apps_endpoint_respects_per_user_cap(admin_client, monkeypatch):
    current = await oauth.count_owner_clients(async_db_query, ADMIN_USER)
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'max_apps_per_user', current + 1)

    first = await admin_client.post('/api/oauth-apps', json=META,
                                    headers={'X-CSRF-Token': CSRF_TOKEN})
    assert first.status_code == 201
    cid = (await first.get_json())['client_id']
    try:
        second = await admin_client.post('/api/oauth-apps', json=META,
                                         headers={'X-CSRF-Token': CSRF_TOKEN})
        assert second.status_code == 403
        assert (await second.get_json())['error'] == 'app_limit_reached'
    finally:
        await oauth.delete_client(async_db_query, cid)
