"""登录设备：设置页的活跃会话卡片 + /api/user/sessions 接口。

这条链路以前只有接口没有入口，用户看不到自己的登录设备，也没法踢掉陌生会话。
"""
import os
import re

import pytest
from conftest import CSRF_TOKEN

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.mark.asyncio
async def test_settings_page_has_session_card(admin_client):
    resp = await admin_client.get('/settings')
    assert resp.status_code == 200, await resp.get_data(as_text=True)
    html = await resp.get_data(as_text=True)
    assert '登录设备' in html
    assert 'id="sessionList"' in html
    assert 'btnReloadSessions' in html
    assert '/api/user/sessions' in html


def test_session_renderer_never_injects_user_agent_as_html():
    """UA 是客户端可控字符串，必须用 textContent 渲染。"""
    src = open(os.path.join(ROOT, 'templates', 'settings.html'), encoding='utf-8').read()
    assert 's.user_agent' in src
    assert not re.search(r'innerHTML\s*=.*user_agent', src)
    assert 'label.textContent' in src


@pytest.mark.asyncio
async def test_sessions_api_requires_login(client):
    resp = await client.get('/api/user/sessions')
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_sessions_api_returns_shape(admin_client):
    resp = await admin_client.get('/api/user/sessions')
    assert resp.status_code == 200, await resp.get_data(as_text=True)
    data = await resp.get_json()
    assert isinstance(data.get('sessions'), list)
    assert 'max_sessions' in data
    assert data['current_count'] == len(data['sessions'])
    for s in data['sessions']:
        assert set(s) >= {'session_id', 'user_agent', 'ip_address',
                          'created_at', 'last_active_at', 'is_current'}


@pytest.mark.asyncio
async def test_cannot_terminate_current_session(admin_client):
    data = await (await admin_client.get('/api/user/sessions')).get_json()
    cur = next((s for s in data['sessions'] if s.get('is_current')), None)
    if not cur:
        pytest.skip('测试客户端未落库会话记录，无法取到 current session_id')
    resp = await admin_client.delete('/api/user/sessions/' + cur['session_id'],
                                     headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_cannot_terminate_unknown_session(admin_client):
    resp = await admin_client.delete('/api/user/sessions/not-a-real-session',
                                     headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 404
