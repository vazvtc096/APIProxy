"""自动封禁规则：/admin/bans 新增配置面板，接 /api/admin/ban-rules。"""
import os
import re

import pytest
from conftest import CSRF_TOKEN

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.mark.asyncio
async def test_bans_page_has_rules_panel(admin_client):
    resp = await admin_client.get('/admin/bans')
    assert resp.status_code == 200, await resp.get_data(as_text=True)
    html = await resp.get_data(as_text=True)
    assert 'data-tab="rules"' in html
    assert 'id="panel-rules"' in html
    assert '/api/admin/ban-rules' in html
    assert 'btnSaveRules' in html


def test_rules_renderer_uses_dom_not_innerhtml():
    """规则 label 来自后端配置，渲染必须走 textContent。"""
    src = open(os.path.join(ROOT, 'templates', 'admin_bans.html'), encoding='utf-8').read()
    assert "title.textContent = rule.label || key" in src
    assert not re.search(r'loadBanRules[\s\S]{0,1200}innerHTML', src)


@pytest.mark.asyncio
async def test_ban_rules_get_returns_all_rules(admin_client):
    resp = await admin_client.get('/api/admin/ban-rules')
    assert resp.status_code == 200
    data = await resp.get_json()
    assert 'failed_login_ip' in data
    assert 'trigger_count' in data['failed_login_ip']
    assert 'duration_expr' in data['failed_login_ip']


@pytest.mark.asyncio
async def test_ban_rules_put_is_hot(admin_client):
    from APIProxy import security
    old_cache = security._BAN_RULES_CACHE
    try:
        resp = await admin_client.put(
            '/api/admin/ban-rules',
            json={'failed_login_ip': {'trigger_count': 7}},
            headers={'X-CSRF-Token': CSRF_TOKEN})
        assert resp.status_code == 200, await resp.get_data(as_text=True)
        merged = await resp.get_json()
        assert merged['failed_login_ip']['trigger_count'] == 7
        # 未提交的字段保留默认，不会被整块覆盖掉
        assert 'duration_expr' in merged['failed_login_ip']

        after = await (await admin_client.get('/api/admin/ban-rules')).get_json()
        assert after['failed_login_ip']['trigger_count'] == 7
    finally:
        security._BAN_RULES_CACHE = old_cache


@pytest.mark.asyncio
async def test_ban_rules_requires_admin(client):
    resp = await client.get('/api/admin/ban-rules')
    assert resp.status_code in (401, 403)
