"""充值记录「查单」入口：/api/recharge/status/<id> 以前没有任何前端引用。"""
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_dashboard_wires_recheck_button():
    src = open(os.path.join(ROOT, 'templates', 'dashboard.html'), encoding='utf-8').read()
    assert "/api/recharge/status/" in src
    assert "class=\"recheck-pay\"" in src
    assert "colspan=\"6\"" in src
    # request_id 进 data 属性前必须转义
    assert "esc(req.request_id)" in src


@pytest.mark.asyncio
async def test_dashboard_page_has_operation_column(admin_client):
    resp = await admin_client.get('/dashboard')
    assert resp.status_code == 200, await resp.get_data(as_text=True)
    html = await resp.get_data(as_text=True)
    assert '充值记录' in html
    assert 'id="rechargeHistory"' in html


@pytest.mark.asyncio
async def test_recheck_requires_login(client):
    resp = await client.get('/api/recharge/status/no-such-order')
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_recheck_unknown_order_is_404(admin_client):
    resp = await admin_client.get('/api/recharge/status/no-such-order')
    assert resp.status_code == 404
    body = await resp.get_json()
    assert body['error'] == 'Request not found'
