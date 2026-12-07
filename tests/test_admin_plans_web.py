"""订阅套餐配置页：/admin/plans 接 /api/admin/plans 的 CRUD。"""
import os
import uuid

import pytest
from conftest import CSRF_TOKEN

# 仓库根（= APIProxy 包目录）。不要写死本地绝对路径（CI 无 E:/Code）。
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.mark.asyncio
async def test_admin_plans_page_renders(admin_client):
    resp = await admin_client.get('/admin/plans')
    assert resp.status_code == 200, await resp.get_data(as_text=True)
    html = await resp.get_data(as_text=True)
    assert '套餐配置' in html
    assert '/api/admin/plans' in html
    assert 'class="sidebar"' in html
    assert 'id="modal"' in html


@pytest.mark.asyncio
async def test_plans_page_requires_admin(client):
    resp = await client.get('/admin/plans')
    assert resp.status_code in (302, 303)


def test_sidebar_links_to_plan_admin():
    src = open(os.path.join(_ROOT, 'templates', '_sidebar.html'), encoding='utf-8').read()
    assert 'href="/admin/plans"' in src
    assert "active_page == 'plans_admin'" in src


@pytest.mark.asyncio
async def test_plan_crud(admin_client):
    hdr = {'X-CSRF-Token': CSRF_TOKEN}
    pid = 'plan_test_' + uuid.uuid4().hex[:8]
    try:
        created = await admin_client.post('/api/admin/plans', json={
            'id': pid, 'name': '测试套餐', 'description': '端到端',
            'price': 12.5, 'period_days': 30, 'quota': 3.25,
            'features': ['优先级', '长上下文'], 'active': True,
        }, headers=hdr)
        assert created.status_code == 201, await created.get_data(as_text=True)
        body = await created.get_json()
        assert body['plan']['id'] == pid
        assert body['plan']['features'] == ['优先级', '长上下文']

        listed = await (await admin_client.get('/api/admin/plans')).get_json()
        row = next(p for p in listed['plans'] if p['id'] == pid)
        assert row['name'] == '测试套餐'

        updated = await admin_client.put('/api/admin/plans/' + pid,
                                         json={'price': 20.0, 'active': False}, headers=hdr)
        assert updated.status_code == 200, await updated.get_data(as_text=True)
        assert float((await updated.get_json())['plan']['price']) == 20.0

        relisted = await (await admin_client.get('/api/admin/plans')).get_json()
        assert next(p for p in relisted['plans'] if p['id'] == pid)['active'] in (0, False)
    finally:
        await admin_client.delete('/api/admin/plans/' + pid, headers=hdr)


@pytest.mark.asyncio
async def test_create_plan_requires_id_and_name(admin_client):
    resp = await admin_client.post('/api/admin/plans', json={'name': '缺标识'},
                                   headers={'X-CSRF-Token': CSRF_TOKEN})
    assert resp.status_code == 400
