"""模块/配置运行时管理端点的鉴权与行为。

最要紧的两条：

1. **必须受管理员鉴权保护**——这些端点能关掉 billing、重载任意模块，
   未授权可达等于把服务交给陌生人。
2. **不能挂 admin 模块**——否则关了 admin 就再也开不回来。所以这里同时
   验证：`admin` 模块被禁用后，模块管理端点仍然可达。
"""
import pytest

from APIProxy import module_registry as modules
from conftest import CSRF_TOKEN


@pytest.mark.asyncio
async def test_list_modules_requires_auth(client):
    r = await client.get('/api/admin/modules')
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_toggle_requires_auth(client):
    r = await client.post('/api/admin/modules/social/disable',
                          json={'csrf_token': CSRF_TOKEN})
    # 无会话时 POST 可能先在 CSRF 层被拒（403），也可能到鉴权层（401）；
    # 断言「被拒」而不是具体码，重点是无副作用。
    assert r.status_code in (401, 403)
    # 未授权请求不能产生任何副作用
    assert modules.is_enabled('social')


@pytest.mark.asyncio
async def test_config_reload_requires_auth(client):
    r = await client.post('/api/admin/config/reload',
                          json={'csrf_token': CSRF_TOKEN})
    assert r.status_code in (401, 403)


@pytest.mark.asyncio
async def test_admin_can_list_modules(admin_client):
    r = await admin_client.get('/api/admin/modules')
    assert r.status_code == 200
    data = await r.get_json()
    names = {m['name'] for m in data['modules']}
    assert {'core', 'auth', 'proxy', 'social'} <= names
    assert data['enabled'], 'enabled 列表不该为空'


@pytest.mark.asyncio
async def test_admin_can_read_config_keys(admin_client):
    r = await admin_client.get('/api/admin/config/runtime')
    assert r.status_code == 200
    data = await r.get_json()
    assert data['reloadable'], '可热改项清单为空'
    assert data['needs_restart'], '静态项清单为空'


@pytest.mark.asyncio
async def test_disable_locked_module_is_conflict(admin_client):
    """禁用核心模块返回 409 而不是 200：前端需要能区分「拒绝」与「成功」。"""
    r = await admin_client.post('/api/admin/modules/core/disable',
                                json={'csrf_token': CSRF_TOKEN})
    assert r.status_code == 409
    data = await r.get_json()
    assert data['ok'] is False
    assert modules.is_enabled('core')


@pytest.mark.asyncio
async def test_unknown_action_is_rejected(admin_client):
    r = await admin_client.post('/api/admin/modules/social/explode',
                                json={'csrf_token': CSRF_TOKEN})
    assert r.status_code == 400


@pytest.mark.asyncio
async def test_unknown_module_is_rejected(admin_client):
    r = await admin_client.post('/api/admin/modules/nope/enable',
                                json={'csrf_token': CSRF_TOKEN})
    assert r.status_code == 409
    data = await r.get_json()
    assert data['ok'] is False


@pytest.mark.asyncio
async def test_feature_toggle_and_empty_module_unload(app, admin_client):
    """管理端批量关掉整个 social 模块后：功能为 0、路由消失、模块被卸载。"""
    from APIProxy import feature_registry as features
    from APIProxy.ops_settings import save_blob

    def _clear():
        save_blob('feature_state', {'enabled': [], 'disabled': []})
        save_blob('module_state', {'enabled': [], 'disabled': []})
        from APIProxy import module_registry as m
        m.reset_runtime_state()

    _clear()
    try:
        r = await admin_client.get('/api/admin/features')
        assert r.status_code == 200
        data = await r.get_json()
        assert len(data['features']) >= 40

        # 只关红包，私信仍在
        r2 = await admin_client.post(
            '/api/admin/features/builtin.social.redpacket/disable',
            json={'csrf_token': CSRF_TOKEN})
        assert r2.status_code == 200, await r2.get_json()
        d2 = await r2.get_json()
        assert 'builtin.social.redpacket' in d2['changed']
        assert features.is_feature_enabled('builtin.social.chat')

        # 关掉整个模块 → 模块被整体卸载
        r3 = await admin_client.post(
            '/api/admin/features/builtin.social.**/disable',
            json={'csrf_token': CSRF_TOKEN})
        assert r3.status_code == 200, await r3.get_json()
        d3 = await r3.get_json()
        assert 'social' in d3['unloaded_modules']
        assert 'social' not in features.enabled_modules()

        # 再开回来（路由必须重新挂上）
        r4 = await admin_client.post(
            '/api/admin/features/builtin.social.**/enable',
            json={'csrf_token': CSRF_TOKEN})
        assert r4.status_code == 200
        assert 'social' in features.enabled_modules()
        from APIProxy import module_registry as m
        m.register_blueprints(app, only=['social'])
    finally:
        _clear()
        from APIProxy import module_registry as m
        m.register_blueprints(app, only=['social'])


@pytest.mark.asyncio
async def test_middle_wildcard_pattern_is_rejected_by_api(admin_client):
    r = await admin_client.post('/api/admin/features/builtin.*.chat/disable',
                                json={'csrf_token': CSRF_TOKEN})
    assert r.status_code == 400
    data = await r.get_json()
    assert '中间通配' in data['message'] or '最后一段' in data['message']


@pytest.mark.asyncio
async def test_module_admin_survives_admin_module_disable(app, admin_client):
    """关掉 admin 模块后，模块管理端点必须仍然可用。

    这是本功能的死锁防线：如果模块开关自己也被开关管着，一次误操作就会让
    运维再也开不回来，只能改数据库。
    """
    ok, _msg, _aff = modules.set_enabled('admin', False, persist=False)
    assert ok
    try:
        r = await admin_client.get('/api/admin/modules')
        assert r.status_code == 200
    finally:
        modules.set_enabled('admin', True, persist=False)
        modules.register_blueprints(app, only=['admin'])
