"""OAuth 运行时配置：授权有效期 / 图标上限 / 注册开关支持 WebUI 热改。"""
import asyncio
import base64
import time

import pytest
from conftest import CSRF_TOKEN

from APIProxy import configs, oauth, ops_settings

PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"x" * 100).decode()


def test_ops_settings_schema_has_oauth_section():
    assert 'oauth' in ops_settings._SCHEMA
    assert ops_settings._SECTION_TARGET['oauth'] == 'OAUTH_SETTINGS'
    assert set(ops_settings._SCHEMA['oauth']) == {
        'grant_ttl_days', 'logo_max_kb', 'registration_open', 'max_apps_per_user'}


def test_grant_ttl_hot_reload(monkeypatch):
    assert oauth.grant_ttl_seconds() == 7 * 86400
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'grant_ttl_days', 14)
    assert oauth.grant_ttl_seconds() == 14 * 86400


def test_upsert_grant_uses_hot_ttl(monkeypatch):
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'grant_ttl_days', 3)
    captured = {}

    async def _db(sql, args=()):
        if str(sql).strip().upper().startswith('SELECT'):
            return []
        captured['args'] = args
        return 1

    before = int(time.time())
    asyncio.run(oauth.upsert_grant(_db, 'c1', 'u1', 'alice', 'api'))
    granted_at, expires_at = captured['args'][4], captured['args'][5]
    assert granted_at >= before
    assert expires_at - granted_at == 3 * 86400


def test_logo_limit_hot_reload(monkeypatch):
    assert oauth.logo_max_bytes() == 256 * 1024
    monkeypatch.setitem(configs.OAUTH_SETTINGS, 'logo_max_kb', 16)
    assert oauth.logo_max_bytes() == 16 * 1024
    # 20KB 的图在新上限下应被拒绝
    big = base64.b64encode(b"x" * (20 * 1024)).decode()
    assert oauth.normalize_logo(big) == ''
    assert oauth.normalize_logo(PNG) != ''


def test_ttl_and_logo_clamped():
    """WebUI 有范围校验，这里再守一次非法值不会算出离谱结果。"""
    import APIProxy.oauth as _o
    original = dict(configs.OAUTH_SETTINGS)
    try:
        configs.OAUTH_SETTINGS.update({'grant_ttl_days': 99999, 'logo_max_kb': -5})
        assert _o.grant_ttl_seconds() == 365 * 86400
        assert _o.logo_max_bytes() == 16 * 1024
    finally:
        configs.OAUTH_SETTINGS.clear()
        configs.OAUTH_SETTINGS.update(original)


def test_cli_override_syncs_runtime_dict():
    """--oauth-registration-open 覆盖必须同步到热路径读的 OAUTH_SETTINGS。"""
    old = dict(configs.OAUTH_SETTINGS)
    old_flag = configs.OAUTH_REGISTRATION_OPEN
    try:
        configs.apply_cli_overrides({'OAUTH_REGISTRATION_OPEN': False})
        assert configs.OAUTH_SETTINGS['registration_open'] is False
    finally:
        configs.OAUTH_SETTINGS.clear()
        configs.OAUTH_SETTINGS.update(old)
        configs.OAUTH_REGISTRATION_OPEN = old_flag


@pytest.mark.asyncio
async def test_ops_settings_get_exposes_oauth(admin_client):
    resp = await admin_client.get('/api/admin/ops-settings')
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data['oauth']['grant_ttl_days'] == configs.OAUTH_SETTINGS['grant_ttl_days']
    assert 'registration_open' in data['oauth']
    assert 'oauth' in data['overridden']
