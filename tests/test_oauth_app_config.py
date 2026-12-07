"""创建应用 = 只发凭据；回调白名单 / 权限上限放到创建后的「配置」。

对应一次设计修正：回调地址和申请的权限本是**授权请求时**由第三方声明、
由授权页交给用户确认的参数，不该塞进创建表单。
"""
import base64
from urllib.parse import quote

import pytest
from conftest import CSRF_TOKEN

PNG_B64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"x" * 32).decode()
REDIRECT = "https://example.com/cb"


def _authorize_url(client_id, scope="api"):
    return ("/oauth/authorize?client_id=" + client_id
            + "&redirect_uri=" + quote(REDIRECT, safe="")
            + "&response_type=code&scope=" + quote(scope, safe="")
            + "&state=xyz&code_challenge=abc123&code_challenge_method=plain")


async def _create(client, name, **extra):
    payload = {"client_name": name}
    payload.update(extra)
    resp = await client.post("/api/oauth-apps", json=payload,
                             headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 201, await resp.get_data(as_text=True)
    return await resp.get_json()


@pytest.mark.asyncio
async def test_create_only_needs_a_name(admin_client):
    """只填名字就能拿到 App ID + App Secret，不需要回调与权限。"""
    data = await _create(admin_client, "极简创建")
    assert data["client_id"].startswith("client_")
    assert data["client_secret"], "注册式应用一律发 App Secret"
    assert data["redirect_uris"] == []
    assert "api" in data["scope"].split()      # 权限上限默认安全基线


@pytest.mark.asyncio
async def test_authorize_without_whitelist_explains_where_to_configure(admin_client):
    data = await _create(admin_client, "还没配回调")
    resp = await admin_client.get(_authorize_url(data["client_id"]))
    assert resp.status_code == 400
    body = await resp.get_json()
    assert body["error"] == "invalid_redirect_uri"
    assert "配置" in body["error_description"]


@pytest.mark.asyncio
async def test_patch_config_then_authorize_succeeds(admin_client):
    """创建 → 配置白名单与权限 → 授权页正常展示申请的权限。"""
    data = await _create(admin_client, "配置后授权")
    cid = data["client_id"]

    patch = await admin_client.patch(
        f"/api/oauth-apps/{cid}",
        json={"redirect_uris": [REDIRECT], "scopes": "api posts:read",
              "description": "配置弹窗写入的简介"},
        headers={"X-CSRF-Token": CSRF_TOKEN})
    assert patch.status_code == 200, await patch.get_data(as_text=True)

    listed = await (await admin_client.get("/api/oauth-apps")).get_json()
    row = next(r for r in listed if r["client_id"] == cid)
    assert REDIRECT in row["redirect_uris"]
    assert row["scopes"] == "api posts:read"
    assert row["description"] == "配置弹窗写入的简介"

    page = await admin_client.get(_authorize_url(cid, scope="api posts:read"))
    assert page.status_code == 200, await page.get_data(as_text=True)
    html = (await page.get_data()).decode()
    assert "posts:read" in html


@pytest.mark.asyncio
async def test_patch_does_not_wipe_logo(admin_client):
    """只改文字配置时，没传 logo_base64 就不能把已有图标清空。"""
    data = await _create(admin_client, "保留图标", logo_base64=PNG_B64)
    cid = data["client_id"]

    patch = await admin_client.patch(
        f"/api/oauth-apps/{cid}", json={"description": "只改简介"},
        headers={"X-CSRF-Token": CSRF_TOKEN})
    assert patch.status_code == 200

    listed = await (await admin_client.get("/api/oauth-apps")).get_json()
    row = next(r for r in listed if r["client_id"] == cid)
    assert row["logo_base64"].startswith("data:image/png;base64,")


@pytest.mark.asyncio
async def test_patch_rejects_bad_redirect_and_unknown_scope(admin_client):
    data = await _create(admin_client, "配置校验")
    cid = data["client_id"]
    hdr = {"X-CSRF-Token": CSRF_TOKEN}

    bad_uri = await admin_client.patch(
        f"/api/oauth-apps/{cid}", json={"redirect_uris": ["http://evil.example/cb"]},
        headers=hdr)
    assert bad_uri.status_code == 400
    assert (await bad_uri.get_json())["error"] == "invalid_redirect_uri"

    bad_scope = await admin_client.patch(
        f"/api/oauth-apps/{cid}", json={"scopes": "api not_a_scope"}, headers=hdr)
    assert bad_scope.status_code == 400
    assert (await bad_scope.get_json())["error"] == "invalid_scope"


@pytest.mark.asyncio
async def test_patch_requires_login_and_cannot_touch_default(client, admin_client):
    """匿名不可改配置；内置 default 应用不允许改。"""
    anon = await client.patch("/api/oauth-apps/whatever", json={"description": "x"},
                              headers={"X-CSRF-Token": CSRF_TOKEN})
    assert anon.status_code in (401, 403)

    builtin = await admin_client.patch("/api/oauth-apps/default",
                                       json={"description": "x"},
                                       headers={"X-CSRF-Token": CSRF_TOKEN})
    assert builtin.status_code == 403


@pytest.mark.asyncio
async def test_two_new_pages_share_platform_navigation(admin_client):
    """新页面必须接平台统一顶栏与侧边栏，进去之后能正常跳走。"""
    for path, active in (("/oauth/apps", "oauth_apps"), ("/tasks", "tasks")):
        resp = await admin_client.get(path)
        assert resp.status_code == 200, await resp.get_data(as_text=True)
        html = (await resp.get_data()).decode()
        assert 'class="navbar"' in html, path
        assert 'class="sidebar"' in html, path
        assert 'class="apx-layout"' in html, path
        assert 'data-page="overview"' in html, path
