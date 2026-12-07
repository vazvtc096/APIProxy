"""端到端：注册式应用 + 授权页图标 + 7 天内免重复确认。

用真实的 Quart 应用（test_client）走完整链路：
创建应用 → 拿 App ID / Secret → 打开授权页看到图标与名称 → 确认一次
→ 7 天内再次发起授权应直接跳回（不再弹确认页）。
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


async def _create_app(client, name, scopes="api", logo=PNG_B64):
    resp = await client.post("/api/oauth-apps", json={
        "client_name": name,
        "redirect_uris": [REDIRECT],
        "scopes": scopes,
        "logo_base64": logo,
    }, headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 201, await resp.get_data(as_text=True)
    return await resp.get_json()


@pytest.mark.asyncio
async def test_create_app_returns_id_and_secret(admin_client):
    data = await _create_app(admin_client, "端到端测试应用")
    assert data["client_id"].startswith("client_")
    assert data["client_secret"], "机密客户端必须一次性返回 App Secret"
    assert data["logo_base64"].startswith("data:image/png;base64,")
    assert data["scope"] == "api"


@pytest.mark.asyncio
async def test_create_app_rejects_bad_redirect(admin_client):
    resp = await admin_client.post("/api/oauth-apps", json={
        "client_name": "坏回调",
        "redirect_uris": ["http://evil.example/cb"],
        "scopes": "api",
    }, headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 400
    body = await resp.get_json()
    assert body["error"] == "invalid_redirect_uri"


@pytest.mark.asyncio
async def test_authorize_page_shows_app_logo_and_name(admin_client):
    app_data = await _create_app(admin_client, "带图标的应用")

    page = await admin_client.get(_authorize_url(app_data["client_id"]))
    assert page.status_code == 200
    html = (await page.get_data()).decode()
    assert "带图标的应用" in html
    assert "data:image/png;base64," in html       # 图标来自服务端库
    assert "oa-app-logo" in html


@pytest.mark.asyncio
async def test_authorize_without_logo_falls_back_to_letter(admin_client):
    app_data = await _create_app(admin_client, "Zebra App", logo="")

    page = await admin_client.get(_authorize_url(app_data["client_id"]))
    html = (await page.get_data()).decode()
    assert "oa-app-logo" in html
    assert ">Z</span>" in html                    # 无图标 → 首字母头像


@pytest.mark.asyncio
async def test_second_authorize_within_seven_days_skips_consent(admin_client):
    """确认一次之后，同样权限的授权请求不再弹确认页，直接带 code 跳回。"""
    app_data = await _create_app(admin_client, "免重复确认")
    cid = app_data["client_id"]

    # 第一次：应看到确认页
    first = await admin_client.get(_authorize_url(cid))
    assert first.status_code == 200

    # 确认授权（/oauth/ 豁免 CSRF）
    approve = await admin_client.post("/oauth/authorize", form={
        "client_id": cid, "redirect_uri": REDIRECT, "response_type": "code",
        "scope": "api", "state": "xyz", "code_challenge": "abc123",
        "code_challenge_method": "plain", "decision": "allow",
    })
    assert approve.status_code in (302, 303), await approve.get_data(as_text=True)
    assert "code=" in approve.headers.get("Location", "")

    # 第二次：7 天有效期内直接跳回，不再返回确认页
    second = await admin_client.get(_authorize_url(cid))
    assert second.status_code in (302, 303), "期内应直接发码"
    assert "code=" in second.headers.get("Location", "")


@pytest.mark.asyncio
async def test_scope_expansion_requires_consent_again(admin_client):
    """权限扩大时必须重新确认，不能被 7 天内的旧授权蒙混过去。"""
    app_data = await _create_app(admin_client, "扩权应用", scopes="api posts:read")
    cid = app_data["client_id"]

    await admin_client.get(_authorize_url(cid, scope="api"))
    await admin_client.post("/oauth/authorize", form={
        "client_id": cid, "redirect_uri": REDIRECT, "response_type": "code",
        "scope": "api", "state": "xyz", "code_challenge": "abc123",
        "code_challenge_method": "plain", "decision": "allow",
    })

    # 追加 posts:read → 仍应返回确认页
    page = await admin_client.get(_authorize_url(cid, scope="api posts:read"))
    assert page.status_code == 200
    html = (await page.get_data()).decode()
    assert "posts:read" in html


@pytest.mark.asyncio
async def test_grants_list_and_revoke(admin_client):
    app_data = await _create_app(admin_client, "可撤销应用")
    cid = app_data["client_id"]

    await admin_client.post("/oauth/authorize", form={
        "client_id": cid, "redirect_uri": REDIRECT, "response_type": "code",
        "scope": "api", "state": "xyz", "code_challenge": "abc123",
        "code_challenge_method": "plain", "decision": "allow",
    })

    listed = await (await admin_client.get("/api/oauth-apps/grants")).get_json()
    assert any(g["client_id"] == cid for g in listed)

    resp = await admin_client.delete(f"/api/oauth-apps/grants/{cid}",
                                     headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 200
    assert (await resp.get_json())["revoked"] is True

    # 撤销后再发起授权 → 重新弹确认页
    page = await admin_client.get(_authorize_url(cid))
    assert page.status_code == 200


@pytest.mark.asyncio
async def test_apps_page_requires_login(client):
    resp = await client.get("/oauth/apps")
    assert resp.status_code in (302, 303)
    assert "/login" in resp.headers.get("Location", "")


@pytest.mark.asyncio
async def test_default_client_rejects_third_party_redirect(admin_client):
    """内置客户端不再接受任意域名回调 —— 第三方必须走注册。"""
    url = ("/oauth/authorize?client_id=default&redirect_uri="
           + quote("https://evil.example/cb", safe="")
           + "&response_type=code&scope=api&state=x"
             "&code_challenge=abc&code_challenge_method=plain")
    resp = await admin_client.get(url)
    assert resp.status_code == 400
    body = await resp.get_json()
    assert body["error"] == "invalid_redirect_uri"


@pytest.mark.asyncio
async def test_default_client_allows_loopback_callback(admin_client):
    """本地开发 / 原生应用（RFC 8252）用回环回调，内置客户端应放行。"""
    url = ("/oauth/authorize?client_id=default&redirect_uri="
           + quote("http://localhost:8080/oauth_demo.html", safe="")
           + "&response_type=code&scope=api&state=x"
             "&code_challenge=abc&code_challenge_method=plain")
    resp = await admin_client.get(url)
    assert resp.status_code == 200, await resp.get_data(as_text=True)
