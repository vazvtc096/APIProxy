"""挂载点（MOUNT_PATH）：规范化、HTML/Location 改写、ASGI 前缀剥离。

覆盖「服务被挂在非域名根」时的三件事：
1. 入站把前缀剥掉，让内部路由照常匹配；不在挂载点下的请求 404。
2. 出站给 Location 补前缀。
3. 出站给 HTML 里站内绝对路径补前缀（且幂等、不碰外部 URL）。
"""
import asyncio
import json

from APIProxy import mount_path as mp
from APIProxy.configs import normalize_mount_path

ROOTS = frozenset({"static", "api", "v1", "oauth", "login", "dashboard", "favicon.svg"})


# --------------------------------------------------------------------------
# 规范化
# --------------------------------------------------------------------------
def test_normalize_empty_means_root():
    for v in ("", "/", "  ", None, ".", "///"):
        assert normalize_mount_path(v) == "", v


def test_normalize_accepts_common_forms():
    assert normalize_mount_path("proxy") == "/proxy"
    assert normalize_mount_path("/proxy") == "/proxy"
    assert normalize_mount_path("/proxy/") == "/proxy"
    assert normalize_mount_path(" /proxy/ ") == "/proxy"


def test_normalize_multi_segment_and_full_url():
    assert normalize_mount_path("/a/b") == "/a/b"
    assert normalize_mount_path("https://example.com/apiproxy/") == "/apiproxy"


def test_normalize_rejects_dangerous_input():
    # 目录穿越 / 查询串 / 空格 一律降级为「挂在根」，不阻断启动
    assert normalize_mount_path("/..") == ""
    assert normalize_mount_path("/a/../b") == ""
    assert normalize_mount_path("/x?y") == ""
    assert normalize_mount_path("a b") == ""


# --------------------------------------------------------------------------
# HTML 改写
# --------------------------------------------------------------------------
def test_rewrite_attributes_and_js_strings():
    html = (
        '<link href="/static/app.css"><script src="/static/app.js"></script>'
        "<a href=\"/dashboard\">d</a>"
        "<form action=\"/login\"></form>"
        "<img src='/favicon.svg'>"
        "<script>fetch('/api/user').then(r=>r)</script>"
    )
    out = mp.rewrite_html_urls(html, "/proxy", ROOTS)
    for needle in ('href="/proxy/static/app.css"', 'src="/proxy/static/app.js"',
                   'href="/proxy/dashboard"', 'action="/proxy/login"',
                   "src='/proxy/favicon.svg'", "fetch('/proxy/api/user')"):
        assert needle in out, needle


def test_rewrite_root_link():
    out = mp.rewrite_html_urls('<a href="/">home</a>', "/proxy", ROOTS)
    assert 'href="/proxy/"' in out


def test_rewrite_is_idempotent():
    once = mp.rewrite_html_urls('<a href="/dashboard">d</a>', "/proxy", ROOTS)
    twice = mp.rewrite_html_urls(once, "/proxy", ROOTS)
    assert once == twice
    assert "/proxy/proxy" not in twice


def test_rewrite_leaves_foreign_and_unknown_paths():
    html = (
        '<a href="https://example.com/dashboard"></a>'
        '<a href="//cdn.example.com/x"></a>'
        '<span data-hint="/plot/1"></span>'
        '<span data-hint="/usr/bin/python"></span>'
    )
    assert mp.rewrite_html_urls(html, "/proxy", ROOTS) == html


def test_rewrite_keeps_query_and_fragment():
    out = mp.rewrite_html_urls('<a href="/dashboard?tab=usage#top">x</a>', "/proxy", ROOTS)
    assert 'href="/proxy/dashboard?tab=usage#top"' in out


def test_rewrite_disabled_when_no_prefix():
    html = '<a href="/dashboard">x</a>'
    assert mp.rewrite_html_urls(html, "", ROOTS) == html


def test_rewrite_never_touches_body_text():
    """用户在帖子/聊天里写的路径字面量必须原样保留 —— 只改属性与脚本，不改正文。"""
    html = '<p>我在文档里写了 "/api/v1/chat" 和 \'/static/x\' 这两个路径</p>'
    assert mp.rewrite_html_urls(html, "/proxy", ROOTS) == html


def test_rewrite_keeps_bare_slash_inside_js():
    """脚本里的 '/' 常用于拼接，不能被改成 '/proxy/'。"""
    html = "<script>var base = '/' + id; location.href = '/' + page;</script>"
    out = mp.rewrite_html_urls(html, "/proxy", ROOTS)
    assert "var base = '/' + id" in out
    assert "/proxy/'" not in out


# --------------------------------------------------------------------------
# Location 改写
# --------------------------------------------------------------------------
def test_rewrite_location():
    assert mp.rewrite_location("/login", "/proxy") == "/proxy/login"
    assert mp.rewrite_location("/proxy/login", "/proxy") == "/proxy/login"   # 幂等
    assert mp.rewrite_location("https://x.com/login", "/proxy") == "https://x.com/login"
    assert mp.rewrite_location("//cdn/x", "/proxy") == "//cdn/x"
    assert mp.rewrite_location("/login", "") == "/login"


# --------------------------------------------------------------------------
# ASGI 中间件
# --------------------------------------------------------------------------
async def _run(mw, path, *, app=None, scope_type="http"):
    out = []

    async def send(message):
        out.append(message)

    scope = {
        "type": scope_type, "method": "GET", "path": path,
        "query_string": b"", "headers": [], "scheme": "http", "http_version": "1.1",
    }
    await mw(scope, None, send)
    return out


def _html_app(seen):
    async def app(scope, receive, send):
        seen.append(scope["path"])
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"text/html; charset=utf-8"),
                                (b"content-length", b"9999")]})
        await send({"type": "http.response.body",
                    "body": '<a href="/dashboard">d</a><script src="/static/a.js"></script>'.encode()})
    return app


def test_middleware_strips_prefix_and_rewrites_html():
    seen = []
    mw = mp.MountPathMiddleware(_html_app(seen), "/proxy", ROOTS)
    out = asyncio.run(_run(mw, "/proxy/dashboard"))

    assert seen == ["/dashboard"], "入站应剥掉挂载点前缀"
    start = out[0]
    assert start["status"] == 200
    body = out[-1]["body"].decode()
    assert 'href="/proxy/dashboard"' in body
    assert 'src="/proxy/static/a.js"' in body
    # Content-Length 必须按改写后的长度重算（否则浏览器截断/挂死）
    length = dict(start["headers"])[b"content-length"]
    assert int(length) == len(out[-1]["body"])


def test_middleware_rejects_outside_mount_path():
    seen = []
    mw = mp.MountPathMiddleware(_html_app(seen), "/proxy", ROOTS)
    out = asyncio.run(_run(mw, "/dashboard"))
    assert out[0]["status"] == 404
    assert seen == [], "不应把站外请求交给应用"
    assert json.loads(out[-1]["body"].decode())["error"] == "NOT_FOUND"


def test_middleware_prefix_itself_maps_to_root():
    seen = []
    mw = mp.MountPathMiddleware(_html_app(seen), "/proxy", ROOTS)
    asyncio.run(_run(mw, "/proxy"))
    assert seen == ["/"]


def test_middleware_rewrites_location_header():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 302,
                    "headers": [(b"location", b"/login"), (b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b""})

    mw = mp.MountPathMiddleware(app, "/proxy", ROOTS)
    out = asyncio.run(_run(mw, "/proxy/dashboard"))
    assert dict(out[0]["headers"])[b"location"] == b"/proxy/login"


def test_middleware_does_not_touch_json_body():
    payload = b'{"next":"/dashboard"}'

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": payload})

    mw = mp.MountPathMiddleware(app, "/proxy", ROOTS)
    out = asyncio.run(_run(mw, "/proxy/api/x"))
    assert out[-1]["body"] == payload, "JSON 里的用户数据不得被改写"


def test_middleware_passthrough_without_prefix():
    seen = []
    inner = _html_app(seen)
    mw = mp.MountPathMiddleware(inner, "", ROOTS)
    out = asyncio.run(_run(mw, "/dashboard"))
    assert seen == ["/dashboard"]
    assert b'"/dashboard"' in out[-1]["body"]  # 未加前缀


def test_middleware_decompresses_gzip_before_rewrite():
    """上游若开了 gzip，必须先解压再改写，并去掉 content-encoding 头。"""
    import gzip as _gzip
    payload = _gzip.compress('<a href="/dashboard">d</a>'.encode())

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"text/html; charset=utf-8"),
                                (b"content-encoding", b"gzip")]})
        await send({"type": "http.response.body", "body": payload})

    mw = mp.MountPathMiddleware(app, "/proxy", ROOTS)
    out = asyncio.run(_run(mw, "/proxy/x"))
    assert 'href="/proxy/dashboard"' in out[-1]["body"].decode()
    assert b"content-encoding" not in dict(out[0]["headers"])


def test_wrap_returns_original_when_unmounted():
    sentinel = object()
    assert mp.wrap(sentinel, "") is sentinel


# --------------------------------------------------------------------------
# 真实模板：直接对模板源码做改写（不启动 app，避免 Quart task group 阻塞）
# --------------------------------------------------------------------------
def _template(name: str) -> str:
    from pathlib import Path
    return (Path(__file__).resolve().parent.parent / "templates" / name).read_text(encoding="utf-8")


REAL_ROOTS = frozenset({
    "static", "api", "v1", "oauth", "login", "logout", "register", "dashboard",
    "settings", "friends", "community", "notifications", "plans", "models",
    "playground", "docs", "admin", "health", "favicon.svg", "favicon.ico",
})


def test_real_templates_static_refs_are_rewritten():
    """真实模板里的静态资源与站内链接都要带上前缀，且不残留未加前缀的 /static。"""
    for name in ("login.html", "oauth_consent.html", "register.html", "dashboard.html"):
        src = _template(name)
        out = mp.rewrite_html_urls(src, "/proxy", REAL_ROOTS)
        assert "/proxy/static/" in out, name
        assert 'href="/static/' not in out, f"{name} 仍有未加前缀的静态引用"
        assert 'src="/static/' not in out, f"{name} 仍有未加前缀的静态引用"


def test_real_oauth_callback_js_paths_are_rewritten():
    """授权完成页 JS 里的 fetch('/oauth/token') 与默认 redirect_uri 都要带前缀。"""
    out = mp.rewrite_html_urls(_template("oauth_callback.html"), "/proxy", REAL_ROOTS)
    assert "fetch('/proxy/oauth/token'" in out
    assert "'/proxy/oauth/callback'" in out


