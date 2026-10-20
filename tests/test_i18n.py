"""国际化（i18n）测试。

覆盖：
- 语言标签归一化与解析优先级（query > cookie > session > Accept-Language > 默认）
- t() 的三级回退与 {param} 占位符替换
- js.* 文案命名空间与前端桥（window.APX_T 可被 JSON 解析）
- /api/locale 读 / 写 / 文案端点
- 真实页面渲染：登录页、模型广场、套餐页在 en-US 下的服务端文案
"""
import json
import re

import pytest

from conftest import ADMIN_USER, ADMIN_UID, CSRF_TOKEN
from APIProxy import core, i18n


# ---------------------------------------------------------------------------
# 纯函数：归一化 / 解析 / 翻译
# ---------------------------------------------------------------------------

def test_normalize_locale_accepts_common_forms():
    assert i18n.normalize_locale("zh") == i18n.ZH
    assert i18n.normalize_locale("zh-CN") == i18n.ZH
    assert i18n.normalize_locale("zh_CN") == i18n.ZH
    assert i18n.normalize_locale("ZH-HANS") == i18n.ZH
    assert i18n.normalize_locale("en") == i18n.EN
    assert i18n.normalize_locale("en-US") == i18n.EN
    assert i18n.normalize_locale("en_US") == i18n.EN


def test_normalize_locale_unknown_falls_back():
    assert i18n.normalize_locale("fr-FR") == i18n.DEFAULT_LOCALE
    assert i18n.normalize_locale("") == i18n.DEFAULT_LOCALE
    assert i18n.normalize_locale(None) == i18n.DEFAULT_LOCALE
    # 注入型输入不得穿透（正则白名单 + 回退默认）
    assert i18n.normalize_locale("../../etc/passwd") == i18n.DEFAULT_LOCALE
    assert i18n.normalize_locale("<script>") == i18n.DEFAULT_LOCALE
    # default=None 表示"未识别就返回 None"，供解析链逐级回退
    assert i18n.normalize_locale("klingon", None) is None


def test_parse_accept_language_respects_q_and_order():
    assert i18n.parse_accept_language("en-US,en;q=0.9,zh-CN;q=0.8") == i18n.EN
    assert i18n.parse_accept_language("zh-CN;q=0.9,en-US;q=0.4") == i18n.ZH
    assert i18n.parse_accept_language("fr-FR,en;q=0.7") == i18n.EN
    assert i18n.parse_accept_language("de-DE") is None
    assert i18n.parse_accept_language("") is None


def test_resolve_locale_priority():
    d = i18n.DEFAULT_LOCALE
    # query 最高
    assert i18n.resolve_locale(query="en-US", cookie="zh-CN",
                               session_value="zh-CN", header="zh-CN") == i18n.EN
    # cookie > session
    assert i18n.resolve_locale(query=None, cookie="en-US",
                               session_value="zh-CN", header="zh-CN") == i18n.EN
    # session > Accept-Language
    assert i18n.resolve_locale(query=None, cookie=None,
                               session_value="en-US", header="zh-CN") == i18n.EN
    # Accept-Language
    assert i18n.resolve_locale(query=None, cookie=None, session_value=None,
                               header="en-US,zh-CN;q=0.8") == i18n.EN
    # 全都没有 -> 默认
    assert i18n.resolve_locale(query=None, cookie=None, session_value=None,
                               header="de-DE", default=d) == d


def test_translate_fallback_chain():
    # 英文存在
    assert i18n.translate("nav.dashboard", locale="en-US") == "Dashboard"
    assert i18n.translate("nav.dashboard", locale="zh-CN") == "仪表板"
    # 目标语言缺 key -> 回退默认语言（构造一个只存在于默认语言表的 key）
    i18n._TRANSLATIONS[i18n.ZH]["_t.only_zh"] = "仅中文"
    try:
        assert i18n.translate("_t.only_zh", locale="en-US") == "仅中文"
    finally:
        i18n._TRANSLATIONS[i18n.ZH].pop("_t.only_zh", None)
    # 都不存在 -> 返回 key 自身（绝不抛异常 / 绝不返回空）
    assert i18n.translate("nope.nope.nope") == "nope.nope.nope"


def test_translate_placeholder_substitution():
    assert i18n.translate("js.resend_after", locale="zh-CN", n=30) == "30s 后重发"
    assert "30" in i18n.translate("js.resend_after", locale="en-US", n=30)
    # 未提供的占位符原样保留（不静默吞掉）
    assert "{n}" in i18n.translate("js.resend_after", locale="zh-CN")


def test_get_set_locale_roundtrip():
    try:
        assert i18n.set_locale("en-US") == i18n.EN
        assert i18n.get_locale() == i18n.EN
        # 非法值不会把上下文污染成空
        assert i18n.set_locale("!!") == i18n.DEFAULT_LOCALE
    finally:
        i18n.reset_locale()


def test_js_strings_only_js_namespace_and_complete():
    zh = i18n.js_strings("zh-CN")
    en = i18n.js_strings("en-US")
    assert zh and en
    assert all(k.startswith("js.") for k in zh)
    # 英文表必须覆盖默认语言的全部 js key（前端不能出现裸 key）
    missing = set(zh) - set(en)
    assert not missing, f"en-US 缺少 js 文案: {sorted(missing)}"


def test_bridge_script_escapes_script_close_tag():
    """纵深防御：文案里若出现 </script> 不得提前闭合脚本块。

    JSON 不转义 '<'，字典又是长期人工维护的，故桥下发前必须转义。
    """
    i18n._TRANSLATIONS[i18n.ZH]["js._t_xss"] = "</script><img src=x onerror=1>"
    try:
        html = i18n.bridge_script("n1", locale="zh-CN")
        assert "</script><img" not in html
        assert "<\\/script>" in html
    finally:
        i18n._TRANSLATIONS[i18n.ZH].pop("js._t_xss", None)


def test_bridge_script_is_parseable_and_escaped():
    html = i18n.bridge_script("abc123", locale="en-US")
    assert html.startswith('<script nonce="abc123">')
    m = re.search(r"window\.APX_T=(\{.*?\});", html, flags=re.S)
    assert m, "桥脚本未下发 window.APX_T"
    # 必须是合法 JSON（不是 Python repr / 不是未转义字符串）
    data = json.loads(m.group(1))
    assert data["js.loading"] == "Loading…"
    assert "window.apxT=function" in html


# ---------------------------------------------------------------------------
# 端点
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_locale_api_get(client):
    resp = await client.get("/api/locale")
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data["locale"] in i18n.SUPPORTED_LOCALES
    codes = [o["code"] for o in data["supported"]]
    assert "zh-CN" in codes and "en-US" in codes
    assert sum(1 for o in data["supported"] if o["active"]) == 1


@pytest.mark.asyncio
async def test_locale_api_post_requires_csrf(client):
    resp = await client.post("/api/locale", json={"locale": "en-US"})
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_locale_api_post_switch(admin_client):
    resp = await admin_client.post(
        "/api/locale", json={"locale": "en-US"},
        headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data["locale"] == "en-US"
    assert i18n.COOKIE_NAME in resp.headers.get("Set-Cookie", "")


@pytest.mark.asyncio
async def test_locale_api_post_is_rate_limited(admin_client):
    """未登录也可调用的写端点必须限流。"""
    old = core.RATE_LIMITS["ui"]["max"]
    core.RATE_LIMITS["ui"]["max"] = 0
    try:
        resp = await admin_client.post(
            "/api/locale", json={"locale": "en-US"},
            headers={"X-CSRF-Token": CSRF_TOKEN})
        assert resp.status_code == 429
    finally:
        core.RATE_LIMITS["ui"]["max"] = old


@pytest.mark.asyncio
async def test_locale_api_post_rejects_unsupported(admin_client):
    resp = await admin_client.post(
        "/api/locale", json={"locale": "klingon"},
        headers={"X-CSRF-Token": CSRF_TOKEN})
    assert resp.status_code == 400
    data = await resp.get_json()
    assert data["error"] == "unsupported locale"


@pytest.mark.asyncio
async def test_locale_strings_endpoint(client):
    resp = await client.get("/api/locale/strings")
    assert resp.status_code == 200
    data = await resp.get_json()
    assert data["locale"] in i18n.SUPPORTED_LOCALES
    assert "js.loading" in data["strings"]


# ---------------------------------------------------------------------------
# 页面渲染
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_login_page_english_by_header(client):
    resp = await client.get("/login", headers={"Accept-Language": "en-US"})
    assert resp.status_code == 200
    html = await resp.get_data(as_text=True)
    assert "Welcome back, please sign in" in html
    assert 'lang="en-US"' in html


@pytest.mark.asyncio
async def test_login_page_chinese_by_default(client):
    resp = await client.get("/login", headers={"Accept-Language": "de-DE"})
    assert resp.status_code == 200
    html = await resp.get_data(as_text=True)
    assert "欢迎回来，请登录" in html


@pytest.mark.asyncio
async def test_query_param_switches_and_sets_cookie(client):
    resp = await client.get("/models?lang=en-US")
    assert resp.status_code == 200
    html = await resp.get_data(as_text=True)
    assert "Search model name" in html
    assert i18n.COOKIE_NAME in resp.headers.get("Set-Cookie", "")


@pytest.mark.asyncio
async def test_plans_page_english(admin_client):
    resp = await admin_client.get("/plans?lang=en-US")
    assert resp.status_code == 200
    html = await resp.get_data(as_text=True)
    assert "Subscriptions are charged from your balance" in html


@pytest.mark.asyncio
async def test_sidebar_and_navbar_english(admin_client):
    resp = await admin_client.get("/dashboard?lang=en-US")
    assert resp.status_code == 200
    html = await resp.get_data(as_text=True)
    # 侧边栏（固定区）与顶部导航都被翻译
    assert "Overview" in html
    assert "Dashboard" in html


@pytest.mark.asyncio
async def test_forgot_password_page_english(client):
    resp = await client.get("/forgot-password?lang=en-US")
    assert resp.status_code == 200
    html = await resp.get_data(as_text=True)
    assert "Verify by email to reset your password" in html
    assert "Send code" in html


# ---------------------------------------------------------------------------
# 整页文案词典（msgid = 中文原文）
# ---------------------------------------------------------------------------

def test_apply_catalog_passthrough_on_source_locale():
    src = "<div>操作失败</div>"
    assert i18n.apply_catalog(src, i18n.ZH) == src
    assert i18n.apply_catalog(src, i18n.SOURCE_LOCALE) == src


def test_apply_catalog_translates_and_prefers_longest_match():
    # "已删除" 必须先于 "删除" 命中，否则会拼出 "已Delete" 这种半吊子译文
    assert i18n.apply_catalog("已删除", i18n.EN) == "Deleted"
    assert i18n.apply_catalog("删除", i18n.EN) == "Delete"
    assert i18n.apply_catalog("确认转账", i18n.EN) == "Confirm transfer"


def test_apply_catalog_keeps_placeholders_and_unknown_text():
    out = i18n.apply_catalog(
        "确定要删除用户「${username}」吗？此操作不可恢复。", i18n.EN)
    assert "${username}" in out            # 占位符原样保留
    assert "这是一句词典里没有的话" == i18n.apply_catalog(
        "这是一句词典里没有的话", i18n.EN)   # 未命中保持原文


def test_apply_catalog_is_not_confused_by_runtime_data():
    """渲染期数据不受影响：词典只作用在模板源码上（见 loader 层）。"""
    assert i18n.apply_catalog("{{ user.nickname }}", i18n.EN) == "{{ user.nickname }}"


def test_catalog_has_no_single_char_entries():
    """单字条目会误伤复合词（"一" 在源码里出现 100+ 次），一律不收。"""
    bad = [k for k in i18n._TRANSLATIONS.get(i18n.EN, {})
           if len(k) == 1 and "一" <= k <= "鿿"]
    assert bad == [], bad


@pytest.mark.asyncio
async def test_template_variants_do_not_collide_in_jinja_cache(app):
    """Jinja 缓存键必须含 locale：否则同一模板的中/英变体会互相命中。

    顺序很关键：先取中文一次（入缓存），再取英文，再回中文——
    若缓存键不含语言，第三步会拿到英文版本。
    """
    async def render():
        # Quart 的 Jinja 环境是异步的：同步 render() 会去调 asyncio.run 而炸掉。
        # 这里没有请求上下文，context_processor 不会跑，需手动补齐模板用到的全局量。
        tpl = app.jinja_env.get_template("chat.html")
        return await tpl.render_async(
            t=i18n.t,
            locale=i18n.get_locale(),
            locales=i18n.locale_options(),
            html_lang=i18n.get_locale(),
            csp_nonce="",
        )

    i18n.set_locale(i18n.ZH)
    zh = await render()
    i18n.set_locale(i18n.EN)
    en = await render()
    i18n.set_locale(i18n.ZH)
    zh_again = await render()
    i18n.reset_locale()

    assert "暂无消息" in zh
    assert "No messages" in en
    assert zh_again == zh, "缓存串语言：回到 zh-CN 却拿到了英文模板"


@pytest.mark.asyncio
async def test_dashboard_page_is_english(admin_client):
    resp = await admin_client.get("/dashboard?lang=en-US")
    assert resp.status_code == 200
    html = await resp.get_data(as_text=True)
    # 此前 dashboard 是纯中文（没有语言切换入口也没有译文）
    assert "Account balance" in html
    assert "My API Keys" in html
    assert "Operation failed" in html or "Failed to load" in html


@pytest.mark.asyncio
async def test_admin_and_social_pages_translated(admin_client):
    for path, needle in (
        ("/admin/tasks", "Scheduled tasks"),
        ("/admin/pricing", "Billing rules"),
        ("/admin/announcements", "Announcements"),
        ("/community", "Community"),
        ("/settings", "Danger zone"),
    ):
        resp = await admin_client.get(f"{path}?lang=en-US")
        assert resp.status_code == 200, path
        html = await resp.get_data(as_text=True)
        assert needle in html, f"{path} 未翻译（缺 {needle!r}）"


def test_catalog_coverage_is_high():
    """回归护栏：主要页面的中文残留率必须 <1%。

    新增页面/文案后若忘了补词典，这条会先红。
    """
    import glob
    import os

    tmpl_dir = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "templates")
    cjk = re.compile(r"[一-鿿]")

    def strip_noise(s):
        """注释/CSS 不是用户可见文案，不计入覆盖率。"""
        s = re.sub(r"<!--.*?-->", "", s, flags=re.S)
        s = re.sub(r"\{#.*?#\}", "", s, flags=re.S)
        s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
        s = re.sub(r"(?m)^\s*//.*$", "", s)
        s = re.sub(r"(?m)(?<=\s)//.*$", "", s)   # 行尾内联注释（避开 http://）
        return s

    for name in ("dashboard.html", "chat.html", "settings.html",
                 "admin_tasks.html", "community.html", "social_chat.html",
                 "admin_settings.html"):
        path = os.path.join(tmpl_dir, name)
        raw = open(path, encoding="utf-8").read()
        before = len(cjk.findall(strip_noise(raw)))
        after = len(cjk.findall(strip_noise(i18n.apply_catalog(raw, i18n.EN))))
        assert after / before < 0.01, f"{name} 残留 {after}/{before} 个中文字符"


@pytest.mark.asyncio
async def test_lang_switcher_on_pages_without_shared_navbar(admin_client):
    """dashboard / settings / playground / plans / models 是自带内联导航栏的页面，
    不经过 `_navbar.html`，历史上会漏掉切换器 —— 这里守住覆盖。
    """
    for path in ('/dashboard', '/settings', '/playground', '/plans', '/models'):
        resp = await admin_client.get(path)
        assert resp.status_code == 200, path
        html = await resp.get_data(as_text=True)
        assert 'apx-lang-select' in html, f"{path} 缺少语言切换器"


@pytest.mark.asyncio
async def test_bridge_injected_into_html(client):
    resp = await client.get("/login", headers={"Accept-Language": "en-US"})
    html = await resp.get_data(as_text=True)
    assert "window.APX_T=" in html
    assert "Sign in" in html  # js.login 已下发
