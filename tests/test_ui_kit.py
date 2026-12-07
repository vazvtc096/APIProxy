"""UI Kit（全站注入层）回归护栏。

覆盖：注入文本自身的结构完整性、中间件接线、i18n 文案齐备，以及
``_inject_csrf`` 的字符串插入位置（样式必须在所有模板 <style> 之后，脚本必须带 nonce）。

不启动真实服务/数据库：注入位置用与中间件同一套字符串逻辑做离线模拟。
"""
import re
from pathlib import Path

from APIProxy import i18n, ui_kit


def test_ui_css_is_wellformed():
    css = ui_kit.UI_CSS
    assert css.count("{") == css.count("}"), "UI_CSS 花括号不平衡"
    assert "</style" not in css.lower(), "UI_CSS 不能提前闭合 <style>"
    assert "</script" not in css.lower()
    for token in ("--apx-sq-svg", "corner-shape", ".apx-field", ".apx-fl-label",
                  ".apx-otp-cell", ".apx-pw-fill", ".apx-tilt", ".pg-msg",
                  ".apx-picker-row", ".apx-hol-chip", "prefers-reduced-motion"):
        assert token in css, f"UI_CSS 缺少 {token}"


def test_ui_dark_css_is_wellformed():
    css = ui_kit.UI_DARK_CSS
    assert css.count("{") == css.count("}"), "UI_DARK_CSS 花括号不平衡"
    assert "</style" not in css.lower()
    # 组件级暗色覆盖必须挂在 html[data-theme="dark"] 下，否则会污染亮色
    for selector in re.findall(r"([^{}]+)\{", css):
        assert 'html[data-theme="dark"]' in selector, f"暗色规则缺少主题前缀: {selector.strip()}"


def test_ui_js_is_wellformed():
    js = ui_kit.UI_JS.strip()
    assert js.startswith("<script>") and js.rstrip().endswith("</script>")
    body = js[len("<script>"):-len("</script>")]
    assert "</script" not in body.lower(), "UI_JS 内部不能出现 </script 字面量"
    assert "<style" not in body.lower()
    for token in ("__apxUIKitInstalled", "floatLabel", "buildOtp", "pwScore",
                  "initTilt", "animateNumber", "initPlayground", "apxT",
                  "MutationObserver", "paste"):
        assert token in body, f"UI_JS 缺少 {token}"


def test_middleware_wires_ui_kit():
    """防止以后有人把注入点删掉：接线缺一不可。"""
    from APIProxy.middleware import security_middleware as sm
    src = Path(sm.__file__).read_text(encoding="utf-8")
    assert "from ..ui_kit import" in src and "UI_CSS" in src
    assert "UI_STEPUP_CSS" in src, "二次验证弹窗样式未接线"
    assert "UI_STEPUP_JS" in src, "二次验证弹窗脚本未接线"
    assert "UI_BASE_JS" in src, "挂载点运行时前缀未接线"
    assert "+ UI_DARK_CSS" in src, "暗色组件覆盖须并入 adoptedStyleSheets"
    assert "+ UI_JS" in src
    assert "head_end" in src and "ui_style" in src
    # bootstrap 必须在拼接后的 _THEME_DARK_CSS 上做 json.dumps
    assert src.index("+ UI_DARK_CSS") < src.index("json.dumps(_THEME_DARK_CSS)")


def test_step_up_ui_asset_contents():
    """弹窗脚本必须暴露页面要用的两个入口，且不出现裸 </script> 破坏注入。"""
    from APIProxy import ui_kit
    js = ui_kit.UI_STEPUP_JS
    assert "window.apxStepUp" in js
    assert "window.apxStepUpFetch" in js
    assert js.count("</script>") == 1
    # 三因子入口齐备
    for token in ("pay_password", "totp_code", "passkey"):
        assert token in js


def test_mount_prefix_injected():
    """挂载点前缀必须以可替换占位符形式进入 UI_BASE_JS。"""
    from APIProxy import ui_kit
    from APIProxy.middleware import security_middleware as sm
    assert "__APX_MOUNT_PREFIX__" in ui_kit.UI_BASE_JS
    assert "_mount_prefix_js" in Path(sm.__file__).read_text(encoding="utf-8")


def test_injection_order_and_nonce():
    """离线模拟 _inject_csrf：UI CSS 在模板样式之后、UI JS 在 </body> 前且带 nonce。"""
    html = (
        "<!DOCTYPE html><html><head><title>x</title>"
        "<style>.card{border-radius:8px}</style></head><body>"
        "<div class='card'><form><div class='form-group'>"
        "<label class='form-label'>邮箱</label>"
        "<input type='text' class='form-input' id='e' placeholder='请输入邮箱'>"
        "</div><input type='text' id='regCode' maxlength='6'>"
        "<input type='password' id='regPassword' autocomplete='new-password'>"
        "</form></div><span class='balence-amount'>¥0.00</span></body></html>"
    )
    nonce = "nonce123"
    head_extra = '<script>window.apxT=function(k,fb){return fb};</script>'.replace(
        "<script>", '<script nonce="' + nonce + '">'
    )
    head_match = re.search(r"<head\b[^>]*>", html, flags=re.IGNORECASE)
    html = html[:head_match.end()] + "\n  " + head_extra + html[head_match.end():]

    ui_style = '\n<style nonce="' + nonce + '">' + ui_kit.UI_CSS + "</style>\n"
    head_end = html.lower().rfind("</head>")
    assert head_end > html.find("<style>.card"), "</head> 位置异常"
    html = html[:head_end] + ui_style + html[head_end:]

    body_pos = html.lower().rfind("</body>")
    injected = ("<script>window.__x=1;</script>" + ui_kit.UI_JS).replace(
        "<script>", '<script nonce="' + nonce + '">'
    )
    html = html[:body_pos] + "\n" + injected + html[body_pos:]

    # 1) 全局 CSS 必须排在所有模板样式之后，才能收口圆角/阴影
    assert html.find(".card{border-radius:8px}") < html.find("--apx-sq-svg")
    assert html.find("--apx-sq-svg") < html.lower().rfind("</head>")
    # 2) 全局 JS 在 </body> 前
    assert html.find("__apxUIKitInstalled") < html.lower().rfind("</body>")
    # 3) 所有注入的 script / style 都带 nonce（CSP 无 unsafe-inline）
    assert html.count("<script") == html.count('<script nonce="' + nonce + '">')
    assert html.count('<style nonce="' + nonce + '">') == 1  # 模板自带的 <style> 无需 nonce
    assert ui_kit.UI_CSS.count("{") == ui_kit.UI_CSS.count("}")


def test_ui_i18n_keys_present_in_both_locales():
    keys = (
        "js.ui.otp_hint", "js.ui.pw_prefix", "js.ui.pw_4", "js.ui.pw_tip0",
        "js.ui.pg_sample1", "js.ui.pg_copy", "js.ui.hol_add", "js.ui.hol_yearly",
        "js.ui.hol_empty", "js.ui.sch_start",
    )
    zh = i18n.js_strings("zh-CN")
    en = i18n.js_strings("en-US")
    for k in keys:
        assert k in zh, f"中文字典缺 {k}"
        assert k in en, f"英文字典缺 {k}"
    assert zh["js.ui.pw_4"] != en["js.ui.pw_4"]


def test_admin_pricing_uses_native_pickers():
    """时段/节假日必须走原生选择器，且保留 textarea 作为保存数据载体。"""
    raw = (Path(__file__).resolve().parent.parent / "templates" / "admin_pricing.html").read_text(
        encoding="utf-8"
    )
    assert 'id="sch-start" step="1"' in raw and 'type="time"' in raw
    assert 'id="sch-end" step="1"' in raw
    assert 'type="date" id="holDate"' in raw
    assert 'id="holText"' in raw and "initHolidayPicker()" in raw
    assert "normTime(" in raw
