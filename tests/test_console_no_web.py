"""安全边界护栏：运维控制台（core_console / console_routes）不得有 Web 页面入口。

运维命令是集群内部通道，只接受带内部密钥 / Debug Console 密钥的程序化调用；
一旦给它做浏览器页面，就等于把高危命令暴露到 CSRF / XSS 可达的面上。
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_no_console_page_template():
    """任何模板都不得引用运维 Console 的 HTTP 接口。"""
    hits = []
    for path in (ROOT / "templates").rglob("*.html"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if "/api/console/exec" in text or "/api/console/help" in text \
                or "/internal/console" in text:
            hits.append(path.name)
    assert hits == [], f"运维 Console 被做成了 Web 页面：{hits}"


def test_console_routes_render_no_html():
    """console_routes 本身只返回 JSON，不渲染页面。"""
    src = (ROOT / "routes" / "console_routes.py").read_text(encoding="utf-8")
    assert "render_template" not in src


def test_no_console_page_route():
    """不存在 /console 这样的浏览器页面路由。"""
    src = (ROOT / "routes" / "console_routes.py").read_text(encoding="utf-8")
    assert '@console_bp.route("/console"' not in src
    assert '@console_bp.route(\'/console\'' not in src


def test_no_dc_admin_web_pages():
    """DC 相关的管理类 HTTP 接口不得做成 Web 页面（既有独立 Web 终端不在此列）。"""
    hits = []
    for path in (ROOT / "templates").rglob("*.html"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if "/api/debug-console/" in text or "/api/admin/debug-console-keys" in text:
            hits.append(path.name)
    assert hits == [], f"DC 管理接口被做成了 Web 页面：{hits}"
