# -*- coding: utf-8 -*-
"""挂载点（mount path）支持。

## 要解决的问题

服务被反向代理挂在域名的**子路径**下时（例如 https://example.com/apiproxy/），
浏览器看到的地址是 `/apiproxy/dashboard`，页面里的 `/static/app.css`、
`fetch('/api/user')`、302 的 `Location: /login` 也都带这个前缀；
而应用内部所有路由都是按根路径书写的（`/dashboard`、`/static/...`）。

如果只在代理层做 rewrite，出站内容里的绝对路径仍然是 `/static/...`，
浏览器会去请求 `https://example.com/static/...`（丢前缀）→ 全部 404。

## 做法

一个纯 ASGI 中间件，进出两个方向各处理一次：

- **入站**：把 `scope['path']` 上的前缀剥掉，让内部路由照常匹配；
  不在挂载点下的请求直接 404（而不是悄悄当成根路径访问）。
- **出站**：`Location` 头补前缀；`text/html` 响应体里所有**站内绝对路径**
  补前缀。判定「站内」用 `app.url_map` 里真实存在的首段（`/api`、`/static`、
  `/oauth` …），因此不会误伤 `/plot/1`、`/usr/bin` 这类普通字符串，
  也不会碰用户数据里的任意文本。

不改任何业务代码、不需要在每个模板里加前缀函数，是这套方案的取舍：
零侵入，代价是 HTML 响应会被完整缓冲一次做文本改写（页面级别，可接受）。

## 与主题/CSRF 注入的关系

本中间件在 ASGI 层最外层，看到的是 `security_middleware._inject_csrf` 注入之后的
最终 HTML，所以注入内容里的 `/favicon.svg`、`/static/...` 同样会被补上前缀。
"""
import gzip
import logging
import re
import zlib

# 常见的静态入口：不一定出现在 url_map 里（有的由代理直接服务），但确实属于站内。
_EXTRA_ROOTS = frozenset({"static", "favicon.ico", "favicon.svg", "robots.txt", "manifest.json"})

# 站内绝对路径只可能出现在三处，分别处理，**不改正文文本**
# （否则用户在帖子里写的 "/api/xxx" 会被篡改，这是不可接受的副作用）：
#   1) HTML 属性值：href / src / action / formaction / poster / data-*
#   2) <script> 内的字符串字面量（fetch('/api/x')、location='/login'）
#   3) <style> 内的 url(/static/x)
_ATTR_PATH_RE = re.compile(
    r'(?i)\b(?P<attr>href|src|action|formaction|poster|data-[a-z0-9_-]+)\s*=\s*'
    r'(?P<q>["\'])(?P<p>/(?!/)[^"\']*)(?P=q)'
)
_CSS_URL_RE = re.compile(r'(?i)url\(\s*(?P<q>["\']?)(?P<p>/(?!/)[^)"\'\s]*)(?P=q)\s*\)')
_JS_STRING_RE = re.compile(r'(?P<q>["\'])(?P<p>/(?!/)[^"\'\s<>()`\\]*)(?P=q)')
# 模板字符串：`/api/user/${id}`。反引号是合法的内联 JS 写法，旧实现只认
# 单/双引号，导致挂载点下这类请求全部丢前缀 404。
_JS_TPL_RE = re.compile(r'(?P<q>`)(?P<p>/(?!/)[^`\\]*)(?P=q)')
_SCRIPT_BLOCK_RE = re.compile(r'(?is)(<script\b[^>]*>)(.*?)(</script\s*>)')
_STYLE_BLOCK_RE = re.compile(r'(?is)(<style\b[^>]*>)(.*?)(</style\s*>)')


def collect_roots(app) -> frozenset:
    """从 url_map 提取站内路径的首段集合（如 api / static / oauth / dashboard）。

    用真实路由表而不是硬编码清单：新增路由自动生效，不需要维护。
    """
    roots = set(_EXTRA_ROOTS)
    try:
        for rule in app.url_map.iter_rules():
            path = str(getattr(rule, "rule", rule) or "")
            if not path.startswith("/"):
                continue
            seg = path[1:].split("/", 1)[0]
            if seg and "<" not in seg and ">" not in seg:
                roots.add(seg)
    except Exception as exc:  # noqa: BLE001
        logging.warning(f"[mount] 无法从 url_map 提取路由前缀，回退内置清单：{exc}")
    return frozenset(roots)


def _is_inside(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def rewrite_location(value: str, prefix: str) -> str:
    """给 3xx 的 Location 补前缀（幂等：已带前缀或非站内地址原样返回）。"""
    if not prefix or not value:
        return value
    if not value.startswith("/") or value.startswith("//"):
        return value
    if _is_inside(value, prefix):
        return value
    return prefix + value


def _mapped(path: str, prefix: str, roots, allow_root: bool):
    """返回应改写成的新路径；不需要改动时返回 None。"""
    if _is_inside(path, prefix):
        return None
    if path == "/":
        return (prefix + "/") if allow_root else None
    seg = path[1:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if seg in roots:
        return prefix + path
    return None


def rewrite_html_urls(html: str, prefix: str, roots=frozenset()) -> str:
    """把 HTML 里站内绝对引用补上挂载点前缀。

    只作用于「属性值 / 脚本字符串 / CSS url()」三处，**不碰正文文本**，
    因此帖子、聊天、公告里出现的 "/api/xxx" 这类字面量不会被篡改。
    单个 "/" 只在属性里改写（`href="/"` → `href="/proxy/"`），
    脚本里的 `'/'` 保持原样，避免破坏路径拼接逻辑。
    """
    if not prefix or not html:
        return html

    stash = []

    def _attr(mm):
        new = _mapped(mm.group("p"), prefix, roots, allow_root=True)
        if new is None:
            return mm.group(0)
        return f'{mm.group("attr")}={mm.group("q")}{new}{mm.group("q")}'

    # 1) <script> / <style> 先就地改写（含开标签上的 src/href 属性），再整体暂存成占位符 ——
    #    否则后面的「属性改写」会把 JS 里的 location.href='/' 当成 HTML 属性改掉。
    def _fix_script(m):
        head = _ATTR_PATH_RE.sub(_attr, m.group(1))   # <script src="/static/x.js">
        body, tail = m.group(2), m.group(3)

        def _js(mm):
            new = _mapped(mm.group("p"), prefix, roots, allow_root=False)
            return mm.group(0) if new is None else mm.group("q") + new + mm.group("q")

        body = _JS_STRING_RE.sub(_js, body)
        # 模板字符串同样要补前缀（`/api/user/${id}` → `/proxy/api/user/${id}`）
        body = _JS_TPL_RE.sub(_js, body)

        stash.append(head + body + tail)
        return f"\x00S{len(stash) - 1}\x00"

    # 2) <style>：url(/static/…)
    def _fix_style(m):
        head = _ATTR_PATH_RE.sub(_attr, m.group(1))
        body, tail = m.group(2), m.group(3)

        def _css(mm):
            new = _mapped(mm.group("p"), prefix, roots, allow_root=True)
            return mm.group(0) if new is None else "url(" + mm.group("q") + new + mm.group("q") + ")"

        stash.append(head + _CSS_URL_RE.sub(_css, body) + tail)
        return f"\x00S{len(stash) - 1}\x00"

    try:
        html = _SCRIPT_BLOCK_RE.sub(_fix_script, html)
        html = _STYLE_BLOCK_RE.sub(_fix_style, html)
        html = _ATTR_PATH_RE.sub(_attr, html)
        # 还原脚本/样式块
        html = re.sub(r"\x00S(\d+)\x00", lambda m: stash[int(m.group(1))], html)
        return html
    except Exception as exc:  # noqa: BLE001
        logging.error(f"[mount] HTML 路径改写失败，保持原样：{exc}")
        for i, blk in enumerate(stash):      # 出错时也要把占位符还原，不能吐出空壳
            html = html.replace(f"\x00S{i}\x00", blk)
        return html


def _html_start(status, headers):
    """是否为需要缓冲改写的 HTML 响应。"""
    if status in (204, 304):
        return False
    for key, value in headers:
        if key.lower() == b"content-type":
            return b"text/html" in value.lower()
    return False


class MountPathMiddleware:
    """把应用挂到 `prefix` 下的 ASGI 中间件；`prefix` 为空时是透明直通。"""

    def __init__(self, app, prefix: str = "", roots=None):
        self.app = app
        self.prefix = prefix or ""
        self.roots = roots if roots is not None else frozenset(_EXTRA_ROOTS)

    # ------------------------------------------------------------------ 入站
    async def _reject(self, scope, receive, send):
        """不在挂载点下的请求：HTTP 返回 404，WebSocket 直接关闭。"""
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        body = b'{"error":"NOT_FOUND","message":"Not found under mount path ' + \
               self.prefix.encode("latin-1") + b'"}'
        await send({
            "type": "http.response.start",
            "status": 404,
            "headers": [(b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if not self.prefix or scope.get("type") not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or "/"
        if not _is_inside(path, self.prefix):
            await self._reject(scope, receive, send)
            return

        scope = dict(scope)
        # 剥掉前缀；path 恰好等于前缀时归一为 "/"
        scope["path"] = path[len(self.prefix):] or "/"

        if scope["type"] == "websocket":
            await self.app(scope, receive, send)
            return

        # -------------------------------------------------------------- 出站
        state = {"start": None, "html": False, "chunks": [], "headers": []}

        async def _send(message):
            mtype = message["type"]

            if mtype == "http.response.start":
                headers = list(message.get("headers") or [])
                fixed = []
                for key, value in headers:
                    if key.lower() == b"location":
                        try:
                            value = rewrite_location(value.decode("latin-1"), self.prefix).encode("latin-1")
                        except Exception:  # noqa: BLE001
                            pass
                    fixed.append((key, value))
                state["start"] = {**message, "headers": fixed}
                state["headers"] = fixed
                state["html"] = _html_start(message.get("status", 200), fixed)
                if not state["html"]:
                    await send(state["start"])        # 非 HTML：直接放行，保持流式
                return

            if mtype == "http.response.body":
                if not state["html"]:
                    await send(message)
                    return
                state["chunks"].append(message.get("body") or b"")
                if message.get("more_body"):
                    return
                await self._flush_html(send, state)
                return

            # trailers 等其它消息原样透传
            await send(message)

        await self.app(scope, receive, _send)

    async def _flush_html(self, send, state):
        body = b"".join(state["chunks"])
        state["chunks"] = []
        start = state["start"] or {"type": "http.response.start", "status": 200, "headers": []}

        # 若上游（压缩中间件 / 反代自己的 gzip）压过，先解开再改写，否则改的是压缩字节。
        encoding = ""
        for key, value in state["headers"]:
            if key.lower() == b"content-encoding":
                encoding = value.decode("latin-1").strip().lower()
        if encoding in ("gzip", "x-gzip"):
            try:
                body = gzip.decompress(body)
            except Exception:  # noqa: BLE001
                logging.warning("[mount] gzip 解压失败，按原样返回")
                await send(start)
                await send({"type": "http.response.body", "body": body})
                return
        elif encoding == "deflate":
            try:
                body = zlib.decompress(body)
            except Exception:  # noqa: BLE001
                try:
                    body = zlib.decompress(body, -zlib.MAX_WBITS)
                except Exception:  # noqa: BLE001
                    logging.warning("[mount] deflate 解压失败，按原样返回")
                    await send(start)
                    await send({"type": "http.response.body", "body": body})
                    return

        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            await send(start)
            await send({"type": "http.response.body", "body": body})
            return

        new_text = rewrite_html_urls(text, self.prefix, self.roots)
        data = new_text.encode("utf-8")
        headers = [(k, v) for k, v in state["headers"]
                   if k.lower() not in (b"content-length", b"content-encoding")]
        headers.append((b"content-length", str(len(data)).encode()))
        await send({**start, "headers": headers})
        await send({"type": "http.response.body", "body": data})


def wrap(app, prefix: str = ""):
    """按挂载点包装 ASGI 应用；未配置挂载点时原样返回（零开销）。"""
    if not prefix:
        return app
    roots = collect_roots(app)
    logging.info(f"[mount] 服务挂载于 {prefix}（识别到 {len(roots)} 个站内路径前缀）")
    return MountPathMiddleware(app, prefix, roots)
