# -*- coding: utf-8 -*-
"""WebFetch 服务端工具：抓取指定 URL 并提取正文文本。

安全约束（SSRF 防护）：
  - 仅允许 http/https；
  - 解析目标主机 IP，拒绝私有 / 回环 / 链路本地 / 保留 / 组播地址；
  - 手动跟随最多 3 次重定向，每次重定向都重新校验；
  - 限制响应体大小与超时；只接受文本类 Content-Type。

环境变量：
  WEBFETCH_TIMEOUT    请求超时秒数（默认 15）
  WEBFETCH_MAX_BYTES  单次读取最大字节（默认 2MB）
  WEBFETCH_MAX_CHARS  返回文本最大字符（默认 8000）
"""
import asyncio
import ipaddress
import logging
import os
import re
import socket
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from .base import Tool, ToolResult

logger = logging.getLogger("apx.tools.webfetch")

_MAX_BYTES = int(os.environ.get("WEBFETCH_MAX_BYTES", str(2 * 1024 * 1024)))
_MAX_CHARS = int(os.environ.get("WEBFETCH_MAX_CHARS", "8000"))
_TIMEOUT = float(os.environ.get("WEBFETCH_TIMEOUT", "15"))
_MAX_REDIRECTS = 3
_UA = "Mozilla/5.0 (compatible; APIProxyWebFetch/1.0)"
_URL_RE = re.compile(r'https?://[^\s<>"\']+')


class _TextExtractor(HTMLParser):
    """极简正文提取：去掉 script/style 等，保留可见文本与 <title>。"""

    _SKIP_TAGS = {"script", "style", "noscript", "svg", "template", "head"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.title = ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        t = (tag or "").lower()
        if t in self._SKIP_TAGS:
            self._skip += 1
        elif t == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        t = (tag or "").lower()
        if t in self._SKIP_TAGS:
            if self._skip:
                self._skip -= 1
        elif t == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data or ""
            return
        if self._skip:
            return
        s = (data or "").strip()
        if s:
            self.parts.append(s)


def _is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
                or a.is_multicast or a.is_unspecified)


def _validate_url(url: str) -> str:
    """校验 URL 是否允许抓取。返回错误信息（空串 = 通过）。"""
    try:
        u = urlparse(url)
    except Exception:
        return "invalid url"
    if u.scheme not in ("http", "https"):
        return "only http/https allowed"
    host = u.hostname
    if not host:
        return "missing host"
    h = host.lower()
    if h == "localhost" or h.endswith(".local") or h.endswith(".internal"):
        return "local host not allowed"
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception as e:
        return f"cannot resolve host: {e}"
    ips = {i[4][0] for i in infos if i and i[4]}
    if not ips:
        return "cannot resolve host"
    for ip in ips:
        if not _is_public_ip(ip):
            return f"blocked non-public address: {ip}"
    return ""


def _extract_url_from_text(text: str) -> str:
    m = _URL_RE.search(text or "")
    return m.group(0).rstrip(").,;:!?\"'") if m else ""


class WebFetchTool(Tool):
    name = "web_fetch"
    description = ("Fetch a URL over HTTP(S) and return its readable text content. "
                   "Use for reading a specific page the user linked or that appeared "
                   "in search results.")
    parameters = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Absolute http(s) URL to fetch."},
            "max_chars": {"type": "integer",
                          "description": "Maximum characters to return.",
                          "default": 8000},
        },
        "required": ["url"],
    }

    async def run(self, url: str = "", max_chars: int = 0, **kwargs) -> ToolResult:
        url = (url or "").strip()
        if not url:
            return ToolResult("WebFetch error: url is required")

        err = await asyncio.to_thread(_validate_url, url)
        if err:
            return ToolResult(f"WebFetch refused: {err}")

        limit = max(500, min(int(max_chars or _MAX_CHARS), 50000))
        cur = url
        body = b""
        ctype = ""
        final_url = cur

        try:
            async with httpx.AsyncClient(
                    timeout=_TIMEOUT,
                    headers={"User-Agent": _UA},
                    follow_redirects=False) as client:
                for _ in range(_MAX_REDIRECTS + 1):
                    err = await asyncio.to_thread(_validate_url, cur)
                    if err:
                        return ToolResult(f"WebFetch refused: {err}")
                    async with client.stream("GET", cur) as resp:
                        if resp.status_code in (301, 302, 303, 307, 308):
                            loc = resp.headers.get("location")
                            if not loc:
                                return ToolResult(f"WebFetch error: HTTP {resp.status_code} without Location")
                            cur = urljoin(cur, loc)
                            continue
                        if resp.status_code >= 400:
                            return ToolResult(f"WebFetch error: HTTP {resp.status_code} for {cur}")
                        ctype = (resp.headers.get("content-type") or "").lower()
                        final_url = cur
                        chunks = []
                        total = 0
                        async for chunk in resp.aiter_bytes():
                            chunks.append(chunk)
                            total += len(chunk)
                            if total >= _MAX_BYTES:
                                break
                        body = b"".join(chunks)[:_MAX_BYTES]
                        break
                else:
                    return ToolResult("WebFetch error: too many redirects")
        except httpx.TimeoutException:
            return ToolResult(f"WebFetch error: timeout after {_TIMEOUT}s")
        except Exception as e:
            return ToolResult(f"WebFetch error: {e}")

        if not (ctype.startswith("text/") or "json" in ctype or "xml" in ctype or not ctype):
            return ToolResult(f"WebFetch refused: unsupported content-type {ctype or 'unknown'}")

        text = body.decode("utf-8", errors="replace")
        if "html" in ctype or "<html" in text[:600].lower():
            ex = _TextExtractor()
            try:
                ex.feed(text)
            except Exception:
                pass
            title = (ex.title or "").strip()
            content = "\n".join(ex.parts)
        else:
            title = ""
            content = text

        content = content.strip()
        if len(content) > limit:
            content = content[:limit] + "\n...[truncated]"
        if not content:
            content = "(empty page)"

        header = f"WebFetch result for {final_url}"
        if title:
            header += f" — {title}"
        return ToolResult(header + "\n\n" + content,
                          {"url": final_url, "title": title, "chars": len(content)})
