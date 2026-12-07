# -*- coding: utf-8 -*-
"""服务端工具接地（server-side tool grounding）。

请求若携带网关可代为执行的「服务端工具」，则由网关先执行、把结果拼成 system
上下文注入 messages，再把这些工具从转发给上游的 tools 里剥离（避免上游不认识而 400）。
不带服务端工具的请求原样返回，零影响。

支持的工具：
  - WebSearch：apx_web_search / web_search_preview / web_search_20250305 / function:web_search
  - WebFetch ：apx_web_fetch / web_fetch / web_fetch_preview / function:web_fetch

环境变量开关（默认开启）：
  APX_WEBSEARCH_ENABLED=0   关闭 WebSearch 接地（工具仍剥离，但不执行）
  APX_WEBFETCH_ENABLED=0    关闭 WebFetch 接地
"""
import logging
import os
import re

from .websearch import WebSearchTool
from .webfetch import WebFetchTool

logger = logging.getLogger("apx.tools.grounding")

# 网关自行处理的工具类型集合（含 OpenAI / Anthropic 原生类型）
SEARCH_TOOL_TYPES = {
    "apx_web_search",        # 本网关自定义
    "web_search_preview",    # OpenAI 原生（o 系列）
    "web_search_20250305",   # Anthropic 原生
}
FETCH_TOOL_TYPES = {
    "apx_web_fetch",         # 本网关自定义
    "web_fetch",             # 常见命名
    "web_fetch_preview",
}
SERVER_TOOL_TYPES = SEARCH_TOOL_TYPES | FETCH_TOOL_TYPES

_URL_RE = re.compile(r'https?://[^\s<>"\']+')


def _env_enabled(name: str, default: bool = True) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() not in ("0", "false", "no", "off", "")


def _search_enabled() -> bool:
    return _env_enabled("APX_WEBSEARCH_ENABLED", True)


def _fetch_enabled() -> bool:
    return _env_enabled("APX_WEBFETCH_ENABLED", True)


def _tool_kind(t: dict) -> str:
    ttype = t.get("type")
    if ttype in FETCH_TOOL_TYPES:
        return "fetch"
    if ttype in SEARCH_TOOL_TYPES:
        return "search"
    if ttype == "function":
        name = (t.get("function") or {}).get("name")
        if name == "web_fetch":
            return "fetch"
        if name == "web_search":
            return "search"
    return ""


def _detect_server_tools(tools):
    found = []
    for t in tools or []:
        if not isinstance(t, dict):
            continue
        if _tool_kind(t):
            found.append(t)
    return found


def _derive_query(messages) -> str:
    """从最后一条用户消息推导检索词。"""
    for m in reversed(messages or []):
        if not isinstance(m, dict):
            continue
        if m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, str) and c.strip():
            return c.strip()
        if isinstance(c, list):
            for p in c:
                if isinstance(p, dict) and p.get("type") == "text" and p.get("text", "").strip():
                    return p["text"].strip()
    return ""


def _tool_query(t: dict) -> str:
    """从单个服务端工具对象里尝试取出显式 query。"""
    fn = t.get("function") or {}
    q = t.get("query") or fn.get("query")
    if isinstance(q, str) and q.strip():
        return q.strip()
    params = fn.get("parameters")
    if isinstance(params, dict):
        qp = params.get("query")
        if isinstance(qp, str) and qp.strip():
            return qp.strip()
    return ""


def _tool_url(t: dict) -> str:
    """从单个服务端工具对象里尝试取出显式 url。"""
    fn = t.get("function") or {}
    u = t.get("url") or fn.get("url")
    if isinstance(u, str) and u.strip():
        return u.strip()
    params = fn.get("parameters")
    if isinstance(params, dict):
        up = params.get("url")
        if isinstance(up, str) and up.strip():
            return up.strip()
    return ""


def _derive_url(messages) -> str:
    """从最后一条用户消息里找第一个 http(s) URL。"""
    for m in reversed(messages or []):
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        c = m.get("content")
        texts = []
        if isinstance(c, str):
            texts = [c]
        elif isinstance(c, list):
            texts = [p.get("text", "") for p in c
                     if isinstance(p, dict) and p.get("type") == "text"]
        for tx in texts:
            m2 = _URL_RE.search(tx or "")
            if m2:
                return m2.group(0).rstrip(").,;:!?\"'")
    return ""


async def ground_server_tools(req_data: dict) -> dict:
    """入口：就地（浅拷贝）接地服务端工具，返回（可能修改后的）req_data。

    仅在检测到服务端工具且执行成功时修改 messages / tools；否则原样返回。
    """
    if not isinstance(req_data, dict):
        return req_data
    tools = req_data.get("tools")
    server_tools = _detect_server_tools(tools)
    if not server_tools:
        return req_data

    messages = req_data.get("messages") or []
    contexts = []

    # ---- WebFetch ----
    if _fetch_enabled() and any(_tool_kind(t) == "fetch" for t in server_tools):
        urls = []
        for t in server_tools:
            if _tool_kind(t) != "fetch":
                continue
            u = _tool_url(t)
            if u:
                urls.append(u)
        if not urls:
            u = _derive_url(messages)
            if u:
                urls.append(u)
        fetch_tool = WebFetchTool()
        for u in urls[:3]:  # 单次请求最多抓 3 个页面
            try:
                res = await fetch_tool.run(url=u)
                if res and res.content:
                    contexts.append(res.content)
            except Exception as e:  # pragma: no cover - 抓取失败不阻断主请求
                logger.warning("webfetch grounding failed for %r: %s", u, e)

    # ---- WebSearch ----
    if _search_enabled() and any(_tool_kind(t) == "search" for t in server_tools):
        num_results = int((tools and tools[0].get("num_results")) or 5)
        queries = []
        for t in server_tools:
            if _tool_kind(t) != "search":
                continue
            q = _tool_query(t) or _derive_query(messages)
            if q:
                queries.append(q)
        search_tool = WebSearchTool()
        for q in queries[:3]:  # 单次请求最多并联 3 个检索
            try:
                res = await search_tool.run(query=q, num_results=num_results)
                if res and res.content:
                    contexts.append(res.content)
            except Exception as e:  # pragma: no cover
                logger.warning("websearch grounding failed for %r: %s", q, e)

    if not contexts:
        # 未取到内容（如缺 url/query、抓取失败）：仍剥离服务端工具，
        # 避免上游不认识自定义类型而 400；不注入空上下文。
        new_req = dict(req_data)
        remaining = [t for t in (tools or []) if t not in server_tools]
        if remaining:
            new_req["tools"] = remaining
        else:
            new_req.pop("tools", None)
        return new_req

    system_ctx = ("You have access to the following server-side tool results "
                  "(web search and/or web fetch). Use them to inform your answer "
                  "when relevant. When you use fetched page content, cite its URL. "
                  "Do not mention the tooling itself.\n\n"
                  + "\n\n".join(contexts))
    new_messages = [{"role": "system", "content": system_ctx}] + list(messages)

    # 浅拷贝 req_data，避免污染调用方原始请求对象
    new_req = dict(req_data)
    new_req["messages"] = new_messages
    remaining = [t for t in (tools or []) if t not in server_tools]
    if remaining:
        new_req["tools"] = remaining
    else:
        new_req.pop("tools", None)
    return new_req
