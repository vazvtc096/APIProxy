# -*- coding: utf-8 -*-
"""站内回跳地址的安全处理。

登录、OIDC 回调、OAuth 授权都需要「办完事回到用户原本要去的页面」。
`next` 参数完全由客户端可控，必须严格限制成**站内相对路径**，
否则就是标准的开放重定向（open redirect）漏洞：

    /login?next=https://evil.example/phish      ← 绝对地址，禁止
    /login?next=//evil.example/phish            ← 协议相对，禁止
    /login?next=/\\evil.example                 ← 反斜杠绕过，禁止
    /login?next=/dashboard                      ← 允许

同时拒绝控制字符与超长输入（避免响应头注入与日志污染）。
"""

__all__ = ['safe_next', 'current_path_with_query', 'login_redirect_url']

_MAX_LEN = 2000


def safe_next(raw, default: str = '') -> str:
    """把客户端传入的 next 规范成安全的站内路径；不合法返回 default。"""
    if not isinstance(raw, str):
        return default
    path = raw.strip()
    if not path or len(path) > _MAX_LEN:
        return default
    # 只接受站内相对路径
    if not path.startswith('/'):
        return default
    # 协议相对（//host）与反斜杠变体都不是站内路径
    if path.startswith('//') or path.startswith('/\\'):
        return default
    if '\\' in path:
        return default
    # 控制字符与空白（响应头注入 / 解析歧义）
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in path):
        return default
    if any(ch in ' \t\r\n' for ch in path):
        return default
    return _strip_mount(path)


def _strip_mount(path: str) -> str:
    """剥掉挂载点前缀：内部路由一律按根路径书写，回跳时由中间件重新补前缀。

    客户端可能传 `/apiproxy/dashboard`（浏览器地址栏里看到的样子），
    而应用内部只认 `/dashboard`。
    """
    try:
        from .configs import MOUNT_PATH
    except Exception:
        return path
    prefix = str(MOUNT_PATH or '')
    if not prefix:
        return path
    if path == prefix:
        return '/'
    if path.startswith(prefix + '/'):
        return path[len(prefix):]
    return path


def current_path_with_query(request) -> str:
    """当前请求的「路径 + 查询串」，用作 next（不含 scheme/host）。"""
    try:
        path = request.path or '/'
        qs = request.query_string or b''
        if isinstance(qs, bytes):
            qs = qs.decode('utf-8', 'replace')
        return f"{path}?{qs}" if qs else path
    except Exception:
        return '/'


def login_redirect_url(request) -> str:
    """生成「去登录并带回跳」的地址。"""
    from urllib.parse import quote
    nxt = safe_next(current_path_with_query(request), '')
    if not nxt:
        return '/login'
    return f'/login?next={quote(nxt, safe="/?=&")}'
