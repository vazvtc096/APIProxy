"""插件改页面的**唯一合法通道**：响应包装 + 内存模板片段。

插件绝不接触 ``templates/`` 源码，也没有读写应用源码的权限。它只能：
1. `wrap(path_pattern, fn)` —— 注册一个 HTML 响应包装器，在响应发出前改写
   已渲染好的 HTML（字符串进、字符串出）；
2. `inject(anchor, html)` —— 在指定锚点前/后插入一段自己的片段；
3. `install_template(name, source)` / `render(name, **ctx)` —— 在**内存里**
   用 Jinja 渲染自建片段，不落盘、不覆盖应用模板。

所有操作都要求 `ui.page.wrap` / `ui.template.install` 权限；没有权限的注册
会被直接拒绝，而不是在响应期静默失败。插件卸载时该插件的所有 hook 一并
移除，不留残余。

安全边界
--------
* 只处理 ``Content-Type: text/html`` 响应，JSON/API 响应不受影响；
* 注入内容由插件提供，因此**不做 HTML 净化**的承诺——插件本来就是可信代码，
  但要限制它只能插入到白名单锚点（``</body>`` / ``</head>`` / ``#app`` 等），
  避免把整页结构替换掉；
* 包装器抛异常只记日志并跳过该 hook，**不能**让主页面 500。
"""
from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass
from typing import Callable

logger = logging.getLogger(__name__)

__all__ = [
    'PageHook',
    'PAGE_WRAPPERS',
    'PluginUI',
    'apply_page_wrappers',
    'install_jinja_hook',
    'unregister_plugin_ui',
    'render_template_fragment',
]


@dataclass(frozen=True)
class PageHook:
    plugin_id: str
    pattern: re.Pattern
    callback: Callable[[str, dict], str]
    priority: int = 0
    description: str = ''


PAGE_WRAPPERS: list[PageHook] = []
_LOCK = threading.RLock()

# 允许注入的锚点。禁止任意 HTML 片段选择器——那等于让插件重写整页 DOM。
_ANCHORS = {
    'head_end': '</head>',
    'body_end': '</body>',
    'body_start': '<body>',
    'app_start': '<div id="app"',
}

_TEMPLATES: dict[str, dict] = {}      # (plugin_id, name) -> {'source': str}


class PluginUI:
    """绑定到某个插件的权限化 UI API。"""

    def __init__(self, plugin_id: str, permissions):
        self.plugin_id = plugin_id
        self.permissions = permissions

    def _require(self, perm: str) -> None:
        self.permissions.require(perm, operation=f'ui:{perm}')

    def wrap(self, path_pattern: str, callback: Callable[[str, dict], str],
             *, priority: int = 0, description: str = '') -> None:
        """注册页面包装器。

        ``path_pattern`` 是正则（对请求路径匹配），``callback(html, ctx) -> html``。
        多个包装器按 priority 升序执行，允许后面的看到前面改过的内容。
        """
        self._require('ui.page.wrap')
        try:
            compiled = re.compile(path_pattern)
        except re.error as e:
            raise ValueError(f'非法路径模式：{e}')
        hook = PageHook(self.plugin_id, compiled, callback, priority, description)
        with _LOCK:
            PAGE_WRAPPERS.append(hook)
            PAGE_WRAPPERS.sort(key=lambda h: (h.priority, h.plugin_id))
        logger.info('插件 %s 注册页面包装：%s', self.plugin_id, path_pattern)

    def inject(self, path_pattern: str, anchor: str, html: str,
               *, where: str = 'before', priority: int = 0) -> None:
        """在白名单锚点插入片段（``where`` = before / after）。"""
        self._require('ui.fragment.inject')
        token = _ANCHORS.get(anchor)
        if not token:
            raise ValueError(f'不支持的锚点：{anchor}（可用：{", ".join(_ANCHORS)}）')
        if where not in ('before', 'after'):
            raise ValueError('where 只能是 before / after')
        if not isinstance(html, str) or len(html) > 20000:
            raise ValueError('片段必须是字符串且不超过 20000 字符')

        def _injector(body: str, _ctx: dict) -> str:
            idx = body.find(token)
            if idx < 0:
                return body
            if where == 'before':
                return body[:idx] + html + body[idx:]
            end = idx + len(token)
            return body[:end] + html + body[end:]

        self.wrap(path_pattern, _injector, priority=priority,
                  description=f'inject {anchor} {where}')

    def install_template(self, name: str, source: str) -> None:
        """注册内存模板片段（不写任何文件）。"""
        self._require('ui.template.install')
        if not name or not re.match(r'^[A-Za-z0-9_\-]+$', name):
            raise ValueError('模板名只能是字母数字、下划线、连字符')
        if not isinstance(source, str) or len(source) > 100000:
            raise ValueError('模板内容必须是字符串且不超过 100000 字符')
        with _LOCK:
            _TEMPLATES[(self.plugin_id, name)] = {'source': source}

    def render(self, name: str, **ctx) -> str:
        """渲染自己安装的模板片段。"""
        self._require('ui.template.install')
        with _LOCK:
            entry = _TEMPLATES.get((self.plugin_id, name))
        if not entry:
            raise KeyError(f'模板不存在：{name}')
        return render_template_fragment(entry['source'], **ctx)

    def list_hooks(self) -> list[dict]:
        with _LOCK:
            return [{'plugin': h.plugin_id, 'pattern': h.pattern.pattern,
                     'priority': h.priority, 'description': h.description}
                    for h in PAGE_WRAPPERS if h.plugin_id == self.plugin_id]


def apply_page_wrappers(path: str, html: str, ctx: dict | None = None) -> str:
    """对一段 HTML 依次应用所有匹配的插件包装器（失败只跳过该 hook）。"""
    with _LOCK:
        hooks = list(PAGE_WRAPPERS)
    for hook in hooks:
        if not hook.pattern.search(path or ''):
            continue
        try:
            result = hook.callback(html, dict(ctx or {}))
            if isinstance(result, str):
                html = result
        except Exception as e:
            logger.warning('插件 %s 的页面包装失败（已跳过）：%s', hook.plugin_id, e)
    return html


def unregister_plugin_ui(plugin_id: str) -> int:
    """插件卸载时清掉它的全部 hook 与模板。返回清掉的 hook 数。"""
    global PAGE_WRAPPERS
    removed = 0
    with _LOCK:
        before = len(PAGE_WRAPPERS)
        PAGE_WRAPPERS = [h for h in PAGE_WRAPPERS if h.plugin_id != plugin_id]
        removed = before - len(PAGE_WRAPPERS)
        for key in [k for k in _TEMPLATES if k[0] == plugin_id]:
            _TEMPLATES.pop(key, None)
    return removed


def render_template_fragment(source: str, **ctx) -> str:
    """用 Jinja 渲染内存模板片段（无文件 loader，杜绝读源码）。"""
    from jinja2 import Environment, BaseLoader, select_autoescape
    env = Environment(
        loader=BaseLoader(),
        autoescape=select_autoescape(['html', 'xml']),
        enable_async=False,
    )
    return env.from_string(source).render(**ctx)


def install_jinja_hook(app):
    """把页面包装器挂到 app 的 after_request。

    放在 create_app 里显式调用，而不是 import 期自动执行——避免测试重复注册。
    """
    from quart import request

    @app.after_request
    async def _plugin_page_wrap(response):
        try:
            if response.mimetype != 'text/html':
                return response
            body = await response.get_data()
            if not body:
                return response
            text = body.decode('utf-8', 'replace')
            changed = apply_page_wrappers(request.path, text,
                                          {'status': response.status_code})
            if changed != text:
                response.set_data(changed.encode('utf-8'))
        except Exception as e:  # pragma: no cover - 包装失败不能让页面 500
            logger.debug('plugin UI hook failed: %s', e)
        return response
