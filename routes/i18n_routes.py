# -*- coding: utf-8 -*-
"""语言（i18n）读写端点 + 前端切换器后端。

- ``GET  /api/locale``          当前语言、支持列表（无需登录）
- ``POST /api/locale``          切换语言：写 session + cookie（需 CSRF）
- ``GET  /api/locale/strings``  js.* 文案字典（前端免刷新切换用，无需登录）

设计说明：
- 语言偏好**不落库**——只是 UI 偏好，cookie(1 年) 足够，避免为它新增列/迁移。
- 切换是"偏好"而非权限操作，但仍走 CSRF（POST 会改 session），与项目其余
  POST 端点一致；失败时前端降级为「只刷新页面」。
- 未登录也可用（登录页、注册页都要能切换）。
"""
import logging

from quart import Blueprint, request, jsonify, session

from .. import i18n
from ..core import _check_rate_limit

logger = logging.getLogger(__name__)

i18n_bp = Blueprint('i18n', __name__)


@i18n_bp.route('/api/locale', methods=['GET'])
async def get_locale_api():
    """返回当前语言与可选语言列表。"""
    return jsonify({
        'locale': i18n.get_locale(),
        'default': i18n.DEFAULT_LOCALE,
        'supported': [
            {'code': o['code'], 'name': o['name'], 'active': o['active']}
            for o in i18n.locale_options()
        ],
    })


@i18n_bp.route('/api/locale', methods=['POST'])
async def set_locale_api():
    """切换语言：写 session 与 cookie。

    body: ``{"locale": "en-US"}``（也可放在 JSON 的 ``lang`` 字段）。
    """
    # 未登录也可调用（登录页/注册页要能切语言），故必须限流（按 IP/session）
    allowed, _remaining = _check_rate_limit('ui')
    if not allowed:
        return jsonify({'error': 'too many requests'}), 429

    data = await request.get_json(silent=True) or {}
    raw = data.get('locale') or data.get('lang') or ''
    loc = i18n.normalize_locale(raw, None)
    if not loc:
        return jsonify({
            'error': 'unsupported locale',
            'supported': list(i18n.SUPPORTED_LOCALES),
        }), 400
    try:
        session[i18n.SESSION_KEY] = loc
    except Exception as e:  # 会话不可用时仍可用 cookie 生效
        logger.warning(f"i18n: cannot persist locale in session: {e}")
    i18n.set_locale(loc)
    resp = jsonify({'locale': loc, 'ok': True})
    i18n.persist_locale(resp, loc)
    return resp


@i18n_bp.route('/api/locale/strings', methods=['GET'])
async def get_locale_strings():
    """返回 js.* 文案字典（供前端不刷新切语言时重新取文案）。"""
    return jsonify({
        'locale': i18n.get_locale(),
        'strings': i18n.js_strings(),
    })
