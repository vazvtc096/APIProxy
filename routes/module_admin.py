"""模块与配置的运行时管理端点。

**为什么单独一个蓝图**：模块开关如果挂在 `admin` 模块上，就会出现「把 admin
关了之后再也没法把它开回来」的死锁。这个蓝图的 endpoint 前缀 `module_admin`
不属于任何模块，因此**永远注册、永远可达**（门禁查不到归属就放行）。

鉴权复用 `routes/admin._admin_or_403()`（会话 + is_admin 双检），限流复用
`admin_write` 类别——它同样是不可逆操作（关错模块等于让对应功能下线）。
"""
import logging

from quart import Blueprint, jsonify, request, session

from .. import configs
from .. import module_registry as modules
from .. import feature_registry as features
from .. import domains
from ..core import _check_rate_limit

logger = logging.getLogger(__name__)

module_admin_bp = Blueprint('module_admin', __name__)


async def _guard():
    """管理员守卫 + 写操作限流。通过返回 None，否则返回响应。"""
    from .admin import _admin_or_403
    resp = await _admin_or_403()
    if resp:
        return resp
    try:
        allowed, _remaining = _check_rate_limit('admin_write')
    except Exception:
        return None          # 限流自身故障不阻断运维
    if not allowed:
        return jsonify({'error': 'Too many admin write requests, please slow down'}), 429
    return None


@module_admin_bp.route('/api/admin/modules', methods=['GET'])
async def list_modules():
    """所有模块的启用/加载状态与依赖关系。"""
    guard = await _guard()
    if guard:
        return guard
    return jsonify({
        'modules': modules.status(),
        'enabled': sorted(modules.enabled_names()),
        'errors': modules.validation_errors(),
    }), 200


@module_admin_bp.route('/api/admin/modules/<name>/<action>', methods=['POST'])
async def toggle_module(name: str, action: str):
    """启用 / 禁用 / 热重载一个模块。

    * enable  —— 注册蓝图并启动该模块的后台服务
    * disable —— 摘除路由、停服务，并级联禁用依赖它的模块
    * reload  —— 改完代码后重挂路由（不清 app 实例，见 module_registry 文档）

    全部为止，返回受影响模块列表，便于前端一次性刷新。
    """
    guard = await _guard()
    if guard:
        return guard

    actor = session.get('user') or 'admin'
    if action == 'enable':
        ok, msg, affected = modules.set_enabled(name, True, actor=actor)
        if ok:
            # 热启用：立刻把蓝图挂上（否则要等下次重启）
            from ..app import app as _app
            errs = modules.register_blueprints(_app, only=[name] + affected)
            if name in errs:
                return jsonify({'ok': False, 'message': errs[name]}), 500
            modules.start_services([name])
    elif action == 'disable':
        ok, msg, affected = modules.set_enabled(name, False, actor=actor)
        if ok:
            from ..app import app as _app
            for mod_name in affected:
                modules.detach_module_routes(_app, mod_name)
    elif action == 'reload':
        from ..app import app as _app
        ok, msg = modules.reload_module(_app, name)
        affected = [name]
    else:
        return jsonify({'error': f'unknown action: {action}'}), 400

    logger.info(f'[modules] admin {actor} {action} {name} -> ok={ok} ({msg})')
    return jsonify({
        'ok': ok,
        'message': msg,
        'affected': affected,
        'modules': modules.status(),
    }), (200 if ok else 409)


@module_admin_bp.route('/api/admin/config/runtime', methods=['GET'])
async def config_runtime():
    """配置项清单：哪些可热改、哪些需要重启、哪些无法自动重算。"""
    guard = await _guard()
    if guard:
        return guard
    return jsonify({
        'config_path': str(configs.CONFIG_PATH) if configs.CONFIG_PATH else None,
        'reloadable': configs.reloadable_keys(),
        'needs_restart': configs.static_keys(),
        'unmanaged': [k for k in configs.snapshot()
                      if k.isupper() and k not in configs._expressions()
                      and k not in configs._MANUAL_RESOLVERS],
    }), 200


@module_admin_bp.route('/api/admin/config/reload', methods=['POST'])
async def config_reload():
    """重新读取 config.yaml / .env 并热应用。

    请求体可选：
        force_env: bool   同时强制以 .env 为准（默认 false，环境变量优先）
        apply_db:  bool   重放 DB 运维设置覆盖（默认 true）

    返回报告而不是简单的 ok：`needs_restart` 里的键**没有生效**，必须重启，
    前端要显式提示，不能让人以为改成功了。
    """
    guard = await _guard()
    if guard:
        return guard
    body = {}
    try:
        body = await request.get_json(silent=True) or {}
    except Exception:
        body = {}
    report = configs.reload(
        force_env=bool(body.get('force_env')),
        apply_db=body.get('apply_db', True) is not False,
    )
    ok = not report.get('errors')
    if report.get('changed'):
        logger.info(f'[config] 热重载生效：{report["changed"]}')
    if report.get('needs_restart'):
        logger.warning(f'[config] 以下配置需重启才生效：{report["needs_restart"]}')
    return jsonify({'ok': ok, **report}), (200 if ok else 500)


# ---------------------------------------------------------------------------
# 细粒度功能选择
# ---------------------------------------------------------------------------

@module_admin_bp.route('/api/admin/features', methods=['GET'])
async def list_features():
    """全部功能项 + 当前选择表达式 + 空模块列表。"""
    guard = await _guard()
    if guard:
        return guard
    return jsonify({
        'features': features.status(),
        **features.selection_report(),
    }), 200


@module_admin_bp.route('/api/admin/features/<path:pattern>/<action>', methods=['POST'])
async def toggle_features(pattern: str, action: str):
    """批量启停功能。``pattern`` 支持 ``builtin.social.**`` 等批量写法。

    ``a.*.b`` 这类「中间通配」会被 `feature_registry` 明确拒绝（400）。
    禁用导致某模块变空时，自动卸载该模块（摘路由 + 清 sys.modules）。
    """
    guard = await _guard()
    if guard:
        return guard
    if action not in ('enable', 'disable'):
        return jsonify({'error': f'unknown action: {action}'}), 400

    actor = session.get('user') or 'admin'
    try:
        count, changed = features.set_pattern(
            pattern, action == 'enable', actor=actor)
    except features.FeatureError as e:
        return jsonify({'ok': False, 'message': str(e)}), 400

    from ..app import app as _app
    unloaded = modules.sync_after_feature_change(_app)
    logger.info('[features] admin %s %s %s -> %d features, unloaded=%s',
                actor, action, pattern, count, unloaded)
    return jsonify({
        'ok': True,
        'affected_count': count,
        'changed': changed,
        'unloaded_modules': unloaded,
        'features': features.status(),
    }), 200


@module_admin_bp.route('/api/admin/plugins/<plugin_id>/permissions', methods=['GET'])
async def plugin_permissions(plugin_id: str):
    """查看某个插件的实际授权与页面 hook（管理端审计用）。"""
    guard = await _guard()
    if guard:
        return guard
    from ..plugin import get_plugin_manager
    from ..plugin_ui import PAGE_WRAPPERS
    import threading

    mgr = get_plugin_manager()
    meta = mgr.get_meta(plugin_id)
    if meta is None:
        return jsonify({'error': f'插件不存在或未加载：{plugin_id}'}), 404
    instance = mgr.get(plugin_id)
    perms = getattr(instance, 'permissions', None) if instance else None
    with threading.RLock():
        hooks = [{'pattern': h.pattern.pattern, 'priority': h.priority,
                  'description': h.description}
                 for h in PAGE_WRAPPERS if h.plugin_id == plugin_id]
    return jsonify({
        'plugin_id': plugin_id,
        'grants': perms.list() if perms else [],
        'effective': perms.effective_paths() if perms else [],
        'audit': perms.audit_log()[-50:] if perms else [],
        'ui_hooks': hooks,
    }), 200


# ---------------------------------------------------------------------------
# 多域访问
# ---------------------------------------------------------------------------

@module_admin_bp.route('/api/admin/domains', methods=['GET'])
async def list_domains():
    """域名注册表视图（签名密钥只返回是否已配置，绝不回显明文）。"""
    guard = await _guard()
    if guard:
        return guard
    return jsonify({
        'domains': domains.status(),
        'default': domains.DEFAULT_HOST,
        'strict': domains.STRICT,
    }), 200


@module_admin_bp.route('/api/admin/domains/reload', methods=['POST'])
async def domains_reload():
    """从 config.yaml 重新读取域名表（证书轮换无需重启）。"""
    guard = await _guard()
    if guard:
        return guard
    domains.reload()
    return jsonify({
        'ok': True,
        'domains': domains.status(),
        'default': domains.DEFAULT_HOST,
        'strict': domains.STRICT,
    }), 200
