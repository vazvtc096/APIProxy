"""
Debug Console 远程控制台模块
最高权限级别，相当于 SYSTEM/root
使用 TLS 1.3 加密传输，密钥认证
"""

import asyncio
import ssl
import os
import base64
import json
import logging
import datetime
import sqlite3
from pathlib import Path

# 配置
DEBUG_CONSOLE_PORT = 5001
DEBUG_CONSOLE_KEY_LENGTH = 16  # 128位 = 16字节
# 数据库路径必须与主应用一致：历史实现在此硬编码 users.db，忽略了 DB_PATH
# 配置项/环境变量，一旦部署自定义数据库位置，TCP Debug Console 服务就会连到另一个库。
# configs.py 只依赖标准库，此处导入不会引入循环依赖。
try:
    from .configs import DB_PATH
    from . import money as _money
except Exception:  # 允许脱离包上下文单文件运行
    DB_PATH = os.path.join(os.path.dirname(__file__), 'users.db')
    import money as _money
CERT_DIR = os.path.join(os.path.dirname(__file__), 'certs')


def _get_conn():
    """获取数据库连接（SQLite / PostgreSQL，经 db 抽象层统一）"""
    from . import db
    return db.get_conn()

def _get_user_by_identifier(identifier: str) -> dict | None:
    """通过用户名或 UID 查找用户
    自动检测标识符类型：12位十六进制视为 UID，否则视为用户名
    """
    conn = _get_conn()
    try:
        with conn:
            cur = conn.cursor()
            # 先尝试按 UID 查找（12位十六进制）
            if len(identifier) == 12 and all(c in '0123456789abcdef' for c in identifier.lower()):
                cur.execute("SELECT * FROM users WHERE uid = ?", (identifier,))
                user = cur.fetchone()
                if user:
                    return dict(user)
            # 再按用户名查找
            cur.execute("SELECT * FROM users WHERE user_name = ?", (identifier,))
            user = cur.fetchone()
            return dict(user) if user else None
    finally:
        conn.close()


def _ensure_config_table():
    """确保 system_config 表存在"""
    conn = _get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS system_config (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()
    finally:
        conn.close()


def _get_config(key: str, default=None) -> str | None:
    """获取系统配置"""
    _ensure_config_table()
    conn = _get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("SELECT value FROM system_config WHERE key = ?", (key,))
            row = cur.fetchone()
            return row['value'] if row else default
    finally:
        conn.close()


def _set_config(key: str, value: str):
    """设置系统配置"""
    _ensure_config_table()
    conn = _get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO system_config (key, value, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
            """, (key, value))
            conn.commit()
    finally:
        conn.close()


def _console_endpoint_desc() -> str:
    """人类可读的 IPC 端点描述（供 status 输出）。"""
    try:
        from . import local_ipc as _ipc
        info = _ipc.endpoint_info()
        if info.get('transport') == 'unix':
            return f"unix:{info['path']}"
        return f"tcp://{info['host']}:{info['port']} (loopback)"
    except Exception as e:
        return f"(unknown: {e})"


def _console_key_file_hint() -> str:
    try:
        from . import local_ipc as _ipc
        return os.path.join(_ipc.data_dir(), _ipc.KEY_FILE)
    except Exception:
        return "(unknown)"


def generate_debug_console_key() -> str:
    """生成 Debug Console 密钥（128位，base64编码）"""
    key_bytes = os.urandom(DEBUG_CONSOLE_KEY_LENGTH)
    key_b64 = base64.b64encode(key_bytes).decode('ascii')
    _set_config('debug_console_key', key_b64)
    logging.info(f"Debug Console key regenerated")
    return key_b64


def get_debug_console_key() -> str:
    """获取 Debug Console 密钥，如果不存在则生成"""
    key = _get_config('debug_console_key')
    if not key:
        key = generate_debug_console_key()
    return key


def generate_tls_cert():
    """生成自签名 TLS 证书"""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    
    os.makedirs(CERT_DIR, exist_ok=True)
    
    cert_path = os.path.join(CERT_DIR, 'debug_console_cert.pem')
    key_path = os.path.join(CERT_DIR, 'debug_console_key.pem')
    
    # 旧命名迁移：复用遗留的 RCON 自签名证书
    for _old, _new in ((os.path.join(CERT_DIR, 'rcon_cert.pem'), cert_path),
                       (os.path.join(CERT_DIR, 'rcon_key.pem'), key_path)):
        if os.path.exists(_old) and not os.path.exists(_new):
            try:
                os.replace(_old, _new)
            except OSError:
                pass
    
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return cert_path, key_path
    
    # 生成私钥
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    
    # 生成证书
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "debug_console.local"),
    ])
    
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    
    # 写入证书
    with open(cert_path, 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    # 写入私钥
    with open(key_path, 'wb') as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()
        ))
    
    logging.info("TLS certificate generated for Debug Console")
    return cert_path, key_path


def create_ssl_context() -> ssl.SSLContext:
    """创建 TLS 1.3 上下文"""
    cert_path, key_path = generate_tls_cert()
    
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_path, key_path)
    
    return ctx


# ========== Debug Console 命令处理 ==========

class DebugConsoleCommandHandler:
    """Debug Console 命令处理器（最高权限）"""
    
    def __init__(self):
        self.commands = {
            'help': self.cmd_help,
            'status': self.cmd_status,
            'stats': self.cmd_stats,
            'user': self.cmd_user,
            'session': self.cmd_session,
            'key': self.cmd_key,
            'cleanup': self.cmd_cleanup,
            'exit': self.cmd_exit,
            'quit': self.cmd_exit,
            'force_stop': self.cmd_force_stop,
            'restart': self.cmd_restart,
            'module': self.cmd_module,
            'config': self.cmd_config,
            'feature': self.cmd_feature,
            'domain': self.cmd_domain,
            'permission': self.cmd_permission,
        }
    
    async def handle(self, command: str) -> str:
        """处理命令"""
        if not command.strip():
            return ""
        
        parts = command.strip().split()
        cmd = parts[0].lower()
        args = parts[1:]
        
        handler = self.commands.get(cmd)
        if not handler:
            return f"Unknown command: {cmd}\nType 'help' for available commands.\n"
        
        try:
            result = await handler(args)
            return result
        except Exception as e:
            return f"Error: {str(e)}\n"
    
    async def cmd_help(self, args) -> str:
        """显示帮助"""
        help_text = f"""
Debug Console - 最高权限 (SYSTEM/root) · 本机 IPC 客户端

连接方式（不再是网页 / 对外端口）：
  python -m APIProxy.apxctl           交互式
  python -m APIProxy.apxctl status    单条命令
端点：{_console_endpoint_desc()}

可用命令:
  help                    显示此帮助
  status                  查看服务器状态
  stats                   查看统计信息
  user list               列出所有用户
  user info <user|uid>    查看用户详细信息（支持用户名或UID）
  user create <user> <pass>  创建用户
  user delete <user|uid>  删除用户（支持用户名或UID）
  user password <user|uid> <pass> 修改用户密码（支持用户名或UID）
  user email <user|uid> <email>  设置/修改用户邮箱（支持用户名或UID）
  user admin <user|uid> <0|1> 设置/取消管理员（支持用户名或UID）
  user balence <user|uid> <amount>  调整余额（可正可负，支持用户名或UID）
  user overdraft <user|uid> <amount>  设置超支限额（默认0，不允许超支）
  user ban <user|uid> [reason]     封禁用户（支持用户名或UID）
  user unban <user|uid>            解封用户（支持用户名或UID）
  user clear <user|uid> [types]    清除用户数据（apikeys,sessions,posts,friends,messages,transactions）
  session list <user|uid>      查看用户活跃会话（支持用户名或UID）
  session kick <session_id>    踢掉指定会话
  session kickall <user|uid>   踢掉用户所有会话（支持用户名或UID）
  key refresh             刷新 RSA 密钥对（RSA-2048 + AES-256-GCM 混合加密）
  cleanup                 清理过期会话
  force_stop confirm      强制结束服务进程（跳过优雅停机，会截断在途请求）
  restart confirm         强制重启（以相同参数重新拉起，会截断在途请求）
  module list             列出功能模块与启用状态
  module enable <name>    运行时启用模块（挂路由 + 起后台服务）
  module disable <name>   运行时禁用模块（摘路由 + 停服务，级联禁用依赖者）
  module reload <name>    热重载某模块（改完代码不用重启进程）
  config reload           重新读取 config.yaml / .env 并热应用
  config keys             查看哪些配置可热改、哪些需重启
  feature list [module]   列出细粒度功能项（*启用 L基础）
  feature enable <pattern>  批量启用（builtin.social.** / plugin.foo.**）
  feature disable <pattern> 批量禁用（空模块会自动卸载）
  domain list             查看多域注册表（证书 / 签名 / 回调）
  domain reload           重新读取域名表（证书轮换免重启）
  permission list         查看可用权限目录
  permission list <plugin> 查看某插件的实际授权
  exit / quit             退出连接

示例:
  user list
  user create testuser password123
  user info abc123def456
  user balence testuser 100.0
  user email testuser test@example.com
  user clear testuser apikeys,sessions
  user ban testuser "违规操作"
"""
        return help_text
    
    async def cmd_status(self, args) -> str:
        """查看服务器状态"""
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute("SELECT COUNT(*) as cnt FROM users")
                user_count = cur.fetchone()['cnt']
                
                cur.execute("SELECT COUNT(*) as cnt FROM sessions WHERE expires_at > datetime('now')")
                session_count = cur.fetchone()['cnt']
                
                cur.execute("SELECT COUNT(*) as cnt FROM recharge_requests WHERE status = 'pending'")
                pending_recharge = cur.fetchone()['cnt']
        finally:
            conn.close()
        
        status = f"""
服务器状态
==========
用户总数:     {user_count}
活跃会话:     {session_count}
待审核充值:   {pending_recharge}
Debug Console 端点:    {_console_endpoint_desc()}
密钥文件:     {_console_key_file_hint()}
传输:         本机 IPC（不监听对外网络端口）
"""
        return status

    # ---------- 模块与配置（运行时）----------
    @staticmethod
    async def _in_app_loop(fn, timeout: float = 30.0):
        """把可能改路由的操作投递到 app 的事件循环执行。

        Debug Console 的命令处理器跑在自己的事件循环线程里，而启用/禁用模块
        要改 `app.url_map`——Werkzeug 的匹配器不是线程安全的。若当前已经在
        app 的循环里（例如未来从 HTTP 端点复用），直接执行，避免自投递死锁。
        """
        from . import module_registry as _mods
        target = _mods.main_loop()
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if target is None or target.is_closed() or target is running:
            return fn()

        async def _call():
            return fn()

        cfut = asyncio.run_coroutine_threadsafe(_call(), target)
        return await asyncio.wait_for(asyncio.wrap_future(cfut), timeout)

    async def cmd_module(self, args) -> str:
        """module list | module enable <name> | module disable <name> | module reload <name>"""
        from . import module_registry as _mods

        sub = (args[0].lower() if args else 'list')
        if sub in ('list', 'ls', 'status'):
            active = _mods.enabled_names()
            lines = ['模块状态（* = 启用，L = 核心锁定）', '=' * 46]
            for row in _mods.status():
                mark = '*' if row['enabled'] else ' '
                lock = 'L' if row['locked'] else ' '
                err = f"  ! {row['error']}" if row['error'] else ''
                lines.append(f'{mark}{lock} {row["name"]:<14} {row["title"]}{err}')
            lines.append('')
            lines.append(f'已启用 {len(active)} / {len(_mods.MODULES)}：'
                         + ', '.join(sorted(active)))
            deps = _mods.validation_errors()
            if deps:
                lines.append('依赖问题：' + '; '.join(deps))
            return '\n'.join(lines) + '\n'

        if sub not in ('enable', 'disable', 'reload'):
            return '用法：module list | module enable <name> | module disable <name> | module reload <name>\n'
        if len(args) < 2:
            return f'用法：module {sub} <name>\n'
        name = args[1]
        if name not in _mods.MODULES:
            return f'未知模块：{name}（可用 module list 查看）\n'

        if sub == 'enable':
            ok, msg, affected = _mods.set_enabled(name, True, actor='console')
            if ok:
                from .app import app as _app
                errs = await self._in_app_loop(
                    lambda: _mods.register_blueprints(_app, only=[name] + affected))
                if name in errs:
                    return f'{name} 启用失败：{errs[name]}\n'
                _mods.start_services([name])
            return f'{msg}\n'

        if sub == 'disable':
            ok, msg, affected = _mods.set_enabled(name, False, actor='console')
            if ok:
                from .app import app as _app
                for mod_name in affected:
                    await self._in_app_loop(
                        lambda m=mod_name: _mods.detach_module_routes(_app, m))
            return f'{msg}\n'

        # reload
        from .app import app as _app
        ok, msg = await self._in_app_loop(lambda: _mods.reload_module(_app, name))
        return f'{msg}\n'

    async def cmd_config(self, args) -> str:
        """config reload | config keys"""
        from . import configs

        sub = (args[0].lower() if args else 'show')
        if sub in ('reload', 'refresh'):
            force_env = '--force-env' in args or '-f' in args
            report = configs.reload(force_env=force_env)
            lines = ['配置热重载结果', '=' * 40,
                     f'配置文件：{report.get("config_path") or "（无，全部默认）"}']
            changed = report.get('changed') or []
            lines.append(f'已生效（{len(changed)}）：' + (', '.join(changed) or '无'))
            restart = report.get('needs_restart') or []
            if restart:
                lines.append(f'[!] 需重启才生效（{len(restart)}）：' + ', '.join(restart))
            errs = report.get('errors') or []
            if errs:
                lines.append(f'[x] 失败（{len(errs)}）：' + '; '.join(errs))
            return '\n'.join(lines) + '\n'

        if sub in ('keys', 'list'):
            hot = configs.reloadable_keys()
            static = configs.static_keys()
            return ('可热改配置项（%d）：\n%s\n\n需重启才生效（%d）：\n%s\n'
                    % (len(hot), ', '.join(hot), len(static), ', '.join(static)))

        return '用法：config reload [--force-env] | config keys\n'

    async def cmd_domain(self, args) -> str:
        """domain list | domain reload — 多域注册表（本机 IPC 专用）。"""
        from . import domains as _domains

        sub = (args[0].lower() if args else 'list')
        if sub in ('reload', 'refresh'):
            _domains.reload()
            return (f'域名表已重载：{len(_domains.status())} 项，'
                    f'默认 {_domains.DEFAULT_HOST}，strict={_domains.STRICT}\n')

        if sub in ('list', 'ls', 'status'):
            rows = _domains.status()
            lines = [f'域名注册表（{len(rows)}，默认 {_domains.DEFAULT_HOST}）：', '=' * 58]
            for d in rows:
                lines.append(f"{d['host']:<28} aliases={','.join(d['aliases']) or '-'}")
                lines.append(f"  cert={d['cert'] or '(默认)'}  issuer={d['issuer'] or '-'}")
                lines.append(f"  callback={d['callback_base'] or '(全局)'}  "
                             f"jwt_secret={'已配置' if d['jwt_secret_set'] else '(全局)'}")
                if d['features']:
                    lines.append(f"  features={d['features']}")
            lines.append(f"strict={_domains.STRICT}")
            return '\n'.join(lines) + '\n'

        return '用法：domain list | domain reload\n'

    async def cmd_feature(self, args) -> str:
        """feature list [module] | feature enable|disable <pattern>

        pattern 支持 builtin.social.* / builtin.proxy.** / plugin.foo.** 等批量写法；
        a.*.b 这类中间通配会被明确拒绝。
        """
        from . import feature_registry as _fr

        sub = (args[0].lower() if args else 'list')
        if sub in ('list', 'ls', 'status'):
            if len(args) > 1:
                from . import module_registry as _mods
                rows = _mods.status()
                active = set(_fr.enabled_features())
                prefix = args[1] + '.'
                lines = [f'模块 {args[1]} 的功能：', '=' * 42]
                for spec in _fr.features_of_module(args[1]):
                    mark = '*' if spec.path in active else ' '
                    lock = 'L' if spec.base else ' '
                    lines.append(f'{mark}{lock} {spec.path:<36} {spec.detail}')
                if not rows:
                    lines.append('（无此模块）')
                return '\n'.join(lines) + '\n'

            report = _fr.selection_report()
            rows = _fr.status()
            lines = [f'功能项 {len(rows)} 个，启用 {len(report["enabled"])} 个', '=' * 55]
            last_module = ''
            for row in rows:
                if row['module'] != last_module:
                    last_module = row['module']
                    lines.append(f'--- {last_module} ---')
                mark = '*' if row['enabled'] else ' '
                lock = 'L' if row['base'] else ' '
                lines.append(f'{mark}{lock} {row["path"]:<38} {row["detail"]}')
            if report['unloaded_modules']:
                lines.append('已卸载的空模块：' + ', '.join(report['unloaded_modules']))
            return '\n'.join(lines) + '\n'

        if sub not in ('enable', 'disable') or len(args) < 2:
            return '用法：feature list [module] | feature enable|disable <pattern>\n'
        pattern = args[1]
        try:
            count, changed = _fr.set_pattern(
                pattern, sub == 'enable', actor='console')
        except _fr.FeatureError as e:
            return f'拒绝：{e}\n'

        from .app import app as _app
        from . import module_registry as _mods
        unloaded = _mods.sync_after_feature_change(_app)
        return (f'{pattern}: {"启用" if sub == "enable" else "禁用"} {count} 项'
                + (f'；卸载空模块：{", ".join(unloaded)}' if unloaded else '')
                + '\n受影响：' + ', '.join(changed[:12])
                + (' …' if len(changed) > 12 else '') + '\n')

    async def cmd_permission(self, args) -> str:
        """permission list [plugin_id] —— 查看插件权限清单。"""
        from . import plugin_permissions as _pp

        sub = (args[0].lower() if args else 'list')
        if sub in ('list', 'ls') and len(args) > 1:
            from .plugin import get_plugin_manager
            mgr = get_plugin_manager()
            instance = mgr.get(args[1])
            if instance is None:
                return f'插件未加载：{args[1]}\n'
            perms = getattr(instance, 'permissions', None)
            if perms is None:
                return '（该插件没有权限对象）\n'
            lines = [f'插件 {args[1]} 的权限：', '=' * 40]
            for g in perms.list():
                scope = ', '.join(f'{k}={v}' for k, v in g['scope'].items())
                lines.append(f'  {g["path"]}' + (f'  [{scope}]' if scope else ''))
            if not perms.list():
                lines.append('  （无授权）')
            return '\n'.join(lines) + '\n'

        if sub in ('list', 'ls', 'catalog'):
            lines = ['可用权限目录（硬禁区不在列）：', '=' * 50]
            for path, desc in sorted(_pp.CAPABILITIES.items()):
                lines.append(f'  {path:<32} {desc}')
            lines.append('')
            lines.append('批量：system.fs.*（一层）/ system.fs.**（递归）；'
                         '范围：system.fs.file.write[Space=/123]')
            return '\n'.join(lines) + '\n'
        return '用法：permission list [plugin_id]\n'

    async def cmd_stats(self, args) -> str:
        """查看统计信息"""
        return await self.cmd_status(args)
    
    async def cmd_user(self, args) -> str:
        """用户管理"""
        if not args:
            return "Usage: user <list|info|create|delete|password|email|admin|balence|overdraft|ban|unban|clear> ...\n"
        
        subcmd = args[0].lower()
        
        if subcmd == 'list':
            return await self._user_list()
        elif subcmd == 'info':
            if len(args) < 2:
                return "Usage: user info <user|uid>\n"
            return await self._user_info(args[1])
        elif subcmd == 'create':
            if len(args) < 3:
                return "Usage: user create <username> <password>\n"
            return await self._user_create(args[1], args[2])
        elif subcmd == 'delete':
            if len(args) < 2:
                return "Usage: user delete <user|uid>\n"
            return await self._user_delete(args[1])
        elif subcmd == 'password':
            if len(args) < 3:
                return "Usage: user password <user|uid> <newpassword>\n"
            return await self._user_password(args[1], args[2])
        elif subcmd == 'email':
            if len(args) < 3:
                return "Usage: user email <user|uid> <email>\n"
            return await self._user_email(args[1], args[2])
        elif subcmd == 'admin':
            if len(args) < 3:
                return "Usage: user admin <user|uid> <0|1>\n"
            return await self._user_admin(args[1], args[2])
        elif subcmd == 'balence':
            if len(args) < 3:
                return "Usage: user balence <user|uid> <amount>\n"
            return await self._user_balence(args[1], args[2])
        elif subcmd == 'overdraft':
            if len(args) < 3:
                return "Usage: user overdraft <user|uid> <amount>\n"
            return await self._user_overdraft(args[1], args[2])
        elif subcmd == 'ban':
            if len(args) < 2:
                return "Usage: user ban <user|uid> [reason]\n"
            reason = ' '.join(args[2:]) if len(args) > 2 else '违反服务条款'
            return await self._user_ban(args[1], reason)
        elif subcmd == 'unban':
            if len(args) < 2:
                return "Usage: user unban <user|uid>\n"
            return await self._user_unban(args[1])
        elif subcmd == 'clear':
            if len(args) < 2:
                return "Usage: user clear <user|uid> [types]\n  types: apikeys,sessions,posts,friends,messages,transactions (默认: apikeys,sessions)\n"
            types = args[2] if len(args) > 2 else 'apikeys,sessions'
            return await self._user_clear(args[1], types)
        else:
            return f"Unknown user subcommand: {subcmd}\n"
    
    async def _user_list(self) -> str:
        """列出所有用户"""
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute("""
                    SELECT user_name, uid, is_admin, is_banned, balence, email, created_at
                    FROM users ORDER BY created_at DESC
                """)
                rows = cur.fetchall()
        finally:
            conn.close()
        
        if not rows:
            return "No users found.\n"
        
        lines = ["用户列表", "=" * 80]
        lines.append(f"{'用户名':<20} {'UID':<14} {'角色':<8} {'状态':<8} {'余额':>10} {'邮箱':<20}")
        lines.append("-" * 80)
        
        for row in rows:
            role = 'admin' if row['is_admin'] else 'user'
            status = 'banned' if row['is_banned'] else 'active'
            email = row['email'] or '-'
            balence = f"{row['balence']:.4f}"
            lines.append(f"{row['user_name']:<20} {row['uid']:<14} {role:<8} {status:<8} {balence:>10} {email:<20}")
        
        lines.append(f"\n共 {len(rows)} 个用户")
        return '\n'.join(lines) + '\n'
    
    async def _user_info(self, identifier: str) -> str:
        """查看用户详细信息（支持用户名或UID）"""
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                
                # 活跃会话数
                cur.execute("""
                    SELECT COUNT(*) as cnt FROM sessions 
                    WHERE user_name = ? AND expires_at > datetime('now')
                """, (username,))
                session_count = cur.fetchone()['cnt']
                
                # API Key 数量
                apikeys = user['apikeys'] or ''
                apikey_count = len([k for k in apikeys.split(',') if k])
        finally:
            conn.close()
        
        lines = [f"用户信息: {username}", "=" * 50]
        lines.append(f"UID:            {user['uid']}")
        lines.append(f"角色:           {'管理员' if user['is_admin'] else '普通用户'}")
        lines.append(f"状态:           {'已封禁' if user['is_banned'] else '正常'}")
        if user['is_banned']:
            lines.append(f"封禁原因:       {user['ban_reason'] or '-'}")
        lines.append(f"余额:           {user['balence']:.6f} 元")
        lines.append(f"超支限额:       {user.get('max_overdraft', 0) or 0:.6f} 元")
        lines.append(f"邮箱:           {user['email'] or '-'}")
        lines.append(f"API Key 数量:   {apikey_count}")
        lines.append(f"活跃会话数:     {session_count}")
        lines.append(f"注册时间:       {user['created_at']}")
        lines.append(f"最后登录IP:     {user['last_login_ip'] or '-'}")
        lines.append(f"最后登录时间:   {user['last_login_time'] or '-'}")
        lines.append(f"最大设备数:     {user['max_sessions'] if user['max_sessions'] else 1}")
        
        return '\n'.join(lines) + '\n'
    
    async def _user_create(self, username: str, password: str) -> str:
        """创建用户"""
        import bcrypt
        
        # 密码强度检查
        if len(password) < 6:
            return "Error: Password too short (min 6 chars)\n"
        if not any(c.isalpha() for c in password):
            return "Error: Password must contain at least one letter\n"
        if not any(c.isdigit() for c in password):
            return "Error: Password must contain at least one digit\n"
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                
                # 检查用户名是否存在
                cur.execute("SELECT id FROM users WHERE user_name = ?", (username,))
                if cur.fetchone():
                    return f"Error: Username already exists: {username}\n"
                
                # 生成 UID
                import uuid
                uid = uuid.uuid4().hex[:12]
                
                # 哈希密码
                if len(password.encode('utf-8')) > 72:
                    import hashlib
                    password = hashlib.sha256(password.encode('utf-8')).hexdigest()
                
                hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))
                password_hash = hashed.decode('utf-8')
                
                cur.execute("""
                    INSERT INTO users (user_name, user_password, apikeys, balence, uid, is_admin, email, max_sessions)
                    VALUES (?, ?, '', 0.0, ?, 0, '', 1)
                """, (username, password_hash, uid))
                conn.commit()
        finally:
            conn.close()
        
        return f"User created: {username} (UID: {uid})\n"
    
    async def _user_delete(self, identifier: str) -> str:
        """删除用户（支持用户名或UID）"""
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        if user['is_admin']:
            return "Error: Cannot delete admin user\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                
                # 删除用户
                cur.execute("DELETE FROM users WHERE user_name = ?", (username,))
                # 删除充值请求
                cur.execute("DELETE FROM recharge_requests WHERE user_name = ?", (username,))
                # 删除会话
                cur.execute("DELETE FROM sessions WHERE user_name = ?", (username,))
                conn.commit()
        finally:
            conn.close()
        
        return f"User deleted: {username}\n"
    
    async def _user_password(self, identifier: str, new_password: str) -> str:
        """修改用户密码（支持用户名或UID）"""
        import bcrypt
        
        # 密码强度检查
        if len(new_password) < 6:
            return "Error: Password too short (min 6 chars)\n"
        if not any(c.isalpha() for c in new_password):
            return "Error: Password must contain at least one letter\n"
        if not any(c.isdigit() for c in new_password):
            return "Error: Password must contain at least one digit\n"
        
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                
                # 哈希密码
                if len(new_password.encode('utf-8')) > 72:
                    import hashlib
                    new_password = hashlib.sha256(new_password.encode('utf-8')).hexdigest()
                
                hashed = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt(rounds=12))
                password_hash = hashed.decode('utf-8')
                
                cur.execute(
                    "UPDATE users SET user_password = ? WHERE user_name = ?",
                    (password_hash, username)
                )
                conn.commit()
        finally:
            conn.close()
        
        return f"Password updated for user: {username}\n"
    
    async def _user_email(self, identifier: str, email: str) -> str:
        """设置/修改用户邮箱（支持用户名或UID）"""
        import re
        
        # 简单的邮箱格式验证
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, email):
            return "Error: Invalid email format\n"
        
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE users SET email = ? WHERE user_name = ?",
                    (email, username)
                )
                conn.commit()
        finally:
            conn.close()
        
        return f"Email updated for user: {username} -> {email}\n"
    
    async def _user_admin(self, identifier: str, is_admin_str: str) -> str:
        """设置/取消管理员（支持用户名或UID）"""
        try:
            is_admin = int(is_admin_str)
            if is_admin not in (0, 1):
                raise ValueError
        except ValueError:
            return "Error: is_admin must be 0 or 1\n"
        
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE users SET is_admin = ? WHERE user_name = ?",
                    (is_admin, username)
                )
                conn.commit()
        finally:
            conn.close()
        
        role = '管理员' if is_admin else '普通用户'
        return f"User {username} role updated to: {role}\n"
    
    async def _user_balence(self, identifier: str, amount_str: str) -> str:
        """调整余额（支持用户名或UID）"""
        try:
            amount = float(amount_str)
        except ValueError:
            return "Error: Invalid amount\n"
        
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                
                # 定点数口径：用 micro 整数做加减，最后按元回显
                _micro = (_money.to_micro(user['balence'] or 0, allow_negative=True)
                          + _money.to_micro(amount, allow_negative=True))
                if _micro < 0:
                    _micro = 0

                cur.execute(_money.set_sql('user_name = ?'), (_micro, _micro, username))
                conn.commit()
                new_balence = _money.to_yuan(_micro)
        finally:
            conn.close()
        
        op = '增加' if amount >= 0 else '减少'
        return f"User {username} balence {op} {abs(amount):.4f} 元, 当前余额: {new_balence:.6f} 元\n"

    async def _user_overdraft(self, identifier: str, amount_str: str) -> str:
        """设置用户超支限额"""
        try:
            amount = float(amount_str)
        except ValueError:
            return "Error: amount must be a number\n"
        
        if amount < 0:
            return "Error: amount cannot be negative\n"
        
        user_info = await self._get_user_by_identifier(identifier)
        if not user_info:
            return f"Error: User '{identifier}' not found\n"
        
        username = user_info['user_name']
        old_overdraft = user_info.get('max_overdraft', 0) or 0
        
        async with self._get_db() as conn:
            await conn.execute(
                "UPDATE users SET max_overdraft = ? WHERE user_name = ?",
                (amount, username)
            )
            await conn.commit()
        
        return f"User {username} overdraft limit set: {old_overdraft:.6f} -> {amount:.6f} 元\n"
    
    async def _user_ban(self, identifier: str, reason: str) -> str:
        """封禁用户（支持用户名或UID）"""
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        if user['is_admin']:
            return "Error: Cannot ban admin user\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                
                cur.execute("""
                    UPDATE users SET is_banned = 1, ban_reason = ? WHERE user_name = ?
                """, (reason, username))
                
                # 踢掉所有会话
                cur.execute("DELETE FROM sessions WHERE user_name = ?", (username,))
                conn.commit()
        finally:
            conn.close()
        
        return f"User banned: {username}\nReason: {reason}\nAll sessions have been kicked.\n"
    
    async def _user_unban(self, identifier: str) -> str:
        """解封用户（支持用户名或UID）"""
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute("""
                    UPDATE users SET is_banned = 0, ban_reason = NULL, ban_expire_at = NULL
                    WHERE user_name = ?
                """, (username,))
                conn.commit()
        finally:
            conn.close()
        
        return f"User unbanned: {username}\n"
    
    async def _user_clear(self, identifier: str, types_str: str) -> str:
        """清除用户数据（支持用户名或UID）
        types: apikeys, sessions, posts, friends, messages, transactions
        """
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        types = [t.strip().lower() for t in types_str.split(',') if t.strip()]
        
        if not types:
            return "Error: No clear types specified\n"
        
        valid_types = {'apikeys', 'sessions', 'posts', 'friends', 'messages', 'transactions'}
        invalid_types = set(types) - valid_types
        if invalid_types:
            return f"Error: Invalid types: {', '.join(invalid_types)}\nValid types: {', '.join(sorted(valid_types))}\n"
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                results = []
                
                if 'apikeys' in types:
                    cur.execute("UPDATE users SET apikeys = '' WHERE user_name = ?", (username,))
                    results.append(f"API Keys 已清除")
                
                if 'sessions' in types:
                    cur.execute("DELETE FROM sessions WHERE user_name = ?", (username,))
                    results.append(f"会话已清除 ({cur.rowcount} 个)")
                
                if 'posts' in types:
                    try:
                        cur.execute("DELETE FROM posts WHERE author = ?", (username,))
                        results.append(f"帖子已清除 ({cur.rowcount} 条)")
                    except Exception as e:
                        results.append(f"帖子清除失败: {str(e)}")
                
                if 'friends' in types:
                    try:
                        cur.execute("DELETE FROM friends WHERE user_name = ? OR friend_name = ?", (username, username))
                        results.append(f"好友关系已清除 ({cur.rowcount} 条)")
                    except Exception as e:
                        results.append(f"好友清除失败: {str(e)}")
                
                if 'messages' in types:
                    try:
                        cur.execute("DELETE FROM messages WHERE sender = ? OR receiver = ?", (username, username))
                        results.append(f"消息已清除 ({cur.rowcount} 条)")
                    except Exception as e:
                        results.append(f"消息清除失败: {str(e)}")
                
                if 'transactions' in types:
                    try:
                        cur.execute("DELETE FROM transactions WHERE user_name = ?", (username,))
                        results.append(f"交易记录已清除 ({cur.rowcount} 条)")
                    except Exception as e:
                        results.append(f"交易记录清除失败: {str(e)}")
                
                conn.commit()
        finally:
            conn.close()
        
        lines = [f"用户 {username} 数据清除结果", "=" * 40]
        lines.extend(results)
        return '\n'.join(lines) + '\n'
    
    async def cmd_session(self, args) -> str:
        """会话管理"""
        if not args:
            return "Usage: session <list|kick|kickall> ...\n"
        
        subcmd = args[0].lower()
        
        if subcmd == 'list':
            if len(args) < 2:
                return "Usage: session list <user|uid>\n"
            return await self._session_list(args[1])
        elif subcmd == 'kick':
            if len(args) < 2:
                return "Usage: session kick <session_id>\n"
            return await self._session_kick(args[1])
        elif subcmd == 'kickall':
            if len(args) < 2:
                return "Usage: session kickall <user|uid>\n"
            return await self._session_kickall(args[1])
        else:
            return f"Unknown session subcommand: {subcmd}\n"
    
    async def _session_list(self, identifier: str) -> str:
        """列出用户活跃会话（支持用户名或UID）"""
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute("""
                    SELECT session_id, user_agent, ip_address, created_at, last_active_at, expires_at
                    FROM sessions
                    WHERE user_name = ? AND expires_at > datetime('now')
                    ORDER BY last_active_at DESC
                """, (username,))
                rows = cur.fetchall()
        finally:
            conn.close()
        
        if not rows:
            return f"No active sessions for user: {username}\n"
        
        lines = [f"用户 {username} 的活跃会话 ({len(rows)} 个)", "=" * 80]
        lines.append(f"{'会话ID':<36} {'IP':<16} {'最后活跃':<20} {'过期时间':<20}")
        lines.append("-" * 80)
        
        for row in rows:
            sid = row['session_id'][:36]
            ip = row['ip_address'] or '-'
            last_active = row['last_active_at'] or '-'
            expires = row['expires_at'] or '-'
            lines.append(f"{sid:<36} {ip:<16} {last_active:<20} {expires:<20}")
            if row['user_agent']:
                lines.append(f"  设备: {row['user_agent'][:80]}")
        
        return '\n'.join(lines) + '\n'
    
    async def _session_kick(self, session_id: str) -> str:
        """踢掉指定会话"""
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
                conn.commit()
                rows_affected = cur.rowcount
        finally:
            conn.close()
        
        if rows_affected > 0:
            return f"Session kicked: {session_id}\n"
        else:
            return f"Session not found: {session_id}\n"
    
    async def _session_kickall(self, identifier: str) -> str:
        """踢掉用户所有会话（支持用户名或UID）"""
        user = _get_user_by_identifier(identifier)
        if not user:
            return f"User not found: {identifier}\n"
        
        username = user['user_name']
        
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute("DELETE FROM sessions WHERE user_name = ?", (username,))
                conn.commit()
                rows_affected = cur.rowcount
        finally:
            conn.close()
        
        return f"Kicked {rows_affected} sessions for user: {username}\n"
    
    async def cmd_key(self, args) -> str:
        """密钥管理"""
        if not args:
            return "Usage: key <refresh>\n"
        
        subcmd = args[0].lower()
        
        if subcmd == 'refresh':
            # 刷新 RSA 密钥对
            from .debug_console_crypto import generate_rsa_keypair, save_keypair, RSA_KEY_SIZE, PRIVATE_KEY_FILE, PUBLIC_KEY_FILE
            private_pem, public_pem = generate_rsa_keypair()
            save_keypair(private_pem, public_pem)
            
            return (
                f"RSA 密钥对已刷新！\n"
                f"密钥长度: RSA {RSA_KEY_SIZE} 位\n"
                f"私钥文件: {PRIVATE_KEY_FILE}\n"
                f"公钥文件: {PUBLIC_KEY_FILE}\n"
                f"重要提示：所有使用旧公钥的 Debug Console 连接将失效，请分发新的公钥\n"
            )
        else:
            return f"Unknown key subcommand: {subcmd}\n"
    
    async def cmd_cleanup(self, args) -> str:
        """清理过期会话"""
        conn = _get_conn()
        try:
            with conn:
                cur = conn.cursor()
                cur.execute("DELETE FROM sessions WHERE expires_at <= datetime('now')")
                conn.commit()
                rows_affected = cur.rowcount
        finally:
            conn.close()
        
        return f"Cleaned up {rows_affected} expired sessions.\n"
    
    async def cmd_exit(self, args) -> str:
        """退出"""
        return "__EXIT__"


    async def cmd_force_stop(self, args) -> str:
        """强制结束服务进程（跳过 Hypercorn 优雅停机）。

        与 /api/console/exec 的 force_stop 共用同一个实现，避免两套逻辑漂移：
        必须带 confirm、退出前手动释放单实例锁、延迟 0.5s 让响应发回客户端。
        """
        from .core_debug_console import _debug_console_cmd_force_stop
        result = _debug_console_cmd_force_stop(None, None, args)
        return result.get('output', '')


    async def cmd_restart(self, args) -> str:
        """强制重启服务（与运维 Console 共用实现）。"""
        from .core_debug_console import _debug_console_cmd_restart
        result = _debug_console_cmd_restart(None, None, args)
        return result.get('output', '')


# ========== Debug Console 服务器 ==========

async def handle_debug_console_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    """处理 Debug Console 客户端连接"""
    addr = writer.get_extra_info('peername')
    logging.info(f"Debug Console client connected: {addr}")
    
    handler = DebugConsoleCommandHandler()
    authenticated = False
    
    try:
        # 欢迎信息
        writer.write(b"Debug Console Server v1.0\n")
        writer.write(b"Authentication required. Send key first.\n")
        writer.write(b"Key: ")
        await writer.drain()
        
        # 读取密钥
        key_data = await reader.readline()
        if not key_data:
            return
        
        client_key = key_data.decode('utf-8').strip()
        expected_key = get_debug_console_key()
        
        if client_key != expected_key:
            writer.write(b"Authentication failed!\n")
            await writer.drain()
            logging.warning(f"Debug Console auth failed from {addr}")
            return
        
        authenticated = True
        logging.info(f"Debug Console client authenticated: {addr}")
        
        writer.write(b"\nAuthentication successful!\n")
        writer.write(b"Type 'help' for available commands.\n")
        writer.write(b"\ndebug_console> ")
        await writer.drain()
        
        # 命令循环
        while True:
            data = await reader.readline()
            if not data:
                break
            
            command = data.decode('utf-8').strip()
            if not command:
                writer.write(b"debug_console> ")
                await writer.drain()
                continue
            
            result = await handler.handle(command)
            
            if result == "__EXIT__":
                writer.write(b"Goodbye!\n")
                await writer.drain()
                break
            
            writer.write(result.encode('utf-8'))
            writer.write(b"\ndebug_console> ")
            await writer.drain()
    
    except Exception as e:
        logging.error(f"Debug Console client error: {e}")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except:
            pass
        logging.info(f"Debug Console client disconnected: {addr}")


async def start_debug_console_server():
    """启动 Debug Console **本地 IPC** 服务。

    不再是 `0.0.0.0:5001` 的 TCP 监听：最高权限面不对外开网络端口，
    只提供 unix socket（POSIX）/ 回环 TCP（Windows），由本机客户端
    `python -m APIProxy.apxctl` 连接。TLS 也就不需要了（流量不出主机）。
    """
    # 确保 system_config 表存在
    conn = _get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS system_config (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()
    finally:
        conn.close()

    # 确保密钥存在，并落到 0600 文件供本机客户端自动发现
    key = get_debug_console_key()
    try:
        from . import local_ipc as _ipc
        _ipc.write_key_file(key)
    except Exception as e:
        logging.warning(f"write debug console key file failed: {e}")

    from . import local_ipc as _ipc
    server = await _ipc.start_server(handle_debug_console_client)
    info = _ipc.endpoint_info()
    # 密钥本身不写日志：日志会进 journald / 容器 stdout，等于二次泄露。
    logging.info(f"Debug Console IPC ready: {info} "
                 f"(key file: {_ipc.KEY_FILE})")
    return server


if __name__ == '__main__':
    # 测试用
    async def main():
        server = await start_debug_console_server()
        async with server:
            await server.serve_forever()
    
    asyncio.run(main())
