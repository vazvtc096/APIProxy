# -*- coding: utf-8 -*-
"""Debug Console 的本地 IPC 传输层。

## 为什么不做成网页

Debug Console 是**最高权限面**（等价 root/SYSTEM：改余额、删用户、封号、强停进程）。
把它挂在公网 Web 上，等于这条链路要同时扛住会话劫持、CSRF、XSS、反向代理配错、
以及「管理员忘了关」——任何一处失手就是整机权限。而它本来也不需要远程可用：
运维就在同一台机器上。

所以默认形态是**本机客户端**（`python -m APIProxy.apxctl`）连本机 IPC 端点：

* POSIX：`<数据目录>/debug-console.sock`（unix domain socket，权限 0600，
  不对网络暴露，也不受 `0.0.0.0` 绑定这一类配置失误影响）
* Windows：`127.0.0.1:<port>` 回环 TCP。选它而不是命名管道，是因为
  `asyncio` 只提供 unix socket 的服务端 API（`start_unix_server` 明确标注
  Unix-only），Windows 命名管道的**服务端**要依赖 pywin32，与「尽量不加依赖」
  的约定冲突。回环 TCP 不出主机，安全性由「绑定 127.0.0.1 + 一次性密钥」保证。

端点信息落到 `<数据目录>/.debug_console_endpoint`（JSON，0600），
密钥落到 `<数据目录>/.debug_console_key`（0600，已在 .gitignore 内），
客户端据此自动发现，无需人工传参。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os

from . import configs

logger = logging.getLogger('local_ipc')

__all__ = [
    'data_dir',
    'socket_path',
    'endpoint_info',
    'write_key_file',
    'read_key_file',
    'start_server',
    'cleanup',
    'ENDPOINT_FILE',
    'KEY_FILE',
]

ENDPOINT_FILE = '.debug_console_endpoint'
KEY_FILE = '.debug_console_key'


def data_dir() -> str:
    """数据目录（与 SQLite 库同目录；PG 部署下即进程工作目录旁）。"""
    try:
        return os.path.dirname(os.path.abspath(configs.DB_PATH)) or os.getcwd()
    except Exception:
        return os.getcwd()


def _unix_supported() -> bool:
    """只有 POSIX 上 asyncio 才有 unix socket 服务端。"""
    if os.name == 'nt':
        return False
    return hasattr(asyncio, 'start_unix_server')


def socket_path() -> str | None:
    """unix socket 路径；平台不支持时返回 None（改用回环 TCP）。"""
    if not _unix_supported():
        return None
    custom = (getattr(configs, 'DEBUG_CONSOLE_SOCKET', '') or '').strip()
    if custom:
        return custom
    return os.path.join(data_dir(), 'debug-console.sock')


def endpoint_info() -> dict:
    """当前生效的传输端点描述（客户端据此连接）。"""
    path = socket_path()
    if path:
        return {'transport': 'unix', 'path': path}
    return {'transport': 'tcp', 'host': '127.0.0.1',
            'port': int(getattr(configs, 'DEBUG_CONSOLE_TCP_PORT', 5001))}


def _restrict(path: str, mode: int = 0o600) -> None:
    """收紧文件权限（Windows 上 chmod 仅影响只读位，靠目录归属兜底）。"""
    try:
        os.chmod(path, mode)
    except Exception:
        pass


def _endpoint_file() -> str:
    return os.path.join(data_dir(), ENDPOINT_FILE)


def _key_file() -> str:
    return os.path.join(data_dir(), KEY_FILE)


def write_key_file(key: str) -> str:
    """把控制台密钥落到 0600 文件，供本机客户端免参数读取。

    密钥本来就存在 `system_config` 表里；本机客户端直接读库也行，但那样客户端
    要背一份完整的配置/连接初始化。落一个 0600 文件更简单，也不引入新的信任面
    （能读该文件的本机进程，本来也能读数据库）。
    """
    path = _key_file()
    try:
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(str(key))
        _restrict(path)
        return path
    except Exception as e:
        logger.warning(f'write debug console key file failed: {e}')
        return ''


def read_key_file() -> str:
    try:
        with open(_key_file(), encoding='utf-8') as fh:
            return fh.read().strip()
    except Exception:
        return ''


def _write_endpoint(info: dict) -> None:
    path = _endpoint_file()
    try:
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(info, fh)
        _restrict(path)
    except Exception as e:
        logger.warning(f'write debug console endpoint file failed: {e}')


async def start_server(client_handler) -> asyncio.AbstractServer:
    """按平台起本地 IPC 服务端，返回 asyncio server。

    `client_handler(reader, writer)` 与 `asyncio.start_server` 的签名一致，
    因此现有 TCP 协议处理函数可以原样复用。
    """
    path = socket_path()
    if path:
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
        # 上次异常退出可能留下陈旧 socket 文件，先清掉
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.warning(f'remove stale socket failed: {e}')
        server = await asyncio.start_unix_server(client_handler, path=path)
        _restrict(path, 0o600)
        info = {'transport': 'unix', 'path': path}
        _write_endpoint(info)
        logger.info(f'Debug Console IPC listening on unix:{path}')
        return server

    host = '127.0.0.1'
    port = int(getattr(configs, 'DEBUG_CONSOLE_TCP_PORT', 5001))
    server = await asyncio.start_server(client_handler, host, port)
    info = {'transport': 'tcp', 'host': host, 'port': port}
    _write_endpoint(info)
    logger.info(f'Debug Console IPC listening on tcp://{host}:{port} (loopback only)')
    return server


def cleanup() -> None:
    """进程退出时清理 socket 文件（TCP 模式无副作用）。"""
    path = socket_path()
    if path:
        try:
            os.unlink(path)
        except Exception:
            pass
    for p in (_endpoint_file(),):
        try:
            os.unlink(p)
        except Exception:
            pass
