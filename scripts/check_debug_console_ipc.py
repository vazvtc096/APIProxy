# -*- coding: utf-8 -*-
"""Debug Console 本机 IPC 自检（部署到目标机器后直接跑）。

回答三个问题：
  1. 这台机器上 Debug Console 走的是哪种传输（unix socket / 回环 TCP）；
  2. 端点文件与密钥文件的权限是否正确（POSIX 上应 0600）；
  3. 真的起一个服务端、用官方客户端握手并执行一条命令，能不能跑通。

用法::

    python scripts/check_debug_console_ipc.py            # 自检（含起停服务）
    python scripts/check_debug_console_ipc.py --no-serve # 只看配置与文件状态
    python scripts/check_debug_console_ipc.py --init     # 先初始化数据库再自检

退出码：0 全部通过；1 有失败项；2 环境/依赖问题。

在 Linux 服务器上（unix socket 可用的平台）应当看到：

    传输        unix（<数据目录>/debug-console.sock）
    socket 权限 0600
    自检        PASS
"""

from __future__ import annotations

import asyncio
import os
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FAILED: list[str] = []


def ok(msg: str) -> None:
    print(f'  [OK]   {msg}')


def bad(msg: str) -> None:
    FAILED.append(msg)
    print(f'  [FAIL] {msg}')


def info(msg: str) -> None:
    print(f'         {msg}')


def _mode(path: str) -> str:
    try:
        return oct(stat.S_IMODE(os.stat(path).st_mode))
    except OSError:
        return '(不存在)'


async def _serve_once() -> int:
    """起服务端 → 客户端握手执行 status → 收尾。"""
    from APIProxy import local_ipc as ipc
    from APIProxy.debug_console import start_debug_console_server
    from APIProxy import apxctl

    server = await start_debug_console_server()
    endpoint = ipc.endpoint_info()
    print(f'  传输        {endpoint.get("transport")}（{endpoint}）')

    try:
        await asyncio.wait_for(apxctl._session(['status'], False), timeout=30)
    except SystemExit as e:
        bad(f'客户端执行失败（退出码 {e.code}）')
        return 1
    except Exception as e:
        bad(f'客户端执行异常：{e}')
        return 1
    finally:
        try:
            server.close()
            await server.wait_closed()
        except Exception:
            pass
        ipc.cleanup()
    return 0


def main() -> int:
    if '--init' in sys.argv:
        print('初始化数据库…')
        from APIProxy.__main__ import init_database
        init_database()

    from APIProxy import local_ipc as ipc
    from APIProxy import configs

    print('Debug Console IPC 自检')
    print('=' * 56)
    print(f'平台        {sys.platform}（{os.name}）')
    print(f'数据目录    {ipc.data_dir()}')

    endpoint = ipc.endpoint_info()
    transport = endpoint.get('transport')
    if transport == 'unix':
        path = endpoint.get('path')
        print(f'传输        unix（{path}）')
        if os.name == 'nt':
            bad('当前是 Windows，却选择了 unix 传输（asyncio 不支持）')
        elif not os.path.exists(path):
            bad(f'socket 文件不存在：{path}')
        else:
            mode = _mode(path)
            if mode == '0o600':
                ok(f'socket 权限 {mode}')
            else:
                bad(f'socket 权限 {mode}，应为 0o600')
    else:
        print(f'传输        tcp（回环 {endpoint.get("host")}:{endpoint.get("port")}）')
        if os.name != 'nt':
            info('非 Windows 平台未走 unix socket，检查 DEBUG_CONSOLE_SOCKET 配置')
        else:
            ok('Windows 走回环 TCP（asyncio 无命名管道服务端，避免引入 pywin32）')

    key_path = os.path.join(ipc.data_dir(), ipc.KEY_FILE)
    end_path = os.path.join(ipc.data_dir(), ipc.ENDPOINT_FILE)
    for label, p in (('密钥文件', key_path), ('端点文件', end_path)):
        mode = _mode(p)
        if mode == '(不存在)':
            info(f'{label}尚未生成（服务启动后会写）')
        elif os.name == 'nt':
            info(f'{label} 权限 {mode}（Windows 无 POSIX 权限位）')
        elif mode == '0o600':
            ok(f'{label} 权限 {mode}')
        else:
            bad(f'{label} 权限 {mode}，应为 0o600')

    if '--no-serve' in sys.argv:
        print('=' * 56)
        print('自检        SKIP（--no-serve）')
        return 1 if FAILED else 0

    print('-' * 56)
    try:
        rc = asyncio.run(_serve_once())
    except Exception as e:
        bad(f'自检异常：{e}')
        rc = 1

    print('=' * 56)
    if FAILED or rc:
        print('自检        FAIL')
        for f in FAILED:
            print(f'  - {f}')
        return 1
    print('自检        PASS')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
