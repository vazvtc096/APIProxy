# -*- coding: utf-8 -*-
"""Debug Console 本机客户端（`python -m APIProxy.apxctl`）。

Debug Console 是最高权限面，默认不对外提供 Web/网络入口，只在**本机**通过
IPC 暴露：POSIX 上是 unix domain socket，Windows 上是回环 TCP（见 `local_ipc`）。
本文件就是那个客户端。

用法::

    python -m APIProxy.apxctl status          # 单条命令，打印结果后退出
    python -m APIProxy.apxctl "user list"     # 带参数的命令建议加引号
    python -m APIProxy.apxctl                 # 交互式（等价旧版 telnet 进 5001）

端点与密钥自动发现：读 `<数据目录>/.debug_console_endpoint` 与
`.debug_console_key`（均为 0600）。也可用环境变量覆盖：

    APIPROXY_DEBUG_CONSOLE_ENDPOINT   unix:/path 或 tcp://127.0.0.1:5001
    APIPROXY_DEBUG_CONSOLE_KEY        直接给密钥

退出码：0 正常；2 连不上（服务未启动）；3 认证失败；4 超时。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

PROMPT = b'debug_console> '
KEY_PROMPT = b'Key: '
DEFAULT_TIMEOUT = 15.0


def _die(msg: str, code: int) -> 'NoReturn':  # type: ignore[name-defined]
    print(msg, file=sys.stderr)
    raise SystemExit(code)


def _read_endpoint_file() -> dict:
    try:
        from . import local_ipc
        path = os.path.join(local_ipc.data_dir(), local_ipc.ENDPOINT_FILE)
        with open(path, encoding='utf-8') as fh:
            return json.load(fh) or {}
    except Exception:
        return {}


def resolve_endpoint() -> dict:
    """解析连接端点：环境变量 > 端点文件 > 平台默认。"""
    raw = (os.getenv('APIPROXY_DEBUG_CONSOLE_ENDPOINT') or '').strip()
    if raw:
        if raw.startswith('unix:'):
            return {'transport': 'unix', 'path': raw[5:]}
        if raw.startswith('tcp://'):
            host_port = raw[6:]
            host, _, port = host_port.rpartition(':')
            try:
                return {'transport': 'tcp', 'host': host or '127.0.0.1',
                        'port': int(port)}
            except ValueError:
                _die(f'非法的端点: {raw}', 2)
        return {'transport': 'unix', 'path': raw}

    info = _read_endpoint_file()
    if info.get('transport') in ('unix', 'tcp'):
        return info

    # 端点文件不存在（服务没起过 / 被清理）：按平台默认猜
    from . import local_ipc
    path = local_ipc.socket_path()
    if path:
        return {'transport': 'unix', 'path': path}
    from . import configs
    return {'transport': 'tcp', 'host': '127.0.0.1',
            'port': int(getattr(configs, 'DEBUG_CONSOLE_TCP_PORT', 5001))}


def resolve_key() -> str:
    key = (os.getenv('APIPROXY_DEBUG_CONSOLE_KEY') or '').strip()
    if key:
        return key
    try:
        from . import local_ipc
        key = local_ipc.read_key_file()
    except Exception:
        key = ''
    if not key:
        _die('找不到 Debug Console 密钥：请设置 APIPROXY_DEBUG_CONSOLE_KEY，'
             '或确认服务已启动（它会写出密钥文件）', 3)
    return key


async def _connect(endpoint: dict):
    timeout = float(os.getenv('APIPROXY_CONSOLE_TIMEOUT') or DEFAULT_TIMEOUT)
    if endpoint.get('transport') == 'unix':
        return await asyncio.wait_for(
            asyncio.open_unix_connection(endpoint['path']), timeout)
    return await asyncio.wait_for(
        asyncio.open_connection(endpoint.get('host', '127.0.0.1'),
                                int(endpoint.get('port', 5001))), timeout)


async def _read_until(reader, marker: bytes, timeout: float) -> bytes:
    """读到 marker 为止（含），超时抛 asyncio.TimeoutError。"""
    buf = b''

    async def _loop():
        nonlocal buf
        while marker not in buf:
            chunk = await reader.read(4096)
            if not chunk:
                break
            buf += chunk

    await asyncio.wait_for(_loop(), timeout)
    return buf


async def _session(commands: list[str], interactive: bool) -> int:
    endpoint = resolve_endpoint()
    key = resolve_key()
    timeout = float(os.getenv('APIPROXY_CONSOLE_TIMEOUT') or DEFAULT_TIMEOUT)

    try:
        reader, writer = await _connect(endpoint)
    except (asyncio.TimeoutError, TimeoutError):
        _die(f'连接超时：{endpoint}', 4)
    except (FileNotFoundError, ConnectionRefusedError, OSError) as e:
        _die(f'连不上 Debug Console（{endpoint}）：{e}\n'
             f'服务是否已启动？启动后端点会写到 .debug_console_endpoint', 2)

    try:
        await _read_until(reader, KEY_PROMPT, timeout)
        writer.write((key + '\n').encode('utf-8'))
        await writer.drain()

        banner = await _read_until(reader, PROMPT, timeout)
        if b'Authentication failed' in banner:
            _die('认证失败：密钥不匹配（可用 APIPROXY_DEBUG_CONSOLE_KEY 指定）', 3)
        if PROMPT not in banner:
            _die(f'握手失败，服务端返回：{banner.decode("utf-8", "replace")}', 2)

        if commands:
            for cmd in commands:
                text = await _send(reader, writer, cmd, timeout)
                sys.stdout.write(text)
            return 0

        # 交互模式：首屏先打一次 help 提示
        sys.stdout.write(banner.decode('utf-8', 'replace'))
        sys.stdout.flush()
        while True:
            try:
                line = await asyncio.to_thread(input)
            except (EOFError, KeyboardInterrupt):
                break
            if line.strip() in ('exit', 'quit'):
                break
            if not line.strip():
                continue
            text = await _send(reader, writer, line, timeout)
            sys.stdout.write(text)
            sys.stdout.flush()
        return 0
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _send(reader, writer, command: str, timeout: float) -> str:
    writer.write((command + '\n').encode('utf-8'))
    await writer.drain()
    raw = await _read_until(reader, PROMPT, timeout)
    text = raw.decode('utf-8', 'replace')
    # 去掉末尾的提示符，REPL 自己会打
    if text.endswith(PROMPT.decode()):
        text = text[:-len(PROMPT)]
    return text


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ('-h', '--help'):
        print(__doc__)
        return 0
    if args and args[0] == '--endpoint':
        # 便于脚本化：--endpoint unix:/path status
        if len(args) < 2:
            _die('--endpoint 需要一个值', 2)
        os.environ['APIPROXY_DEBUG_CONSOLE_ENDPOINT'] = args[1]
        args = args[2:]

    commands = [' '.join(args)] if args else []
    try:
        return asyncio.run(_session(commands, interactive=not commands))
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    sys.exit(main())
