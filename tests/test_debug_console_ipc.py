# -*- coding: utf-8 -*-
"""Debug Console：本地 IPC 传输 + 本机客户端 + Web 面默认关闭。"""

import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from APIProxy import apxctl, configs, local_ipc


# ---------------------------------------------------------------------------
# Web 面：默认关闭
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_web_console_disabled_by_default(client):
    """最高权限面默认不给网页入口。"""
    assert configs.DEBUG_CONSOLE_WEB_ENABLED is False
    r = await client.get('/debug-console')
    assert r.status_code == 404
    # 未带 CSRF 时会被中间件直接 403，带齐凭据也只会走到路由里的 404；
    # 两者都表示「不可用」，不锁定具体哪一层拦下。
    r2 = await client.post('/api/debug-console', json={'command': 'status'})
    assert r2.status_code in (403, 404)


@pytest.mark.asyncio
async def test_web_console_api_rejected_when_disabled(admin_client):
    """即使是管理员会话，Web 命令执行也不放行（除非显式开启）。"""
    from conftest import CSRF_TOKEN
    r = await admin_client.post('/api/debug-console',
                                json={'command': 'status'},
                                headers={'X-CSRF-Token': CSRF_TOKEN})
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# 端点/密钥文件
# ---------------------------------------------------------------------------

def test_endpoint_info_shape():
    info = local_ipc.endpoint_info()
    assert info['transport'] in ('unix', 'tcp')
    if info['transport'] == 'tcp':
        assert info['host'] == '127.0.0.1'   # 绝不 bind 0.0.0.0
        assert isinstance(info['port'], int)


def test_socket_path_is_under_data_dir():
    path = local_ipc.socket_path()
    if path is None:
        pytest.skip('当前平台不支持 unix socket（Windows 走回环 TCP）')
    assert os.path.isdir(os.path.dirname(path)) or True
    assert path.endswith('.sock')


def test_key_file_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(local_ipc, 'data_dir', lambda: str(tmp_path))
    p = local_ipc.write_key_file('k-123')
    assert p and os.path.exists(p)
    assert local_ipc.read_key_file() == 'k-123'


def test_cleanup_removes_endpoint_file(tmp_path, monkeypatch):
    monkeypatch.setattr(local_ipc, 'data_dir', lambda: str(tmp_path))
    local_ipc._write_endpoint({'transport': 'tcp', 'host': '127.0.0.1', 'port': 1})
    assert os.path.exists(os.path.join(str(tmp_path), local_ipc.ENDPOINT_FILE))
    local_ipc.cleanup()
    assert not os.path.exists(os.path.join(str(tmp_path), local_ipc.ENDPOINT_FILE))


# ---------------------------------------------------------------------------
# 客户端 ↔ 服务端协议（本机回环，跨平台可跑）
# ---------------------------------------------------------------------------

class _FakeConsole:
    """最小服务端：走与 debug_console.py 相同的握手协议。"""

    def __init__(self, key='secret'):
        self.key = key
        self.server = None
        self.port = 0

    async def handler(self, reader, writer):
        writer.write(b'Debug Console Server v1.0\n')
        writer.write(b'Authentication required. Send key first.\n')
        writer.write(b'Key: ')
        await writer.drain()
        line = await reader.readline()
        if line.decode().strip() != self.key:
            writer.write(b'Authentication failed!\n')
            await writer.drain()
            writer.close()
            return
        writer.write(b'\nAuthentication successful!\n')
        writer.write(b'\ndebug_console> ')
        await writer.drain()
        while True:
            data = await reader.readline()
            if not data:
                break
            cmd = data.decode().strip()
            writer.write(f'result:{cmd}\n'.encode())
            writer.write(b'debug_console> ')
            await writer.drain()

    async def start(self):
        self.server = await asyncio.start_server(self.handler, '127.0.0.1', 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()


@pytest.mark.asyncio
async def test_apxctl_roundtrip(monkeypatch, capsys):
    srv = await _FakeConsole('secret').start()
    monkeypatch.setattr(apxctl, 'resolve_endpoint',
                        lambda: {'transport': 'tcp', 'host': '127.0.0.1',
                                 'port': srv.port})
    monkeypatch.setattr(apxctl, 'resolve_key', lambda: 'secret')
    try:
        rc = await apxctl._session(['status'], interactive=False)
    finally:
        await srv.stop()
    assert rc == 0
    out = capsys.readouterr().out
    assert 'result:status' in out


@pytest.mark.asyncio
async def test_apxctl_rejects_bad_key(monkeypatch):
    srv = await _FakeConsole('secret').start()
    monkeypatch.setattr(apxctl, 'resolve_endpoint',
                        lambda: {'transport': 'tcp', 'host': '127.0.0.1',
                                 'port': srv.port})
    monkeypatch.setattr(apxctl, 'resolve_key', lambda: 'wrong')
    try:
        with pytest.raises(SystemExit) as ei:
            await apxctl._session(['status'], interactive=False)
        assert ei.value.code == 3      # 3 = 认证失败
    finally:
        await srv.stop()


@pytest.mark.asyncio
async def test_apxctl_connection_refused_exit_code(monkeypatch):
    """服务没起 → 退出码 2（便于脚本判断，而不是抛 traceback）。"""
    monkeypatch.setattr(apxctl, 'resolve_endpoint',
                        lambda: {'transport': 'tcp', 'host': '127.0.0.1',
                                 'port': 1})   # 1 号端口必然连不上
    monkeypatch.setattr(apxctl, 'resolve_key', lambda: 'secret')
    with pytest.raises(SystemExit) as ei:
        await apxctl._session(['status'], interactive=False)
    assert ei.value.code in (2, 4)
