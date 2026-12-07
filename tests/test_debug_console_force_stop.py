"""Debug Console 的 force_stop：两个入口都可用，且必须二次确认。

两个入口是两套独立命令表：
- TCP / Web 终端（/debug-console/execute）→ debug_console.DebugConsoleCommandHandler
- 运维 Console（/api/console/exec）→ core_debug_console._DEBUG_CONSOLE_HANDLERS
共用同一个实现，避免逻辑漂移。
"""
import asyncio
import logging
import os
import threading
import time

from APIProxy import core_debug_console as core_dc
from APIProxy import debug_console as dc
from APIProxy import instance_lock


def _patch_exit(monkeypatch):
    """把真正的 os._exit 换成记录器，避免测试把 pytest 进程杀掉。"""
    done = threading.Event()
    calls = []

    def fake_exit(code):
        calls.append(code)
        done.set()

    monkeypatch.setattr(os, '_exit', fake_exit)
    monkeypatch.setattr(time, 'sleep', lambda _s: None)
    monkeypatch.setattr(logging, 'shutdown', lambda: None)
    monkeypatch.setattr(instance_lock, 'release', lambda: calls.append('release'))
    return done, calls


def test_registered_in_both_command_tables():
    assert 'force_stop' in core_dc._DEBUG_CONSOLE_HANDLERS
    assert 'force_stop' in dc.DebugConsoleCommandHandler().commands


def test_requires_confirm():
    for args in ([], ['yes'], ['--force']):
        r = core_dc._debug_console_cmd_force_stop(None, None, args)
        assert r['success'] is False
        assert 'confirm' in r['output']


def test_help_lists_command():
    assert 'force_stop confirm' in core_dc._debug_console_cmd_help(None, None, [])['output']
    assert 'force_stop confirm' in asyncio.run(
        dc.DebugConsoleCommandHandler().cmd_help([]))


def test_console_handler_rejects_without_confirm():
    out = asyncio.run(dc.DebugConsoleCommandHandler().handle('force_stop'))
    assert 'confirm' in out
    assert '危险操作' in out


def test_confirm_releases_lock_then_exits(monkeypatch):
    """os._exit 不跑 atexit，必须先手动释放单实例锁，否则下次启动 fail-fast。"""
    done, calls = _patch_exit(monkeypatch)
    r = core_dc._debug_console_cmd_force_stop(None, None, ['confirm'])
    assert r['success'] is True
    assert r['data']['graceful'] is False
    assert done.wait(2), '未调度退出'
    assert 'release' in calls
    assert 0 in calls


def test_web_terminal_force_stop(monkeypatch):
    done, calls = _patch_exit(monkeypatch)
    out = asyncio.run(dc.DebugConsoleCommandHandler().handle('force_stop confirm'))
    assert '强制停止已执行' in out
    assert done.wait(2)
    assert 0 in calls


# --------------------------------------------------------------------------
# restart：看门狗 + 「拉不起新进程就绝不退出当前进程」
# --------------------------------------------------------------------------
def _patch_restart(monkeypatch, popen_error=None):
    import subprocess
    done, calls = _patch_exit(monkeypatch)
    spawned = []

    def fake_popen(argv, **kw):
        spawned.append((argv, kw))
        if popen_error:
            raise popen_error
        return object()

    monkeypatch.setattr(subprocess, 'Popen', fake_popen)
    return done, calls, spawned


def test_restart_registered_in_both_command_tables():
    assert 'restart' in core_dc._DEBUG_CONSOLE_HANDLERS
    assert 'restart' in dc.DebugConsoleCommandHandler().commands
    assert 'restart confirm' in core_dc._debug_console_cmd_help(None, None, [])['output']


def test_restart_requires_confirm():
    for args in ([], ['yes']):
        r = core_dc._debug_console_cmd_restart(None, None, args)
        assert r['success'] is False
        assert 'confirm' in r['output']


def test_restart_spawns_watchdog_then_exits(monkeypatch):
    done, calls, spawned = _patch_restart(monkeypatch)
    r = core_dc._debug_console_cmd_restart(None, None, ['confirm'])
    assert r['success'] is True
    assert done.wait(2), '未调度退出'
    assert len(spawned) == 1
    argv, kw = spawned[0]
    assert argv[1] == '-c'
    compile(argv[2], '<watchdog>', 'exec')          # 看门狗代码必须能执行
    assert 'APX_RESTART_PAYLOAD' in kw['env']       # 参数经环境变量传递
    assert 'release' in calls and 0 in calls


def test_restart_cancels_exit_if_watchdog_fails(monkeypatch):
    """看门狗拉不起来时绝不退出当前进程，否则重启就变成了停机。"""
    done, calls, _spawned = _patch_restart(monkeypatch, popen_error=OSError('spawn failed'))
    core_dc._debug_console_cmd_restart(None, None, ['confirm'])
    assert not done.wait(0.3), '看门狗失败时不应退出'
    assert 0 not in calls


def test_web_terminal_restart(monkeypatch):
    done, calls, _spawned = _patch_restart(monkeypatch)
    out = asyncio.run(dc.DebugConsoleCommandHandler().handle('restart confirm'))
    assert '重启已执行' in out
    assert done.wait(2)
    assert 0 in calls
