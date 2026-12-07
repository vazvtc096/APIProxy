# -*- coding: utf-8 -*-
"""流式生成「打断」：客户端断开 / 用户点停止后，上游必须立刻收手。

语义约定（与 OpenAI / Anthropic 兼容协议一致）：
  标准协议没有 cancel 端点，中断就是客户端断开 SSE 连接；服务端检测到断开
  （响应生成器被关闭）后置位 cancel_event，worker 关闭上游并按「已产生内容」结算。

这里直接驱动 worker 的流式任务，验证三件事：
  1. 置位后不再读完上游（提前 break，且调用 stream.close()）；
  2. 收尾向 SSE 侧发 'cancelled'（不发 'done'），让响应流能正常结束；
  3. 打断回调拿到已生成的部分文本（playground 用它落库）。
"""
import asyncio
from types import SimpleNamespace

import pytest

from APIProxy import core_tasks
from APIProxy.core_tasks import UserTaskManager


class _FakeStream:
    """模拟 OpenAI AsyncStream：每次 __anext__ 间隔 10ms 吐一块。"""

    def __init__(self, total=1000, delay=0.01):
        self.total = total
        self.delay = delay
        self.served = 0
        self.closed = False

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self.served >= self.total:
            raise StopAsyncIteration
        await asyncio.sleep(self.delay)
        self.served += 1
        return _chunk("t%d" % self.served)

    async def close(self):
        self.closed = True


def _chunk(text):
    delta = SimpleNamespace(content=text, reasoning_content=None)
    choice = SimpleNamespace(delta=delta, finish_reason=None)
    return SimpleNamespace(
        choices=[choice], usage=None,
        model_dump=lambda: {"choices": [{"delta": {"content": text}}]})


class _Completions:
    def __init__(self, stream):
        self._stream = stream

    async def create(self, **_kw):
        return self._stream


class _FakeClient:
    def __init__(self, stream):
        self.chat = SimpleNamespace(completions=_Completions(stream))


def _patch_deps(monkeypatch, stream, recorded):
    """把计费/路由/接地等外部依赖替换成最小桩，只留被打断逻辑本身。"""
    chain = [(_FakeClient(stream), "up1", "mapped-model")]

    monkeypatch.setattr(core_tasks.routing, "build_chain", lambda *a, **k: chain)
    monkeypatch.setattr(core_tasks.routing, "record_success", lambda *a, **k: None)
    monkeypatch.setattr(core_tasks.routing, "note_affinity", lambda *a, **k: None)
    monkeypatch.setattr(core_tasks.routing, "record_failure", lambda *a, **k: None)
    monkeypatch.setattr(core_tasks.routing, "clear_affinity", lambda *a, **k: None)
    monkeypatch.setattr(core_tasks.upstreams, "report_upstream_ok", lambda *a, **k: None)
    monkeypatch.setattr(core_tasks.upstreams, "report_upstream_error", lambda *a, **k: None)
    monkeypatch.setattr(core_tasks.upstreams, "is_raw_mode", lambda *a, **k: False)
    monkeypatch.setattr(core_tasks, "_prepare_upstream_call",
                        lambda req, name, model, mapped: (req.get("messages"), {}, None))
    monkeypatch.setattr(core_tasks.modality, "scan_modalities", lambda msgs: [])
    monkeypatch.setattr(core_tasks.modality, "has_non_text", lambda mods: False)
    monkeypatch.setattr(core_tasks.modality, "billing_text", lambda msgs: "")
    monkeypatch.setattr(core_tasks, "_calculate_cost", lambda *a, **k: 0.0)
    monkeypatch.setattr(core_tasks.budget, "check_or_raise", lambda *a, **k: None)
    monkeypatch.setattr(core_tasks, "_atomic_pre_deduct_balence",
                        lambda *a, **k: (True, 100.0, "ok"))
    monkeypatch.setattr(core_tasks, "_atomic_force_deduct_balence", lambda *a, **k: 100.0)
    monkeypatch.setattr(core_tasks, "_reconcile_and_accrue",
                        _async_ret((0.0, 100.0)))
    monkeypatch.setattr(core_tasks.balance_alert, "maybe_alert", _async_none())
    monkeypatch.setattr(core_tasks, "_record_usage_log", _recorder(recorded))
    monkeypatch.setattr(core_tasks, "fire_event", _async_none())

    # 服务端工具接地是函数内 import，直接替换模块里的实现
    from APIProxy.tools import grounding
    monkeypatch.setattr(grounding, "ground_server_tools", _echo_req())


def _async_none():
    async def _f(*a, **k):
        return None
    return _f


def _async_ret(value):
    async def _f(*a, **k):
        return value
    return _f


def _echo_req():
    async def _f(req):
        return req
    return _f


def _recorder(sink):
    async def _f(owner, model, input_text, output_text, cost, is_stream, upstream, **kw):
        sink.append({"output_text": output_text, "cost": cost})
    return _f


def _key():
    return type("K", (), {"owner": "__test_cancel__", "oauth": True})()


def _drain(cq):
    kinds = []
    while not cq.empty():
        kinds.append(cq.get_nowait()[0])
    return kinds


@pytest.mark.asyncio
async def test_stream_stops_upstream_when_cancelled(monkeypatch):
    """置位 cancel_event 后：提前 break、关闭上游、发 cancelled、回调带上部分文本。"""
    stream = _FakeStream(total=1000, delay=0.01)
    recorded, cancelled = [], []
    _patch_deps(monkeypatch, stream, recorded)

    cq = asyncio.Queue()
    ev = asyncio.Event()

    async def _on_cancel(text):
        cancelled.append(text)

    task_data = {
        "stream": True, "chunk_queue": cq, "apikey_obj": _key(),
        "req_data": {"model": "m", "messages": [], "stream": True},
        "price_multiplier": 1.0, "key_hash": None,
        "cancel_event": ev, "on_cancel": _on_cancel,
    }

    async def _fire():
        await asyncio.sleep(0.15)
        ev.set()

    asyncio.create_task(_fire())
    await asyncio.wait_for(
        UserTaskManager()._process_stream_task(task_data, cq), timeout=15)

    # 1. 提前中断：1000 块里只消费了一小部分
    assert stream.served < 200, "取消后仍在继续读上游：%d 块" % stream.served
    assert stream.closed is True, "取消后未关闭上游连接"

    # 2. 收尾通知：cancelled 且没有 done
    kinds = _drain(cq)
    assert kinds and kinds[-1] == "cancelled"
    assert "done" not in kinds

    # 3. 回调：拿到已生成的部分文本
    assert cancelled and cancelled[0].startswith("t1")

    # 4. 已消费的部分照常结算（不是免费）
    assert recorded and recorded[0]["output_text"]


@pytest.mark.asyncio
async def test_stream_completes_normally_without_cancel(monkeypatch):
    """不打断时行为不变：读完上游、发 done、不触发打断回调。"""
    stream = _FakeStream(total=5, delay=0.0)
    recorded, cancelled = [], []
    _patch_deps(monkeypatch, stream, recorded)

    cq = asyncio.Queue()
    ev = asyncio.Event()

    async def _on_cancel(text):
        cancelled.append(text)

    task_data = {
        "stream": True, "chunk_queue": cq, "apikey_obj": _key(),
        "req_data": {"model": "m", "messages": [], "stream": True},
        "price_multiplier": 1.0, "key_hash": None,
        "cancel_event": ev, "on_cancel": _on_cancel,
    }

    await asyncio.wait_for(
        UserTaskManager()._process_stream_task(task_data, cq), timeout=15)

    assert stream.served == 5
    assert stream.closed is False
    kinds = _drain(cq)
    assert kinds[-1] == "done"
    assert "cancelled" not in kinds
    assert cancelled == []
    assert recorded and recorded[0]["output_text"].endswith("t5")


@pytest.mark.asyncio
async def test_missing_cancel_event_is_harmless(monkeypatch):
    """不注入 cancel_event 时（旧调用方）仍能跑完，不能因为 get() 返回 None 崩掉。"""
    stream = _FakeStream(total=3, delay=0.0)
    recorded = []
    _patch_deps(monkeypatch, stream, recorded)

    cq = asyncio.Queue()
    task_data = {
        "stream": True, "chunk_queue": cq, "apikey_obj": _key(),
        "req_data": {"model": "m", "messages": [], "stream": True},
        "price_multiplier": 1.0, "key_hash": None,
    }

    await asyncio.wait_for(
        UserTaskManager()._process_stream_task(task_data, cq), timeout=15)
    assert stream.served == 3
    assert _drain(cq)[-1] == "done"


@pytest.mark.asyncio
async def test_response_close_sets_cancel_event(monkeypatch):
    """客户端断开 = 响应生成器被关闭；此时必须置位 event（协议层标准中断路径）。

    这条覆盖 /v1/chat/completions、/v1/messages、Gemini 兼容端点的公共收尾：
    客户端 abort 后上游不会被继续读完。
    """
    from APIProxy.routes import chat_proxy
    from APIProxy import user_groups, parampolicy

    async def _no_users(*a, **k):
        return []

    class _FakeTM:
        def __init__(self):
            self.q = asyncio.Queue()

        async def get_queue(self, owner):
            return self.q

    monkeypatch.setattr(chat_proxy, "async_db_query", _no_users)
    tm = _FakeTM()
    monkeypatch.setattr(chat_proxy, "task_manager", tm)
    monkeypatch.setattr(user_groups, "check_model_access", lambda o, m: (True, "", 1.0))
    monkeypatch.setattr(parampolicy, "validate", lambda d: (True, ""))

    ev = asyncio.Event()
    dispatch = await chat_proxy._dispatch_chat(
        "__test_cancel__",
        {"model": "m", "messages": [], "stream": True},
        _key(), cancel_event=ev)

    assert dispatch["stream"] is True
    assert ev.is_set() is False, "还没断开就提前置位了"

    # 喂一块数据并让响应体真正开始迭代（未启动的生成器 aclose 不执行 finally，
    # 而真实场景里中断总是发生在已经输出过内容之后）
    task_data = tm.q.get_nowait()
    await task_data["chunk_queue"].put(
        ("data", {"choices": [{"delta": {"content": "hi"}}]}))
    body = dispatch["response"].response
    first = await body.iter.__anext__()
    assert "hi" in first

    # 模拟 ASGI 服务器关闭响应体（客户端断开时就是走 IterableBody.__aexit__ -> aclose）
    async with body:
        pass
    assert ev.is_set() is True, "客户端断开后没有通知 worker 收手上游"

