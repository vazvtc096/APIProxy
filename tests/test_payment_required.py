"""计费类业务错误的状态码：余额不足/预算超限必须是 402（Payment Required）。

历史问题：所有业务错误都用 ValueError 抛出、路由统一回 400，导致「余额不足」
与「参数错误」无法区分，客户端没法据此引导充值。
"""
import asyncio

import pytest

from APIProxy.utils.errors import (
    APIError,
    BudgetExceededError,
    InsufficientBalanceError,
    error_meta,
    error_status,
)
from APIProxy.core_tasks import UserTaskManager


# ---------- 异常与状态码映射 ----------
def test_insufficient_balance_is_value_error():
    """worker 只把 ValueError 当业务错误透传，所以必须继承 ValueError。"""
    e = InsufficientBalanceError("Insufficient balance: 余额不足")
    assert isinstance(e, ValueError)
    assert error_status(e) == 402
    assert error_meta(e) == {"code": "insufficient_balance", "type": "insufficient_quota"}


def test_budget_exceeded_is_402():
    e = BudgetExceededError("本月消费已达预算上限")
    assert isinstance(e, ValueError)
    assert error_status(e) == 402
    assert error_meta(e)["code"] == "budget_exceeded"


def test_plain_value_error_stays_400():
    """参数类错误保持 400，不能被误升级为 402。"""
    assert error_status(ValueError("model is required")) == 400
    assert error_meta(ValueError("model is required")) == {}


def test_api_error_status_respected():
    assert error_status(APIError("X", "y", 402)) == 402
    assert error_status(APIError("X", "y", 500)) == 500


# ---------- worker 透传 ----------
@pytest.mark.asyncio
async def test_worker_propagates_balance_error_non_stream():
    tm = UserTaskManager()

    async def boom(task_data):
        raise InsufficientBalanceError("Insufficient balance: 余额不足")

    tm._process_task = boom
    q = await tm.get_queue("__test_pay_req__")
    future = asyncio.get_running_loop().create_future()
    await q.put({"stream": False, "future": future, "apikey_obj": None, "req_data": {}})
    with pytest.raises(InsufficientBalanceError) as ei:
        await asyncio.wait_for(future, timeout=10)
    assert error_status(ei.value) == 402


@pytest.mark.asyncio
async def test_worker_stream_error_carries_code():
    tm = UserTaskManager()

    async def boom_stream(task_data, chunk_queue):
        raise InsufficientBalanceError("Insufficient balance: 余额不足")

    tm._process_stream_task = boom_stream
    q = await tm.get_queue("__test_pay_req__")
    cq = asyncio.Queue()
    await q.put({"stream": True, "chunk_queue": cq, "apikey_obj": None, "req_data": {}})
    ctype, cdata = await asyncio.wait_for(cq.get(), timeout=10)
    assert ctype == "error"
    assert isinstance(cdata, dict)
    assert cdata["status"] == 402
    assert cdata["code"] == "insufficient_balance"
