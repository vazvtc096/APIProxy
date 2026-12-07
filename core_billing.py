"""计费与余额：用量记录、原子扣费/退还、费用计算。

从 core.py 拆分而来（阶段 2：God module 拆分）。
"""
import asyncio
import logging
from typing import Literal

from . import db
from . import configs
from . import money
from . import pricing
from . import subscription
from .apikey import generate_uid
from .constants import CHAR_PRICE_LOOKUP, UNEXCEPT_CHAR
from .core_db import _get_conn, async_db_query


def _ensure_real_token_columns():
    """幂等补列：上游真实 usage token（NULL = 该次请求未捕获到上游 usage）。

    与字符计费口径并存：input_tokens/output_tokens 继续存字符数（计费口径），
    real_prompt_tokens/real_completion_tokens 存上游返回的真实 token 数，
    供管理端做「字符估算 vs 真实 token」偏差校准报表。
    """
    try:
        conn = _get_conn()
        from . import db as _db
        if _db.is_postgres():
            conn.set_autocommit(True)
        cur = conn.cursor()
        for col in ('real_prompt_tokens', 'real_completion_tokens',
                    'real_reasoning_tokens', 'real_cache_hit_tokens'):
            try:
                cur.execute(f"ALTER TABLE usage_logs ADD COLUMN {col} INTEGER")
            except Exception:
                pass
        try:
            conn.commit()
        except Exception:
            pass
        conn.close()
    except Exception as e:
        logging.warning(f"ensure real token columns failed: {e}")


_ensure_real_token_columns()


async def _record_usage_log(owner: str, model: str, input_text: str, output_text: str,
                            total_cost: float, is_stream: bool, upstream_name: str,
                            status: str = 'success', endpoint: str = 'chat.completions',
                            real_prompt_tokens: int = None, real_completion_tokens: int = None,
                            real_reasoning_tokens: int = None, real_cache_hit_tokens: int = None):
    """写入一条用量与费用明细到 usage_logs（统计图表的数据源）

    input_tokens/output_tokens 存字符数（计费口径）；real_* 存上游真实
    token 数（未捕获到时为 NULL）：prompt/completion 为基本用量，
    reasoning 为推理思考量（completion 的子集），cache_hit 为缓存命中输入
    （prompt 的子集，按 token_billing.cache_hit_ratio 折扣计价）。
    """
    try:
        in_chars = len(input_text or '')
        out_chars = len(output_text or '')
        await async_db_query(
            """INSERT INTO usage_logs
               (log_id, user_uid, user_name, model, endpoint, input_tokens, output_tokens,
                total_tokens, cost, is_stream, status, upstream, created_at,
                real_prompt_tokens, real_completion_tokens,
                real_reasoning_tokens, real_cache_hit_tokens)
               SELECT ?, (SELECT uid FROM users WHERE user_name = ?), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?, ?, ?""",
            ('ul_' + generate_uid(), owner, owner, model, endpoint,
             in_chars, out_chars, in_chars + out_chars,
             round(float(total_cost or 0.0), 6), 1 if is_stream else 0, status,
             upstream_name or '',
             int(real_prompt_tokens) if real_prompt_tokens is not None else None,
             int(real_completion_tokens) if real_completion_tokens is not None else None,
             int(real_reasoning_tokens) if real_reasoning_tokens is not None else None,
             int(real_cache_hit_tokens) if real_cache_hit_tokens is not None else None)
        )
    except Exception as e:
        logging.error(f'record usage_log failed: {e}')


async def async_db_update_balence(owner: str, new_balence: float):
    """更新余额（供 Worker 调用）
    不再使用密码作为查询条件，直接按用户名更新

    入参是「元」，落库走定点数 micro，旧浮点列在同一 UPDATE 内作镜像同步。
    """
    micro = money.to_micro(new_balence, allow_negative=True)

    def _update():
        conn = _get_conn()
        with conn:
            cur = conn.cursor()
            money.write_balance(cur, micro, user_name=owner)
            conn.commit()
    await asyncio.to_thread(_update)


def _select_balance_row(cur, owner: str):
    """读余额行；未迁移老库按旧列名读（PG 报错会中止事务，故不能靠 try 探测）。"""
    if money.MICRO_OK:
        cur.execute(
            "SELECT balance_micro, balence, allow_overdraft, max_overdraft "
            "FROM users WHERE user_name = ?", (owner,))
        return cur.fetchone()
    cur.execute(
        "SELECT balence, allow_overdraft, max_overdraft "
        "FROM users WHERE user_name = ?", (owner,))
    return cur.fetchone()


def _atomic_pre_deduct_balence(owner: str, amount: float) -> tuple[bool, float, str]:
    """事务中原子预扣费（BEGIN IMMEDIATE 锁定行），防止并发竞态超支
    返回: (success, current_balance, message)

    - 先扣生效订阅的赠送额度，不足部分再扣余额
      （额度扣减在同一事务内：余额不足回滚时额度一并回滚，不会白扣）
    - 可用资金 = 余额 + 超支额度（`max_overdraft`，仅在 `allow_overdraft` 开启时生效）
      本次花费超过可用资金 → 拒绝（上层返回 402）。这是**唯一**的拦截点。
    - 放行之后，实际结算（输出费用、真实 token 对账差额）一律照扣，
      余额允许被扣成负数（可低于 -超支额度），下一笔预扣费时才重新判定。
    - 全程用整数 micro 元运算（`money`），比较不再受浮点末位误差影响。
    """
    try:
        amount_micro = money.to_micro(amount, allow_negative=False)
    except money.MoneyError as e:
        return False, 0.0, f"金额非法: {e}"
    if amount_micro <= 0:
        return True, 0.0, "OK"
    conn = _get_conn()
    try:
        db.begin_write(conn)
        covered_micro = subscription.consume_quota_micro(owner, amount_micro, conn=conn)
        remain_micro = amount_micro - covered_micro
        cur = conn.cursor()
        row = _select_balance_row(cur, owner)
        if not row:
            conn.rollback()
            return False, 0.0, "User not found"
        balence_micro = money.balance_micro_of(row)
        if remain_micro <= 0:
            # 订阅额度已全额覆盖，不动余额
            conn.commit()
            return True, money.to_yuan(balence_micro), "OK"
        allow_od = bool(row['allow_overdraft'])
        # 超支额度：允许透支时最多还能多用多少（0 = 不允许透支）
        allowance_micro = money.to_micro(row['max_overdraft'] or 0) if allow_od else 0
        if allowance_micro < 0:
            allowance_micro = 0
        new_micro = balence_micro - remain_micro
        # 唯一的拦截点：花费超过「余额 + 超支额度」
        if new_micro < -allowance_micro:
            conn.rollback()
            if allowance_micro > 0:
                return False, money.to_yuan(balence_micro), (
                    f"余额不足：需 {money.fmt(remain_micro, 6)}，"
                    f"当前 {money.fmt(balence_micro, 6)}，"
                    f"可超支 {money.fmt(allowance_micro, 6)}")
            return False, money.to_yuan(balence_micro), (
                f"余额不足：需 {money.fmt(remain_micro, 6)}，"
                f"当前 {money.fmt(balence_micro, 6)}")
        money.write_balance(cur, new_micro, user_name=owner)
        conn.commit()
        return True, money.to_yuan(new_micro), "OK"
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        return False, 0.0, f"扣费失败: {e}"
    finally:
        conn.close()


def _atomic_force_deduct_balence(owner: str, amount: float) -> float:
    """事务中原子强制扣费（输出已产生，必须扣），BEGIN IMMEDIATE 锁定行
    返回扣费后的余额（**允许为负**：这里不做任何余额/超支拦截）

    先扣生效订阅的赠送额度，不足部分再从余额扣（额度与余额同一事务）。
    """
    try:
        amount_micro = money.to_micro(amount, allow_negative=False)
    except money.MoneyError as e:
        logging.error(f"Force deduct invalid amount for {owner}: {e}")
        return 0.0
    if amount_micro <= 0:
        return 0.0
    conn = _get_conn()
    try:
        db.begin_write(conn)
        covered_micro = subscription.consume_quota_micro(owner, amount_micro, conn=conn)
        remain_micro = amount_micro - covered_micro
        cur = conn.cursor()
        if money.MICRO_OK:
            cur.execute("SELECT balance_micro, balence FROM users WHERE user_name = ?", (owner,))
        else:
            cur.execute("SELECT balence FROM users WHERE user_name = ?", (owner,))
        row = cur.fetchone()
        if not row:
            conn.rollback()
            return 0.0
        balence_micro = money.balance_micro_of(row)
        new_micro = balence_micro
        if remain_micro > 0:
            new_micro = balence_micro - remain_micro
            money.write_balance(cur, new_micro, user_name=owner)
        conn.commit()
        return money.to_yuan(new_micro)
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        logging.error(f"Force deduct failed for {owner}: {e}")
        return 0.0
    finally:
        conn.close()


def _atomic_refund_charge(owner: str, amount: float) -> float:
    """退还一次已扣费用：先还回订阅额度，剩余退到余额。返回退还后的余额。

    之所以必须先还额度：赠送额度若被退成余额，等于把不可提现的赠金套现成
    可提现余额。额度没用过的请求（covered=0）则整额退余额，行为与旧版一致。
    """
    try:
        amount_micro = money.to_micro(amount, allow_negative=False)
    except money.MoneyError as e:
        logging.error(f"Refund invalid amount for {owner}: {e}")
        return 0.0
    if amount_micro <= 0:
        return 0.0
    back_micro = subscription.refund_quota_micro(owner, amount_micro)
    remain_micro = amount_micro - back_micro
    if remain_micro <= 0:
        # 全部由额度覆盖，余额未动 —— 返回当前余额供调用方记录
        conn = _get_conn()
        try:
            cur = conn.cursor()
            return money.to_yuan(money.read_balance_micro(cur, user_name=owner))
        except Exception:
            return 0.0
        finally:
            conn.close()
    return _atomic_add_balence_micro(owner, remain_micro)


def _atomic_add_balence_micro(owner: str, delta_micro: int) -> float:
    """事务中原子加余额（micro 入参），BEGIN IMMEDIATE 锁定行。返回加后的余额（元）。"""
    if not delta_micro:
        return 0.0
    conn = _get_conn()
    try:
        db.begin_write(conn)
        cur = conn.cursor()
        affected = money.adjust_balance(cur, int(delta_micro), user_name=owner)
        if not affected:
            conn.rollback()
            return 0.0
        new_micro = money.read_balance_micro(cur, user_name=owner)
        conn.commit()
        return money.to_yuan(new_micro)
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        logging.error(f"Add balence failed for {owner}: {e}")
        return 0.0
    finally:
        conn.close()


def _atomic_add_balence(owner: str, amount: float) -> float:
    """事务中原子退还余额（API 调用失败时回退预扣费用），BEGIN IMMEDIATE 锁定行
    返回退还后的余额
    """
    try:
        delta_micro = money.to_micro(amount, allow_negative=False)
    except money.MoneyError as e:
        logging.error(f"Add balence invalid amount for {owner}: {e}")
        return 0.0
    if delta_micro <= 0:
        return 0.0
    return _atomic_add_balence_micro(owner, delta_micro)


def add_balance_micro_sync(owner: str | None = None, *, uid: str | None = None,
                          delta_micro: int = 0) -> int:
    """对外统一入口：按用户名或 uid 原子加减余额（micro），返回受影响行数。

    供充值入账、管理端调整、兑换码、调度器批量加减等使用 —— 这些路径历史上
    各自拼 ``UPDATE users SET balence = ...``，会绕过定点数真相源。
    """
    if not delta_micro:
        return 0
    conn = _get_conn()
    try:
        db.begin_write(conn)
        cur = conn.cursor()
        affected = money.adjust_balance(cur, int(delta_micro), user_name=owner, uid=uid)
        conn.commit()
        return affected or 0
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        logging.error(f"add_balance_micro_sync failed ({owner or uid}): {e}")
        return 0
    finally:
        conn.close()


def set_balance_micro_sync(owner: str | None = None, *, uid: str | None = None,
                           micro: int = 0) -> int:
    """对外统一入口：把余额置为指定 micro，返回受影响行数（管理端改余额用）。"""
    conn = _get_conn()
    try:
        db.begin_write(conn)
        cur = conn.cursor()
        affected = money.write_balance(cur, int(micro), user_name=owner, uid=uid)
        conn.commit()
        return affected or 0
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        logging.error(f"set_balance_micro_sync failed ({owner or uid}): {e}")
        return 0
    finally:
        conn.close()


def _token_based_cost(model: str, upstream_name: str, real_in, real_out,
                      cache_hit) -> float | None:
    """按上游真实 usage 计算费用（每百万 token 口径，复用 pricing 时段/DB 兜底价）。

    - 输入：(real_in - cache_hit) + cache_hit * cache_hit_ratio
      （缓存命中输入按折扣计，DeepSeek 缓存命中价约为未命中 1/10）
    - 输出：real_out（reasoning_tokens 已包含在 completion_tokens 内，无需另算）
    - TOKEN_BILLING.enabled 为 False 或缺少真实 usage 时返回 None（沿用字符计费）。
    """
    tb = getattr(configs, 'TOKEN_BILLING', None) or {}
    if not tb.get('enabled'):
        return None
    if real_in is None and real_out is None:
        return None
    try:
        ratio = float(tb.get('cache_hit_ratio', 0.1) or 0.1)
        ratio = min(max(ratio, 0.0), 1.0)
        rin = max(0, int(real_in or 0))
        rout = max(0, int(real_out or 0))
        chit = min(max(0, int(cache_hit or 0)), rin)   # 命中数不能超过输入总量
        eff_in = (rin - chit) + chit * ratio
        # 输入按真实 token 数走长度分档（与字符计费路径口径各自独立）
        in_price, out_price = pricing.resolve_price_by_length(
            model, upstream_name, input_len=rin)
        return round((eff_in * in_price + rout * out_price) / 1_000_000.0, 6)
    except Exception as e:
        logging.error(f"token-based cost calc failed for {model}: {e}")
        return None


def reconcile_token_billing(owner: str, model: str, upstream_name: str,
                            real_in, real_out, cache_hit,
                            charged_cost: float, mult: float = 1.0) -> dict | None:
    """真实 token 计费对账：响应完成后按真实 usage 多退少补。

    - charged_cost: 已按字符口径扣掉的总费用（含分组倍率）
    - 返回 {'token_cost', 'delta', 'effective_cost', 'balance'}；
      未启用/无真实 usage/差额可忽略时返回 None（保持字符计费结果）。
    - 幂等旁路：任何异常只记日志不抛出，绝不影响主链路。
    """
    try:
        tc = _token_based_cost(model, upstream_name, real_in, real_out, cache_hit)
        if tc is None:
            return None
        if mult != 1.0:
            tc = round(tc * mult, 6)
        delta = round(tc - float(charged_cost or 0.0), 6)
        if abs(delta) < 1e-6:
            return None
        if delta > 0:
            balance = _atomic_force_deduct_balence(owner, delta)
        else:
            balance = _atomic_refund_charge(owner, -delta)
        logging.info(f"token billing reconcile {owner}/{model}: char={charged_cost} "
                     f"token={tc} delta={delta}")
        return {'token_cost': tc, 'delta': delta,
                'effective_cost': round(float(charged_cost or 0.0) + delta, 6),
                'balance': balance}
    except Exception as e:
        logging.error(f"token billing reconcile failed for {owner}: {e}")
        return None


def _calculate_cost(content: str, model: str, type: Literal["input", "output"] = "input",
                   upstream_name: str = None) -> float:
    total = 0.0
    lookup = CHAR_PRICE_LOOKUP
    unexcept = UNEXCEPT_CHAR
    for ch in content:
        code = ord(ch)
        if code < 0x10000:
            total += lookup[code]
        else:
            total += unexcept
    million_total = total / 1_000_000.0
    # 输入按「估算 token 数」走长度分档（1 token ≈ 3 字符，与校准报表同口径）；
    # 输出长度不参与分档，沿用普通单价。
    if type == "input":
        in_price, _ = pricing.resolve_price_by_length(
            model, upstream_name,
            input_len=pricing.chars_to_tokens(len(content)))
        money_per_million = in_price
    else:
        _, out_price = pricing.resolve_price(model, upstream_name)
        money_per_million = out_price
    return round(million_total * money_per_million, 6)
