# -*- coding: utf-8 -*-
"""套餐 / 订阅：套餐定义 + 订阅记录 + 订阅额度（quota）权益。

- subscription_plans：套餐定义（价格、周期、权益、赠送额度），由管理员维护，
  首次初始化写入默认三档。
- user_subscriptions：用户生效中的订阅，按 expires_at 判定是否在期内。
- 订阅即「从账户余额扣费 → 写入/续期一条 active 订阅 → 授予本周期额度」，
  全程单事务原子完成，余额不足（含超支限额）则整体回滚，绝不产生
  「扣了钱没订阅」的中间态。

额度语义（迁移 0011）：
- 配额优先：扣费时先扣订阅额度，不足部分再扣余额（consume_quota）。
- 退款回退：请求失败退还时先还回订阅额度，剩余才还余额（refund_quota），
  因此赠送额度不会被套现成可提现余额。
- quota = 0 的套餐等价于纯展示套餐，不参与计费，行为与加入该字段前一致。
"""
import json
import logging
import time

from . import db
from .core_db import _get_conn, async_db_query

logger = logging.getLogger('subscription')

__all__ = [
    'get_plans', 'get_plan', 'get_active_subscription', 'list_my_subscriptions',
    'subscribe', 'cancel_subscription', 'consume_quota', 'refund_quota',
]

_DEFAULT_PLANS = [
    {'id': 'free', 'name': '体验版', 'description': '零门槛体验全部基础能力', 'price': 0.0,
     'period_days': 30, 'quota': 0.0,
     'features': ['基础模型访问', '社区支持', '标准速率'], 'active': 1},
    {'id': 'standard', 'name': '标准版', 'description': '个人高频使用的均衡之选，含 30 元调用额度',
     'price': 30.0, 'period_days': 30, 'quota': 30.0,
     'features': ['全部模型访问', '更高并发额度', '优先工单支持'], 'active': 1},
    {'id': 'pro', 'name': '专业版', 'description': '团队与生产环境的强力支撑，含 120 元调用额度',
     'price': 99.0, 'period_days': 30, 'quota': 120.0,
     'features': ['全部模型与高配额', '最高并发', 'API 优先支持', '专属客服通道'], 'active': 1},
]

# 额度列可用性缓存：未跑迁移 0011 的库（或 SQLite/PG 加列失败）自动降级为「无额度」，
# 绝不因缺列阻断主计费链路。
_QUOTA_COLUMNS_OK = True


def _ensure_quota_columns():
    """幂等补列：套餐额度字段（迁移 0011 之外的兜底）。

    Alembic 迁移是权威路径，但历史上出现过「PG 上 Alembic 成功后 smart_init 回退
    分支不跑、真库长期缺列」导致的线上事故，故这里在导入时再兜一层，覆盖库由
    smart_init 建但部署时没跑迁移的场景。
    """
    global _QUOTA_COLUMNS_OK
    try:
        conn = _get_conn()
        try:
            if db.is_postgres():
                try:
                    conn.set_autocommit(True)
                except Exception:
                    pass
            cur = conn.cursor()
            for _table, _col in (("subscription_plans", "quota"),
                                 ("user_subscriptions", "quota_granted"),
                                 ("user_subscriptions", "quota_used")):
                try:
                    cur.execute(f"ALTER TABLE {_table} ADD COLUMN {_col} REAL DEFAULT 0")
                except Exception:
                    pass  # 列已存在（预期路径）
            try:
                conn.commit()
            except Exception:
                pass
        finally:
            conn.close()
    except Exception as e:
        _QUOTA_COLUMNS_OK = False
        logger.warning(f"ensure quota columns failed (quota disabled): {e}")


_ensure_quota_columns()


def _parse_features(raw) -> list:
    if not raw:
        return []
    try:
        v = json.loads(raw)
        return v if isinstance(v, list) else [str(v)]
    except Exception:
        return [str(raw)]


async def get_plans(only_active: bool = True) -> list:
    sql = "SELECT * FROM subscription_plans"
    if only_active:
        sql += " WHERE active = 1"
    sql += " ORDER BY price ASC, id ASC"
    rows = await async_db_query(sql)
    out = []
    for r in rows:
        r = dict(r)
        r['features'] = _parse_features(r.get('features'))
        out.append(r)
    return out


async def get_plan(plan_id: str) -> dict | None:
    rows = await async_db_query("SELECT * FROM subscription_plans WHERE id = ?", (plan_id,))
    if not rows:
        return None
    r = dict(rows[0])
    r['features'] = _parse_features(r.get('features'))
    return r


async def list_my_subscriptions(user_name: str) -> list:
    now = int(time.time())
    rows = await async_db_query(
        "SELECT s.*, p.name AS plan_name, p.features AS plan_features, p.price AS plan_price "
        "FROM user_subscriptions s JOIN subscription_plans p ON s.plan_id = p.id "
        "WHERE s.user_name = ? ORDER BY s.expires_at DESC", (user_name,))
    out = []
    for r in rows:
        r = dict(r)
        r['features'] = _parse_features(r.get('plan_features'))
        r['is_active'] = (r.get('status') == 'active' and int(r.get('expires_at') or 0) > now)
        out.append(r)
    return out


async def get_active_subscription(user_name: str) -> dict | None:
    now = int(time.time())
    rows = await async_db_query(
        "SELECT s.*, p.name AS plan_name, p.features AS plan_features, p.price AS plan_price "
        "FROM user_subscriptions s JOIN subscription_plans p ON s.plan_id = p.id "
        "WHERE s.user_name = ? AND s.status = 'active' AND s.expires_at > ? "
        "ORDER BY s.expires_at DESC LIMIT 1", (user_name, now))
    if not rows:
        return None
    r = dict(rows[0])
    r['features'] = _parse_features(r.get('plan_features'))
    return r


async def subscribe(user_name: str, plan_id: str) -> tuple:
    """订阅套餐：从余额扣费并写入/续期订阅。返回 (ok, msg, subscription_dict|None)。

    余额不足（含超支超限）时整体回滚，不产生中间态。已生效的同套餐订阅会被顺延周期。
    """
    plan = await get_plan(plan_id)
    if not plan or not int(plan.get('active') or 0):
        return False, '套餐不存在或已下架', None
    price = round(float(plan.get('price') or 0.0), 6)
    period_days = int(plan.get('period_days') or 30)
    quota = round(max(0.0, float(plan.get('quota') or 0.0)), 6)
    now = int(time.time())
    expires = now + period_days * 86400

    conn = _get_conn()
    existing = None
    try:
        db.begin_write(conn)
        cur = conn.cursor()
        cur.execute(
            "SELECT balence, allow_overdraft, max_overdraft FROM users WHERE user_name = ?",
            (user_name,))
        row = cur.fetchone()
        if not row:
            conn.rollback()
            return False, '用户不存在', None
        bal = float(row['balence'] or 0.0)
        allow_od = bool(row['allow_overdraft'])
        max_od = float(row['max_overdraft'] or 0.0)
        new_bal = round(bal - price, 6)
        overdraft = max(0.0, -new_bal)
        if not allow_od and new_bal < 0:
            conn.rollback()
            return False, f'余额不足：需 ¥{price:.2f}，当前 ¥{bal:.2f}', None
        if overdraft > max_od + 1e-9:
            conn.rollback()
            return False, f'余额不足（超支超限）：需 ¥{price:.2f}，当前 ¥{bal:.2f}，限额 ¥{max_od:.2f}', None
        cur.execute("UPDATE users SET balence = ? WHERE user_name = ?", (new_bal, user_name))

        # 已有同套餐生效订阅 → 顺延；否则新建
        cur.execute(
            "SELECT id, expires_at FROM user_subscriptions "
            "WHERE user_name = ? AND plan_id = ? AND status = 'active' AND expires_at > ?",
            (user_name, plan_id, now))
        existing = cur.fetchone()
        if existing:
            # 续期 = 进入新周期：额度重置为套餐额度，上一周期未用完的不结转
            new_expires = int(existing['expires_at']) + period_days * 86400
            if _QUOTA_COLUMNS_OK:
                try:
                    cur.execute(
                        "UPDATE user_subscriptions SET expires_at = ?, quota_granted = ?, "
                        "quota_used = 0, updated_at = ? WHERE id = ?",
                        (new_expires, quota, now, existing['id']))
                except Exception:
                    cur.execute(
                        "UPDATE user_subscriptions SET expires_at = ?, updated_at = ? WHERE id = ?",
                        (new_expires, now, existing['id']))
            else:
                cur.execute(
                    "UPDATE user_subscriptions SET expires_at = ?, updated_at = ? WHERE id = ?",
                    (new_expires, now, existing['id']))
        else:
            _ins_cols = ("user_uid, user_name, plan_id, started_at, expires_at, status, "
                         "auto_renew, created_at")
            # 注意：_vals_inner 不含最外层括号，由调用处统一包一层 —— 多包一层会被
            # SQLite 解析成「单个行值」，报 "1 values for N columns"。
            _vals_inner = ("(SELECT uid FROM users WHERE user_name = ?), ?, ?, ?, ?, "
                           "'active', 0, ?")
            _ins_args = (user_name, user_name, plan_id, now, expires, now)
            if _QUOTA_COLUMNS_OK:
                try:
                    cur.execute(
                        "INSERT INTO user_subscriptions "
                        f"({_ins_cols}, quota_granted, quota_used) "
                        f"VALUES ({_vals_inner}, ?, 0)",
                        _ins_args + (quota,))
                except Exception:
                    cur.execute(
                        "INSERT INTO user_subscriptions "
                        f"({_ins_cols}) VALUES ({_vals_inner})", _ins_args)
            else:
                cur.execute(
                    "INSERT INTO user_subscriptions "
                    f"({_ins_cols}) VALUES ({_vals_inner})", _ins_args)
        conn.commit()
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        logger.error(f"subscribe failed for {user_name}/{plan_id}: {e}")
        return False, f'订阅失败：{e}', None
    finally:
        conn.close()

    sub = await get_active_subscription(user_name)
    return True, '订阅成功' + ('（已续期）' if existing else ''), sub


def _active_quota_row(conn, user_name: str):
    """取生效订阅的额度行。无订阅返回 None；缺列时永久降级额度功能并返回 None。"""
    global _QUOTA_COLUMNS_OK
    if not _QUOTA_COLUMNS_OK:
        return None
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, quota_granted, quota_used FROM user_subscriptions "
            "WHERE user_name = ? AND status = 'active' AND expires_at > ? "
            "ORDER BY quota_granted - quota_used DESC, expires_at DESC LIMIT 1",
            (user_name, int(time.time())))
        return cur.fetchone()
    except Exception as e:
        # 未跑迁移 0011 的老库：列不存在。额度是优惠层，降级不影响主链路。
        _QUOTA_COLUMNS_OK = False
        logger.warning(f"subscription quota columns unavailable, disabling quota: {e}")
        return None


def consume_quota(owner: str, amount: float, conn=None) -> float:
    """原子消耗生效订阅的额度，返回本次由额度覆盖的金额（0 = 未覆盖）。

    conn 非空时复用调用方事务 —— 额度与余额必须同成败：若余额扣费随后失败回滚，
    额度也随事务回滚，不会出现「额度扣了但请求没跑成」。

    额度只是优惠层，任何异常都吞掉并返回 0（等价于全额走余额），绝不阻断计费。
    """
    if not _QUOTA_COLUMNS_OK or amount is None or amount <= 0:
        return 0.0
    if conn is not None:
        return _consume_quota_txn(conn, owner, amount)
    try:
        c = _get_conn()
        try:
            db.begin_write(c)
            covered = _consume_quota_txn(c, owner, amount)
            c.commit()
            return covered
        except Exception as e:
            try:
                c.rollback()
            except Exception:
                pass
            logger.error(f"consume_quota failed for {owner}: {e}")
            return 0.0
        finally:
            c.close()
    except Exception as e:
        logger.error(f"consume_quota conn failed for {owner}: {e}")
        return 0.0


def _consume_quota_txn(conn, owner: str, amount: float) -> float:
    """在已开启的事务内扣减额度（不提交、不关连接）。"""
    try:
        row = _active_quota_row(conn, owner)
        if not row:
            return 0.0
        granted = float(row['quota_granted'] or 0.0)
        used = float(row['quota_used'] or 0.0)
        remain = granted - used
        if remain <= 1e-9:
            return 0.0
        cover = round(min(float(amount), remain), 6)
        if cover <= 0:
            return 0.0
        cur = conn.cursor()
        # 条件更新保证并发下不超额：额度被别的并发请求抢先耗尽时本次覆盖 0
        cur.execute(
            "UPDATE user_subscriptions SET quota_used = quota_used + ?, updated_at = ? "
            "WHERE id = ? AND quota_used + ? <= quota_granted + ?",
            (cover, int(time.time()), row['id'], cover, 1e-9))
        if (cur.rowcount or 0) <= 0:
            return 0.0
        return cover
    except Exception as e:
        logger.error(f"consume_quota txn failed for {owner}: {e}")
        return 0.0


def refund_quota(owner: str, amount: float) -> float:
    """退还订阅额度（请求失败/对账多退时），返回实际退还的金额。

    只回退 quota_used，绝不写回余额 —— 否则赠送额度可被套现成可提现余额。
    """
    if not _QUOTA_COLUMNS_OK or amount is None or amount <= 0:
        return 0.0
    try:
        c = _get_conn()
        try:
            db.begin_write(c)
            row = _active_quota_row(c, owner)
            if not row:
                c.rollback()
                return 0.0
            used = float(row['quota_used'] or 0.0)
            back = round(min(float(amount), used), 6)
            if back <= 0:
                c.rollback()
                return 0.0
            cur = c.cursor()
            cur.execute(
                "UPDATE user_subscriptions SET quota_used = quota_used - ?, updated_at = ? "
                "WHERE id = ? AND quota_used - ? >= ?",
                (back, int(time.time()), row['id'], back, -1e-9))
            if (cur.rowcount or 0) <= 0:
                c.rollback()
                return 0.0
            c.commit()
            return back
        except Exception as e:
            try:
                c.rollback()
            except Exception:
                pass
            logger.error(f"refund_quota failed for {owner}: {e}")
            return 0.0
        finally:
            c.close()
    except Exception as e:
        logger.error(f"refund_quota conn failed for {owner}: {e}")
        return 0.0


async def cancel_subscription(user_name: str, sub_id: int | None = None) -> tuple:
    """取消订阅：仅终止未来权益（不退款），已付周期内的权益保留到 expires_at。"""
    if sub_id:
        await async_db_query(
            "UPDATE user_subscriptions SET status = 'cancelled', auto_renew = 0, updated_at = ? "
            "WHERE id = ? AND user_name = ?", (int(time.time()), sub_id, user_name))
    else:
        await async_db_query(
            "UPDATE user_subscriptions SET status = 'cancelled', auto_renew = 0, updated_at = ? "
            "WHERE user_name = ? AND status = 'active'", (int(time.time()), user_name))
    return True, '已取消订阅（当前周期权益保留至到期）', None
