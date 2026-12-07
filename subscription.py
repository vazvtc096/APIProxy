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
from . import money
from .core_db import _get_conn, async_db_query

logger = logging.getLogger('subscription')

__all__ = [
    'get_plans', 'get_plan', 'get_active_subscription', 'get_active_subscriptions',
    'get_quota_pool', 'list_my_subscriptions',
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
            for _table, _col, _ddl in (
                    ("subscription_plans", "quota", "REAL DEFAULT 0"),
                    ("user_subscriptions", "quota_granted", "REAL DEFAULT 0"),
                    ("user_subscriptions", "quota_used", "REAL DEFAULT 0"),
                    # 定点数真相源（迁移 0016；同额度的 micro 口径整数）
                    ("user_subscriptions", "quota_granted_micro", "BIGINT"),
                    ("user_subscriptions", "quota_used_micro", "BIGINT")):
                try:
                    cur.execute(f"ALTER TABLE {_table} ADD COLUMN {_col} {_ddl}")
                except Exception:
                    pass  # 列已存在（预期路径）
            try:
                conn.commit()
            except Exception:
                pass
            # 回填 micro（只填 NULL 行，幂等）
            try:
                cur.execute(
                    "UPDATE user_subscriptions SET "
                    "quota_granted_micro = CAST(ROUND(COALESCE(quota_granted, 0) * 1000000) AS BIGINT), "
                    "quota_used_micro = CAST(ROUND(COALESCE(quota_used, 0) * 1000000) AS BIGINT) "
                    "WHERE quota_granted_micro IS NULL OR quota_used_micro IS NULL")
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
        "FROM user_subscriptions s LEFT JOIN subscription_plans p ON s.plan_id = p.id "
        "WHERE s.user_name = ? ORDER BY s.expires_at DESC", (user_name,))
    out = []
    for r in rows:
        r = dict(r)
        r['plan_name'] = r.get('plan_name') or r.get('plan_id')
        r['features'] = _parse_features(r.get('plan_features'))
        r['is_active'] = (r.get('status') == 'active' and int(r.get('expires_at') or 0) > now)
        out.append(r)
    return out


async def get_active_subscriptions(user_name: str) -> list:
    """该用户当前**全部**生效订阅，按到期时间升序（最先到期的在前）。

    数据层本来就允许多个套餐并存，展示与计费都应该基于这个全集，
    而不是像 get_active_subscription 那样只挑一条。
    """
    rows = await async_db_query(
        "SELECT s.*, p.name AS plan_name, p.features AS plan_features, p.price AS plan_price "
        "FROM user_subscriptions s LEFT JOIN subscription_plans p ON s.plan_id = p.id "
        "WHERE s.user_name = ? AND s.status = 'active' AND s.expires_at > ? "
        "ORDER BY s.expires_at ASC, s.id ASC", (user_name, int(time.time())))
    out = []
    for r in rows or []:
        d = dict(r)
        d['plan_name'] = d.get('plan_name') or d.get('plan_id')
        d['features'] = _parse_features(d.get('plan_features'))
        d['quota_left'] = max(0.0, float(d.get('quota_granted') or 0.0)
                              - float(d.get('quota_used') or 0.0))
        out.append(d)
    return out


async def get_quota_pool(user_name: str) -> dict:
    """总额度池：所有生效订阅的赠送额度合计（计费与对外展示的唯一口径）。

    返回 {count, granted, used, left}。额度是「优先于余额消耗」的优惠层，
    多套餐并存时各套餐额度相加，避免「页面上只显示一条、实际扣另一条」。
    """
    subs = await get_active_subscriptions(user_name)
    granted = sum(float(s.get('quota_granted') or 0.0) for s in subs)
    used = sum(float(s.get('quota_used') or 0.0) for s in subs)
    return {
        'count': len(subs),
        'granted': round(granted, 6),
        'used': round(used, 6),
        'left': round(max(0.0, granted - used), 6),
        'subscriptions': subs,
    }


async def get_active_subscription(user_name: str) -> dict | None:
    """代表性订阅（兼容旧调用方）：取**最近订阅**的一条。

    注意：这不代表「唯一生效订阅」。多个套餐可以并存，展示与计费请使用
    get_active_subscriptions / get_quota_pool。旧实现按 expires_at DESC
    取到期最晚的一条，会让刚订阅的新套餐看起来「没生效」。
    """
    now = int(time.time())
    rows = await async_db_query(
        "SELECT s.*, p.name AS plan_name, p.features AS plan_features, p.price AS plan_price "
        "FROM user_subscriptions s LEFT JOIN subscription_plans p ON s.plan_id = p.id "
        "WHERE s.user_name = ? AND s.status = 'active' AND s.expires_at > ? "
        "ORDER BY s.started_at DESC, s.id DESC LIMIT 1", (user_name, now))
    if not rows:
        return None
    r = dict(rows[0])
    r['plan_name'] = r.get('plan_name') or r.get('plan_id')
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
    price_micro = money.to_micro(price, allow_negative=False)
    period_days = int(plan.get('period_days') or 30)
    quota = round(max(0.0, float(plan.get('quota') or 0.0)), 6)
    quota_micro = money.to_micro(quota, allow_negative=False)
    now = int(time.time())
    expires = now + period_days * 86400

    conn = _get_conn()
    existing = None
    try:
        db.begin_write(conn)
        cur = conn.cursor()
        try:
            if money.MICRO_OK:
                cur.execute(
                    "SELECT balance_micro, balence, allow_overdraft, max_overdraft "
                    "FROM users WHERE user_name = ?", (user_name,))
            else:
                cur.execute(
                    "SELECT balence, allow_overdraft, max_overdraft FROM users WHERE user_name = ?",
                    (user_name,))
        except Exception:
            # 未迁移老库：按旧列读，精度回到旧行为（PG 下不会走到这里，迁移已加列）
            cur.execute(
                "SELECT balence, allow_overdraft, max_overdraft FROM users WHERE user_name = ?",
                (user_name,))
        row = cur.fetchone()
        if not row:
            conn.rollback()
            return False, '用户不存在', None
        bal_micro = money.balance_micro_of(row)
        allow_od = bool(row['allow_overdraft'])
        max_od_micro = money.to_micro(row['max_overdraft'] or 0)
        new_bal_micro = bal_micro - price_micro
        overdraft_micro = max(0, -new_bal_micro)
        if not allow_od and new_bal_micro < 0:
            conn.rollback()
            return False, (f'余额不足：需 ¥{money.fmt(price_micro)}，'
                           f'当前 ¥{money.fmt(bal_micro)}'), None
        if overdraft_micro > max_od_micro:
            conn.rollback()
            return False, (f'余额不足（超支超限）：需 ¥{money.fmt(price_micro)}，'
                           f'当前 ¥{money.fmt(bal_micro)}，'
                           f'限额 ¥{money.fmt(max_od_micro)}'), None
        money.write_balance(cur, new_bal_micro, user_name=user_name)

        # 已有同套餐生效订阅 → 顺延；否则新建
        cur.execute(
            "SELECT id, expires_at FROM user_subscriptions "
            "WHERE user_name = ? AND plan_id = ? AND status = 'active' AND expires_at > ?",
            (user_name, plan_id, now))
        existing = cur.fetchone()
        target_id = int(existing['id']) if existing else None
        if existing:
            # 续期 = 进入新周期：额度重置为套餐额度，上一周期未用完的不结转
            new_expires = int(existing['expires_at']) + period_days * 86400
            if _QUOTA_COLUMNS_OK:
                try:
                    cur.execute(
                        "UPDATE user_subscriptions SET expires_at = ?, quota_granted = ?, "
                        "quota_used = 0, quota_granted_micro = ?, quota_used_micro = 0, "
                        "updated_at = ? WHERE id = ?",
                        (new_expires, quota, quota_micro, now, existing['id']))
                except Exception:
                    try:
                        cur.execute(
                            "UPDATE user_subscriptions SET expires_at = ?, quota_granted = ?, "
                            "quota_used = 0, updated_at = ? WHERE id = ?",
                            (new_expires, quota, now, existing['id']))
                    except Exception:
                        # 该库连 quota_granted 都没有（只跑过 0009 之前）
                        cur.execute(
                            "UPDATE user_subscriptions SET expires_at = ?, updated_at = ? "
                            "WHERE id = ?", (new_expires, now, existing['id']))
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
                        f"({_ins_cols}, quota_granted, quota_used, "
                        "quota_granted_micro, quota_used_micro) "
                        f"VALUES ({_vals_inner}, ?, 0, ?, 0)",
                        _ins_args + (quota, quota_micro))
                except Exception:
                    try:
                        cur.execute(
                            "INSERT INTO user_subscriptions "
                            f"({_ins_cols}, quota_granted, quota_used) "
                            f"VALUES ({_vals_inner}, ?, 0)",
                            _ins_args + (quota,))
                    except Exception:
                        # 该库连 quota_granted 都没有（只跑过 0009 之前）
                        cur.execute(
                            "INSERT INTO user_subscriptions "
                            f"({_ins_cols}) VALUES ({_vals_inner})", _ins_args)
            else:
                cur.execute(
                    "INSERT INTO user_subscriptions "
                    f"({_ins_cols}) VALUES ({_vals_inner})", _ins_args)
            # 定位本次新建的那条（PG 没有 lastrowid，统一用 started_at + plan_id 反查）
            try:
                cur.execute(
                    "SELECT MAX(id) AS mid FROM user_subscriptions "
                    "WHERE user_name = ? AND plan_id = ? AND started_at = ?",
                    (user_name, plan_id, now))
                _r = cur.fetchone()
                if _r:
                    target_id = int(_r['mid'])
            except Exception:
                pass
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

    # 多套餐并存：明确告知这是「新增一条」，而不是替换掉原有订阅
    all_active = await get_active_subscriptions(user_name)
    if existing:
        msg = '订阅成功（同套餐已续期）'
    elif len(all_active) > 1:
        msg = f'订阅成功（已新增一条，当前共 {len(all_active)} 个生效订阅，额度叠加）'
    else:
        msg = '订阅成功'
    # 返回本次处理（新建/续期）的那条，而不是「最近订阅」——
    # 续期 A 时若 B 是更近订阅的，仍应返回 A。
    sub = next((x for x in all_active if int(x['id']) == target_id), None) \
        if target_id is not None else None
    if sub is None:
        sub = await get_active_subscription(user_name)
    return True, msg, sub


def _init_quota_row(cur, sub_id) -> None:
    """把额度列从旧浮点列回填为 micro（仅当为 NULL，幂等）。"""
    try:
        cur.execute(
            "UPDATE user_subscriptions SET "
            "quota_granted_micro = CAST(ROUND(COALESCE(quota_granted, 0) * 1000000) AS BIGINT), "
            "quota_used_micro = CAST(ROUND(COALESCE(quota_used, 0) * 1000000) AS BIGINT) "
            "WHERE id = ? AND (quota_granted_micro IS NULL OR quota_used_micro IS NULL)",
            (sub_id,))
    except Exception:
        # 未跑迁移 0016 的老库：保持旧浮点路径
        pass


def _quota_row_micro(row) -> dict:
    """把一行订阅额度规范成 micro（未回填时按旧浮点列换算）。"""
    granted = row['quota_granted_micro'] if 'quota_granted_micro' in row.keys() else None
    used = row['quota_used_micro'] if 'quota_used_micro' in row.keys() else None
    if granted is None:
        granted = money.to_micro(row['quota_granted'] or 0)
    if used is None:
        used = money.to_micro(row['quota_used'] or 0)
    return {'id': row['id'],
            'granted_micro': int(granted or 0),
            'used_micro': int(used or 0),
            'needs_init': ('quota_granted_micro' in row.keys()
                           and row['quota_granted_micro'] is None)}


def _active_quota_rows(conn, user_name: str):
    """取所有生效订阅的额度行（micro），按到期时间升序（先消耗快过期的额度，避免浪费）。

    无订阅返回 []；缺列时永久降级额度功能并返回 []。
    """
    global _QUOTA_COLUMNS_OK
    if not _QUOTA_COLUMNS_OK:
        return []
    now = int(time.time())
    try:
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT id, quota_granted, quota_used, "
                "quota_granted_micro, quota_used_micro FROM user_subscriptions "
                "WHERE user_name = ? AND status = 'active' AND expires_at > ? "
                "ORDER BY expires_at ASC, id ASC",
                (user_name, now))
        except Exception:
            cur.execute(
                "SELECT id, quota_granted, quota_used FROM user_subscriptions "
                "WHERE user_name = ? AND status = 'active' AND expires_at > ? "
                "ORDER BY expires_at ASC, id ASC",
                (user_name, now))
        return [_quota_row_micro(r) for r in (cur.fetchall() or [])]
    except Exception as e:
        # 未跑迁移 0011 的老库：列不存在。额度是优惠层，降级不影响主链路。
        _QUOTA_COLUMNS_OK = False
        logger.warning(f"subscription quota columns unavailable, disabling quota: {e}")
        return []


def consume_quota_micro(owner: str, amount_micro: int, conn=None) -> int:
    """原子消耗生效订阅额度，返回本次由额度覆盖的 micro 金额（0 = 未覆盖）。

    conn 非空时复用调用方事务 —— 额度与余额必须同成败：若余额扣费随后失败回滚，
    额度也随事务回滚，不会出现「额度扣了但请求没跑成」。

    额度只是优惠层，任何异常都吞掉并返回 0（等价于全额走余额），绝不阻断计费。
    """
    if not _QUOTA_COLUMNS_OK or not amount_micro or amount_micro <= 0:
        return 0
    if conn is not None:
        return _consume_quota_txn(conn, owner, int(amount_micro))
    try:
        c = _get_conn()
        try:
            db.begin_write(c)
            covered = _consume_quota_txn(c, owner, int(amount_micro))
            c.commit()
            return covered
        except Exception as e:
            try:
                c.rollback()
            except Exception:
                pass
            logger.error(f"consume_quota failed for {owner}: {e}")
            return 0
        finally:
            c.close()
    except Exception as e:
        logger.error(f"consume_quota conn failed for {owner}: {e}")
        return 0


def consume_quota(owner: str, amount: float, conn=None) -> float:
    """兼容包装：入参/返回都是「元」（内部走 micro）。"""
    try:
        micro = money.to_micro(amount, allow_negative=False)
    except money.MoneyError:
        return 0.0
    return money.to_yuan(consume_quota_micro(owner, micro, conn=conn))


def _consume_quota_txn(conn, owner: str, amount_micro: int) -> int:
    """在已开启的事务内扣减额度（不提交、不关连接）。

    多套餐并存时按到期顺序**逐条**消耗，累计到 amount 为止，返回总额度覆盖额。
    旧实现只挑「剩余额度最多」的一条，导致其它订阅的赠送额度永远用不上，
    且与页面展示的那条不是同一条 —— 这里统一成总额度池口径。
    """
    try:
        rows = _active_quota_rows(conn, owner)
        if not rows:
            return 0
        need = int(amount_micro)
        covered = 0
        cur = conn.cursor()
        for row in rows:
            if need <= 0:
                break
            remain = row['granted_micro'] - row['used_micro']
            if remain <= 0:
                continue
            take = min(need, remain)
            if take <= 0:
                continue
            if row.get('needs_init'):
                _init_quota_row(cur, row['id'])
            # 条件更新保证并发下不超额：额度被别的并发请求抢先耗尽时本次覆盖 0
            try:
                cur.execute(
                    "UPDATE user_subscriptions SET quota_used_micro = quota_used_micro + ?, "
                    "quota_used = (quota_used_micro + ?) / 1000000.0, updated_at = ? "
                    "WHERE id = ? AND quota_used_micro + ? <= quota_granted_micro",
                    (take, take, int(time.time()), row['id'], take))
            except Exception:
                cur.execute(
                    "UPDATE user_subscriptions SET quota_used = quota_used + ?, updated_at = ? "
                    "WHERE id = ? AND quota_used + ? <= quota_granted + ?",
                    (money.to_yuan(take), int(time.time()), row['id'],
                     money.to_yuan(take), 1e-9))
            if (cur.rowcount or 0) <= 0:
                continue
            covered += take
            need -= take
        return covered
    except Exception as e:
        logger.error(f"consume_quota txn failed for {owner}: {e}")
        return 0


def refund_quota_micro(owner: str, amount_micro: int) -> int:
    """退还订阅额度（请求失败/对账多退时），返回实际退还的 micro 金额。

    只回退 quota_used，绝不写回余额 —— 否则赠送额度可被套现成可提现余额。
    """
    if not _QUOTA_COLUMNS_OK or not amount_micro or amount_micro <= 0:
        return 0
    try:
        c = _get_conn()
        try:
            db.begin_write(c)
            rows = _active_quota_rows(c, owner)
            if not rows:
                c.rollback()
                return 0
            need = int(amount_micro)
            backed = 0
            cur = c.cursor()
            for row in reversed(rows):
                if need <= 0:
                    break
                used = row['used_micro']
                if used <= 0:
                    continue
                back = min(need, used)
                if back <= 0:
                    continue
                if row.get('needs_init'):
                    _init_quota_row(cur, row['id'])
                try:
                    cur.execute(
                        "UPDATE user_subscriptions SET quota_used_micro = quota_used_micro - ?, "
                        "quota_used = (quota_used_micro - ?) / 1000000.0, updated_at = ? "
                        "WHERE id = ? AND quota_used_micro - ? >= 0",
                        (back, back, int(time.time()), row['id'], back))
                except Exception:
                    cur.execute(
                        "UPDATE user_subscriptions SET quota_used = quota_used - ?, updated_at = ? "
                        "WHERE id = ? AND quota_used - ? >= ?",
                        (money.to_yuan(back), int(time.time()), row['id'],
                         money.to_yuan(back), -1e-9))
                if (cur.rowcount or 0) <= 0:
                    continue
                backed += back
                need -= back
            if backed <= 0:
                c.rollback()
                return 0
            c.commit()
            return backed
        except Exception as e:
            try:
                c.rollback()
            except Exception:
                pass
            logger.error(f"refund_quota failed for {owner}: {e}")
            return 0
        finally:
            c.close()
    except Exception as e:
        logger.error(f"refund_quota conn failed for {owner}: {e}")
        return 0


def refund_quota(owner: str, amount: float) -> float:
    """兼容包装：入参/返回都是「元」（内部走 micro）。"""
    try:
        micro = money.to_micro(amount, allow_negative=False)
    except money.MoneyError:
        return 0.0
    return money.to_yuan(refund_quota_micro(owner, micro))


async def cancel_subscription(user_name: str, sub_id: int | None = None,
                              all_subscriptions: bool = False) -> tuple:
    """取消订阅：仅终止未来权益（不退款），已付周期内的权益保留到 expires_at。

    - 传 sub_id：只取消这一条（前端「我的订阅」逐条取消走这里）。
    - 不传 sub_id：默认**只取消最近一条**，避免误把用户其它并存套餐一起清掉；
      确实要全部取消时必须显式 all_subscriptions=True。
    """
    now = int(time.time())
    if sub_id:
        await async_db_query(
            "UPDATE user_subscriptions SET status = 'cancelled', auto_renew = 0, updated_at = ? "
            "WHERE id = ? AND user_name = ?", (now, sub_id, user_name))
    elif all_subscriptions:
        await async_db_query(
            "UPDATE user_subscriptions SET status = 'cancelled', auto_renew = 0, updated_at = ? "
            "WHERE user_name = ? AND status = 'active'", (now, user_name))
    else:
        # 精确定位代表性订阅（最近一条 active），只取消它
        await async_db_query(
            "UPDATE user_subscriptions SET status = 'cancelled', auto_renew = 0, updated_at = ? "
            "WHERE id = (SELECT id FROM user_subscriptions "
            "            WHERE user_name = ? AND status = 'active' "
            "            ORDER BY started_at DESC, id DESC LIMIT 1) AND user_name = ?",
            (now, user_name, user_name))
    return True, '已取消订阅（当前周期权益保留至到期）', None
