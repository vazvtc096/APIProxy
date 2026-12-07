# -*- coding: utf-8 -*-
"""金额定点数（整数 micro 元）—— 全项目唯一的金额运算口径。

## 为什么不用 float

历史上余额、订阅额度、计费单价全部用 Python float / SQL REAL 存算，靠
``round(x, 6)`` 兜精度。这有两个真实后果：

1. **累加漂移**：token 计费单笔常在 1e-6 元量级，几十万次累加后误差可达分位，
   对账时余额与流水总额对不上，且无法判断是谁的错。
2. **比较失效**：``a + b <= limit`` 这类判断在 float 下会因末位误差误判，
   典型是「余额刚好够」被拒或被放行成 -0.0000000001。

## 口径

统一用**整数 micro 元**：``1 元 = 1_000_000 micro``（即 6 位小数，与旧代码
``round(..., 6)`` 的精度一致）。所有加减乘除、比较、累计都在 int 上做，
只在**展示边界**（JSON / 模板 / 日志）转成元。

解析一律走 ``Decimal(str(x))`` + ``ROUND_HALF_UP``，绝不经过二进制浮点中间值；
数据库里读到的旧 float 也按同样方式转。

## 存量兼容（双列）

物理列分两层：

* ``users.balance_micro`` / ``user_subscriptions.quota_*_micro`` —— **真相源**（整数）；
* ``users.balence`` / ``quota_granted`` / ``quota_used`` —— **只读镜像**（旧浮点列），
  由本模块在同一事务内同步写入，供尚未迁移的读路径、模板和 Java 侧继续使用。

镜像列**永远不允许**手写。裸 SQL 直接改 ``balence`` 会让镜像与真相源分叉，
启动自检 ``repair_consistency()`` 会以 micro 为准纠正镜像并告警。

迁移见 ``migrations/versions/0016_money_fixed_point.py``。
"""

from __future__ import annotations

import logging
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

logger = logging.getLogger('money')

__all__ = [
    'MONEY_SCALE',
    'MoneyError',
    'to_micro',
    'to_yuan',
    'fmt',
    'parse_user_amount',
    'add_set_clause',
    'set_set_clause',
    'balance_micro_of',
    'read_balance_micro',
    'write_balance',
    'adjust_balance',
    'ensure_columns',
    'ensure_once',
    'repair_consistency',
    'MICRO_COLUMNS',
]

# 1 元 = 1_000_000 micro（6 位小数）
MONEY_SCALE = 1_000_000

_QUANT = Decimal('0.000001')

# 防御性上限：10 亿元。防止把 1e30 之类的东西塞进 BIGINT 溢出。
MAX_MICRO = 10 ** 15

# 需要补建 / 回填的列：(表, 列, 旧浮点列或 None)
MICRO_COLUMNS = (
    ('users', 'balance_micro', 'balence'),
    ('user_subscriptions', 'quota_granted_micro', 'quota_granted'),
    ('user_subscriptions', 'quota_used_micro', 'quota_used'),
)

_ensured = False

# 真相源列是否可用。默认 True（现代 schema）；一旦命中「列不存在」就置 False，
# 全进程退回旧浮点列。这一层很关键：PostgreSQL 里语句报错会**中止整个事务**，
# 靠 try/except 逐条重试是无效的，必须在发第一条 SQL 之前就判定口径。
MICRO_OK = True
_drift_warned = False


class MoneyError(ValueError):
    """金额解析失败（非法输入 / 超出范围 / 符号不符）。"""


def _to_decimal(value, *, field: str = 'amount') -> Decimal:
    if value is None:
        return Decimal(0)
    if isinstance(value, bool):
        raise MoneyError(f'{field} 不能是布尔值')
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, int):
        d = Decimal(value)
    elif isinstance(value, float):
        # str() 取最短往返表示，避开 0.1 -> 0.1000000000000000055511151231257827
        if value != value or value in (float('inf'), float('-inf')):
            raise MoneyError(f'{field} 不是有限数值')
        d = Decimal(str(value))
    elif isinstance(value, str):
        s = value.strip().replace('，', '').replace(',', '')
        if not s:
            return Decimal(0)
        try:
            d = Decimal(s)
        except (InvalidOperation, ValueError):
            raise MoneyError(f'{field} 不是合法数字')
    else:
        raise MoneyError(f'{field} 类型不支持: {type(value).__name__}')
    if not d.is_finite():
        raise MoneyError(f'{field} 不是有限数值')
    return d


def to_micro(value, *, allow_negative: bool = False, field: str = 'amount') -> int:
    """把「元」转成整数 micro 元（四舍五入到 6 位小数）。

    接受的输入：None（→0）、int、float、Decimal、数字字符串。
    """
    d = _to_decimal(value, field=field)
    if not allow_negative and d < 0:
        raise MoneyError(f'{field} 不能为负数')
    try:
        micro = int(d.quantize(_QUANT, rounding=ROUND_HALF_UP) * MONEY_SCALE)
    except (InvalidOperation, ValueError, OverflowError):
        # 1e999999 这类天文指数在 quantize 阶段才会炸，转成统一的金额异常
        raise MoneyError(f'{field} 超出允许范围')
    if abs(micro) > MAX_MICRO:
        raise MoneyError(f'{field} 超出允许范围')
    return micro


def parse_user_amount(value, *, field: str = 'amount', max_yuan: float | None = None) -> int:
    """解析**用户输入**的金额：必须 > 0，且不超过上限。返回 micro。"""
    micro = to_micro(value, allow_negative=False, field=field)
    if micro <= 0:
        raise MoneyError(f'{field} 必须大于 0')
    if max_yuan is not None and micro > to_micro(max_yuan):
        raise MoneyError(f'{field} 超过上限 {max_yuan:g} 元')
    return micro


def to_yuan(micro) -> float:
    """micro → 元（仅用于展示与旧接口兼容，勿用于再运算）。"""
    if micro is None:
        return 0.0
    try:
        return int(micro) / MONEY_SCALE
    except (TypeError, ValueError):
        return 0.0


def fmt(micro, places: int = 2) -> str:
    """micro → 金额字符串（默认两位小数，四舍五入）。"""
    if micro is None:
        micro = 0
    try:
        m = int(micro)
    except (TypeError, ValueError):
        m = 0
    if places <= 0:
        return str(round(m / MONEY_SCALE))
    d = (Decimal(m) / MONEY_SCALE).quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_UP)
    return f'{d:.{places}f}'


# ---------------------------------------------------------------------------
# SQL 片段：写入真相源 + 同步旧浮点镜像（同一 UPDATE，表达式均取旧值）
# ---------------------------------------------------------------------------

def add_set_clause(ph: str = '?') -> str:
    """``SET`` 片段：余额自增 ``delta``，同时同步镜像。"""
    expr = f'COALESCE(balance_micro, 0) + {ph}'
    return f'balance_micro = {expr}, balence = ({expr}) / 1000000.0'


def set_set_clause(ph: str = '?') -> str:
    """``SET`` 片段：余额置为指定 micro，同时同步镜像。"""
    return f'balance_micro = {ph}, balence = ({ph}) / 1000000.0'


def adjust_sql(where: str, ph: str = '?') -> str:
    """整条 ``UPDATE users``：余额自增，参数顺序为 (delta, delta) + where 参数。"""
    expr = f'COALESCE(balance_micro, 0) + {ph}'
    return (f'UPDATE users SET balance_micro = {expr}, '
            f'balence = ({expr}) / 1000000.0 WHERE {where}')


def set_sql(where: str, ph: str = '?') -> str:
    """整条 ``UPDATE users``：余额置值，参数顺序为 (micro, micro) + where 参数。"""
    return (f'UPDATE users SET balance_micro = {ph}, '
            f'balence = ({ph}) / 1000000.0 WHERE {where}')


def balance_micro_of(row) -> int:
    """从查询行取余额 micro；为 NULL 时按旧浮点列换算（未回填的存量行）。"""
    if row is None:
        return 0
    raw = None
    try:
        keys = row.keys() if hasattr(row, 'keys') else ()
        if 'balance_micro' in keys:
            raw = row['balance_micro']
    except Exception:
        raw = None
    if raw is not None:
        try:
            return int(raw)
        except (TypeError, ValueError):
            return 0
    try:
        return to_micro(row['balence'] or 0)
    except Exception:
        return 0


def _ident(user_name: str | None, uid: str | None) -> tuple[str, tuple]:
    if user_name is not None:
        return 'user_name = ?', (user_name,)
    if uid is not None:
        return 'uid = ?', (uid,)
    raise ValueError('需要 user_name 或 uid')


def _init_row(cur, *, user_name: str | None = None, uid: str | None = None) -> None:
    """把 ``balance_micro`` 从旧浮点列回填（仅当为 NULL）。"""
    where, args = _ident(user_name, uid)
    try:
        cur.execute(
            f'UPDATE users SET balance_micro = '
            f'CAST(ROUND(COALESCE(balence, 0) * 1000000) AS BIGINT) '
            f'WHERE {where} AND balance_micro IS NULL', args)
    except Exception:
        # 列尚不存在（未跑迁移/补列）：交给上层降级
        pass


def adjust_balance_if_enough(cur, delta_micro: int, *, user_name: str | None = None,
                             uid: str | None = None) -> bool:
    """扣减余额但带下限检查（须 ``delta_micro > 0`` 表示要扣掉的额度）。

    在 SQL 的 ``WHERE`` 里判定 ``balance_micro >= delta``，并发下只有抢到的那笔能
    扣成功，天然不会扣成负数。返回是否扣成。
    """
    if delta_micro <= 0:
        return True
    where, args = _ident(user_name, uid)
    if not MICRO_OK:
        cur.execute(
            f'UPDATE users SET balence = COALESCE(balence, 0) - ? WHERE {where} '
            f'AND COALESCE(balence, 0) >= ?',
            (to_yuan(delta_micro),) + args + (to_yuan(delta_micro),))
        return (cur.rowcount or 0) > 0
    _init_row(cur, user_name=user_name, uid=uid)
    neg = -int(delta_micro)
    try:
        cur.execute(
            f'UPDATE users SET {add_set_clause()} WHERE {where} AND '
            f'COALESCE(balance_micro, 0) >= ?',
            (neg, neg) + tuple(args) + (int(delta_micro),))
        return (cur.rowcount or 0) > 0
    except Exception as e:
        logger.warning(f'adjust_balance_if_enough fallback: {e}')
        cur.execute(
            f'UPDATE users SET balence = COALESCE(balence, 0) - ? WHERE {where} '
            f'AND COALESCE(balence, 0) >= ?',
            (to_yuan(delta_micro),) + tuple(args) + (to_yuan(delta_micro),))
        return (cur.rowcount or 0) > 0


def read_balance_micro(cur, *, user_name: str | None = None, uid: str | None = None) -> int:
    """读取余额 micro（未回填的行就地回填后再读）。"""
    where, args = _ident(user_name, uid)
    if not MICRO_OK:
        try:
            cur.execute(f'SELECT balence FROM users WHERE {where}', args)
            row = cur.fetchone()
            return to_micro(row['balence'] or 0) if row else 0
        except Exception:
            return 0
    try:
        cur.execute(f'SELECT balance_micro, balence FROM users WHERE {where}', args)
        row = cur.fetchone()
        if not row:
            return 0
        if row['balance_micro'] is None:
            _init_row(cur, user_name=user_name, uid=uid)
            cur.execute(f'SELECT balance_micro, balence FROM users WHERE {where}', args)
            row = cur.fetchone()
            if not row:
                return 0
        return int(row['balance_micro'] or 0)
    except Exception:
        # 旧库无 balance_micro 列：按浮点列降级（精度回到旧行为，但不至于崩）
        try:
            cur.execute(f'SELECT balence FROM users WHERE {where}', args)
            row = cur.fetchone()
            return to_micro(row['balence'] or 0) if row else 0
        except Exception:
            return 0


def _is_missing_column_error(exc: Exception) -> bool:
    """区分「列不存在」与其它错误：只有前者才允许永久退化到旧列。

    否则一次瞬时错误（锁等待、连接中断）会把整个进程的金额口径永久降级，
    静默失去定点数保护。
    """
    msg = str(exc).lower()
    return ('no such column' in msg or 'does not exist' in msg
            or 'undefinedcolumn' in msg or 'unknown column' in msg)


def write_balance(cur, micro: int, *, user_name: str | None = None,
                  uid: str | None = None) -> int:
    """把余额置为指定 micro，并同步镜像列。返回受影响行数。"""
    global MICRO_OK, _drift_warned
    where, args = _ident(user_name, uid)
    if not MICRO_OK:
        cur.execute(f'UPDATE users SET balence = ? WHERE {where}',
                    (to_yuan(micro),) + args)
        return cur.rowcount or 0
    _init_row(cur, user_name=user_name, uid=uid)
    try:
        # set_set_clause 有两个占位符（真相源 + 镜像），必须传两遍同一个 micro
        cur.execute(f'UPDATE users SET {set_set_clause()} WHERE {where}',
                    (int(micro), int(micro)) + args)
        return cur.rowcount or 0
    except Exception as e:
        # 只有「列不存在」才永久退回旧写法；其它错误（锁等待/断连）必须冒泡，
        # 否则一次瞬时故障就会把全进程的金额口径永久降级。
        if not _is_missing_column_error(e):
            raise
        MICRO_OK = False
        if not _drift_warned:
            _drift_warned = True
            logger.warning(f'balance_micro 不可用，退回旧浮点列（精度回到旧行为）: {e}')
        cur.execute(f'UPDATE users SET balence = ? WHERE {where}',
                    (to_yuan(micro),) + args)
        return cur.rowcount or 0


def adjust_balance(cur, delta_micro: int, *, user_name: str | None = None,
                   uid: str | None = None) -> int:
    """余额自增 ``delta_micro``（可为负），并同步镜像列。返回受影响行数。"""
    global MICRO_OK, _drift_warned
    where, args = _ident(user_name, uid)
    if not MICRO_OK:
        cur.execute(f'UPDATE users SET balence = COALESCE(balence, 0) + ? WHERE {where}',
                    (to_yuan(delta_micro),) + args)
        return cur.rowcount or 0
    _init_row(cur, user_name=user_name, uid=uid)
    try:
        # add_set_clause 有两个占位符（真相源 + 镜像），必须传两遍同一个 delta
        cur.execute(f'UPDATE users SET {add_set_clause()} WHERE {where}',
                    (int(delta_micro), int(delta_micro)) + args)
        return cur.rowcount or 0
    except Exception as e:
        if not _is_missing_column_error(e):
            raise
        MICRO_OK = False
        if not _drift_warned:
            _drift_warned = True
            logger.warning(f'balance_micro 不可用，退回旧浮点列（精度回到旧行为）: {e}')
        cur.execute(f'UPDATE users SET balence = COALESCE(balence, 0) + ? WHERE {where}',
                    (to_yuan(delta_micro),) + args)
        return cur.rowcount or 0


# ---------------------------------------------------------------------------
# 建列 / 回填 / 一致性自检
# ---------------------------------------------------------------------------

def ensure_columns() -> None:
    """幂等补列 + 回填（存量库启动即可用；正式迁移见 0016）。"""
    from . import db as _db
    try:
        conn = _db.get_conn()
    except Exception as e:
        logger.warning(f'money ensure_columns connect failed: {e}')
        return
    try:
        try:
            if _db.is_postgres():
                conn.set_autocommit(True)
        except Exception:
            pass
        cur = conn.cursor()
        for table, col, legacy in MICRO_COLUMNS:
            try:
                cur.execute(f'ALTER TABLE {table} ADD COLUMN {col} BIGINT')
            except Exception:
                pass
        try:
            conn.commit()
        except Exception:
            pass
        # 回填：旧浮点列 → micro（只填 NULL 行）
        for table, col, legacy in MICRO_COLUMNS:
            if not legacy:
                continue
            try:
                cur.execute(
                    f'UPDATE {table} SET {col} = '
                    f'CAST(ROUND(COALESCE({legacy}, 0) * 1000000) AS BIGINT) '
                    f'WHERE {col} IS NULL')
                conn.commit()
            except Exception as e:
                logger.warning(f'money backfill {table}.{col} failed: {e}')
        logger.info('money fixed-point columns ready')
    except Exception as e:
        logger.warning(f'money ensure_columns failed: {e}')
    finally:
        try:
            conn.close()
        except Exception:
            pass


def ensure_once() -> None:
    """进程内只补一次列，避免每次请求都尝试 ALTER。"""
    global _ensured
    if _ensured:
        return
    _ensured = True
    ensure_columns()


def repair_consistency(limit: int = 200) -> dict:
    """以 micro 为准纠正旧浮点镜像，返回统计（供启动自检 / 运维检查）。

    ``drift`` > 0 说明有人绕过本模块直接改了 ``balence``（例如临时 SQL、
    未迁移的旧脚本），日志会点名账号。
    """
    from . import db as _db
    stats = {'checked': 0, 'drift': 0, 'repaired': 0, 'skipped': False}
    try:
        conn = _db.get_conn()
    except Exception as e:
        logger.warning(f'money repair_consistency connect failed: {e}')
        stats['skipped'] = True
        return stats
    try:
        cur = conn.cursor()
        cur.execute(
            'SELECT user_name, balence, balance_micro FROM users '
            'WHERE balance_micro IS NOT NULL AND ABS(balence - balance_micro / 1000000.0) > 0.0000005 '
            f'LIMIT {int(limit)}')
        rows = cur.fetchall() or []
        stats['checked'] = len(rows)
        for row in rows:
            name = row['user_name']
            micro = int(row['balance_micro'] or 0)
            stats['drift'] += 1
            cur.execute('UPDATE users SET balence = ? WHERE user_name = ?',
                        (to_yuan(micro), name))
            stats['repaired'] += 1
            logger.warning(
                f'money mirror drift repaired: user={name} '
                f'mirror={row["balence"]!r} truth_micro={micro}')
        if stats['repaired']:
            try:
                conn.commit()
            except Exception:
                pass
        # 仍为 NULL 的存量行补回填
        try:
            cur.execute(
                'UPDATE users SET balance_micro = '
                'CAST(ROUND(COALESCE(balence, 0) * 1000000) AS BIGINT) '
                'WHERE balance_micro IS NULL')
            if (cur.rowcount or 0) > 0:
                stats['backfilled'] = cur.rowcount
            conn.commit()
        except Exception:
            pass
    except Exception as e:
        logger.warning(f'money repair_consistency failed: {e}')
        stats['skipped'] = True
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return stats
