# -*- coding: utf-8 -*-
"""金额定点数（micro 元）与全项目写入口径守卫。

覆盖三件事：
1. 解析/格式化：四舍五入到 6 位、非法输入拒绝、上限；
2. 精度：小额度累加不漂移，比较不再受浮点末位误差影响；
3. 口径唯一性：除 money.py 自身，任何模块都不得直接 `UPDATE users SET balence`
   （否则真相源与镜像分叉，用户看到的余额和实际能花的钱不一致）。
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from APIProxy import core, money


def test_parse_rounds_to_six_places():
    assert money.to_micro(1) == 1_000_000
    assert money.to_micro(0.1) == 100_000
    assert money.to_micro('0.000001') == 1
    # 7 位小数四舍五入到 6 位（ROUND_HALF_UP）
    assert money.to_micro('0.0000015') == 2
    assert money.to_micro('0.0000014') == 1
    assert money.to_micro(None) == 0
    assert money.to_micro('') == 0
    # 带千分位与全角逗号的用户输入
    assert money.to_micro('1,234.5') == 1_234_500_000


def test_parse_rejects_bad_input():
    for bad in ('abc', '1e999999', float('inf'), float('nan'), [], {}):
        with pytest.raises(money.MoneyError):
            money.to_micro(bad)
    with pytest.raises(money.MoneyError):
        money.to_micro(-1)
    # 显式允许负数时可用（退款/透支）
    assert money.to_micro(-1, allow_negative=True) == -1_000_000
    with pytest.raises(money.MoneyError):
        money.to_micro(10 ** 12)  # 超过 10 亿元上限


def test_user_amount_requires_positive():
    with pytest.raises(money.MoneyError):
        money.parse_user_amount(0)
    with pytest.raises(money.MoneyError):
        money.parse_user_amount(-5)
    with pytest.raises(money.MoneyError):
        money.parse_user_amount(1001, max_yuan=1000)
    assert money.parse_user_amount('0.01') == 10_000


def test_accumulation_does_not_drift():
    """经典的浮点累加误差在这套口径下必须消失。"""
    # 浮点：0.000001 累加 1000 次并不等于 0.001
    f = 0.0
    for _ in range(1000):
        f += 0.000001
    # 整数口径：精确
    m = 0
    unit = money.to_micro('0.000001')
    for _ in range(1000):
        m += unit
    assert m == money.to_micro('0.001')
    assert money.to_micro(f) == m  # 连浮点误差本身也被规范化掉


def test_comparison_at_boundary():
    """余额刚好够时不能被拒（旧 float 下会因末位误差误判）。"""
    balance = money.to_micro('0.1') + money.to_micro('0.2')
    price = money.to_micro('0.3')
    assert balance == price
    assert balance - price == 0


def test_fmt():
    assert money.fmt(1_234_567_890) == '1234.57'
    assert money.fmt(1_000_000) == '1.00'
    assert money.fmt(-2_500_000) == '-2.50'
    assert money.fmt(1_234_567_890, 6) == '1234.567890'
    assert money.fmt(None) == '0.00'


def test_to_yuan_roundtrip():
    for v in ('0', '0.000001', '12.345678', '-3.5'):
        micro = money.to_micro(v, allow_negative=True)
        assert money.to_micro(money.to_yuan(micro), allow_negative=True) == micro


# ---------------------------------------------------------------------------
# 写入路径：真相源 + 镜像
# ---------------------------------------------------------------------------

def _mk_user(name='money_u', balence='0'):
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM users WHERE user_name = ?", (name,))
            cur.execute(
                "INSERT INTO users (user_name, user_password, uid, balence) "
                "VALUES (?, '', ?, ?)", (name, _uid_for(name), float(balence)))
            conn.commit()
    finally:
        conn.close()
    return name


def _uid_for(name: str) -> str:
    """12 位十六进制 UID（项目约定），按用户名派生，保证同库内不撞唯一约束。"""
    import hashlib
    return hashlib.sha1(name.encode('utf-8')).hexdigest()[:12]


def _row(name):
    conn = core._get_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT balance_micro, balence FROM users WHERE user_name = ?", (name,))
        return dict(cur.fetchone())
    finally:
        conn.close()


def test_write_and_adjust_sync_mirror():
    u = _mk_user('money_sync', '10.5')
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            money.adjust_balance(cur, money.to_micro('0.25'), user_name=u)
            conn.commit()
    finally:
        conn.close()
    row = _row(u)
    assert row['balance_micro'] == money.to_micro('10.75')
    assert abs(row['balence'] - 10.75) < 1e-9


def test_adjust_if_enough_never_overdraws():
    u = _mk_user('money_cas', '1.00')
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            assert money.adjust_balance_if_enough(cur, money.to_micro('2'), user_name=u) is False
            assert money.adjust_balance_if_enough(cur, money.to_micro('1'), user_name=u) is True
            conn.commit()
    finally:
        conn.close()
    assert _row(u)['balance_micro'] == 0


def test_repair_consistency_fixes_drift():
    """有人绕过 money 直接改 balence 时，镜像漂移要被纠正（以 micro 为准）。"""
    u = _mk_user('money_drift', '5.00')
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            money.write_balance(cur, money.to_micro('5'), user_name=u)
            conn.commit()
            # 模拟旧脚本直接写浮点列
            cur.execute("UPDATE users SET balence = 999 WHERE user_name = ?", (u,))
            conn.commit()
    finally:
        conn.close()
    stats = money.repair_consistency()
    assert stats['drift'] >= 1
    assert _row(u)['balance_micro'] == money.to_micro('5')


# ---------------------------------------------------------------------------
# 口径守卫：禁止绕过 money 模块裸写余额
# ---------------------------------------------------------------------------

def _iter_py_files():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in ('.git', '.venv', '__pycache__', 'java', 'tests', 'native')]
        for fn in filenames:
            if fn.endswith('.py'):
                yield os.path.join(dirpath, fn)


def test_no_raw_balance_writes_outside_money_module():
    """除 money.py 与 core_billing 的说明性注释外，不得出现 `SET balence`。

    裸写会让 balance_micro 真相源与浮点镜像分叉：用户看到的余额（镜像）与
    实际可扣的钱（真相源）不一致，是「钱凭空消失」类事故的根因。
    """
    offenders = []
    for path in _iter_py_files():
        if os.path.basename(path) == 'money.py':
            continue
        with open(path, encoding='utf-8', errors='replace') as fh:
            for lineno, line in enumerate(fh, 1):
                # 只认代码里的 SQL 字面量（前面紧跟引号），文档/注释里的反引号示例跳过
                if ("'UPDATE users SET balence" in line or '"UPDATE users SET balence' in line
                        or "f'UPDATE users SET balence" in line
                        or 'f"UPDATE users SET balence' in line):
                    offenders.append(f'{os.path.relpath(path)}:{lineno}: {line.strip()}')
    assert not offenders, '发现绕过 money 模块的余额裸写：\n' + '\n'.join(offenders)
