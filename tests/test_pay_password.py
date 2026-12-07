# -*- coding: utf-8 -*-
"""支付密码与统一 step-up 校验。

重点覆盖安全约束：
  * 登录密码**不能**当作资金因子；
  * 支付密码**不能**与登录密码相同；
  * 首次设置需要再确认一次身份（防会话劫持后直接设口令转钱）；
  * 未设置时返回 need_setup（不静默退回登录密码）；
  * 连续失败锁定。
"""

import pytest

from APIProxy import apikey, core, pay_password, twofa


def _mk_user(name: str, password: str = 'loginpass123') -> str:
    """在测试库里造一个普通用户（幂等）。"""
    import hashlib
    uid = hashlib.md5(name.encode()).hexdigest()[:12]
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM users WHERE user_name = ?", (name,))
            cur.execute(
                "INSERT INTO users (user_name, user_password, uid, balence) VALUES (?,?,?,0)",
                (name, apikey.hash_password(password), uid))
            conn.commit()
    finally:
        conn.close()
    pay_password.ensure_once()
    pay_password.clear_pay_password(name)
    pay_password._clear_fails(name)
    return name


def test_need_setup_when_unset():
    u = _mk_user('pw_unset')
    ok, reason = pay_password.step_up(u, pay_password='whatever')
    assert ok is False
    assert reason == 'invalid_pay_password' or reason == 'need_setup'

    ok, reason = pay_password.step_up(u)          # 什么都没带
    assert ok is False and reason == 'need_setup'


def test_login_password_is_not_a_fund_factor():
    u = _mk_user('pw_login_only', password='loginpass123')
    # 即使把登录密码作为 pay_password 传进去，也必须失败（此时未设置支付密码）
    ok, _ = pay_password.step_up(u, pay_password='loginpass123')
    assert ok is False


def test_first_set_requires_confirmation_when_login_password_exists():
    u = _mk_user('pw_first_confirm', password='loginpass123')
    ok, err = pay_password.set_pay_password(u, 'paypass456')
    assert ok is False
    assert '登录密码' in err or '动态验证码' in err

    ok, err = pay_password.set_pay_password(u, 'paypass456', login_password='wrongpass')
    assert ok is False

    ok, err = pay_password.set_pay_password(u, 'paypass456', login_password='loginpass123')
    assert ok is True, err
    assert pay_password.has_pay_password(u) is True


def test_pay_password_cannot_equal_login_password():
    u = _mk_user('pw_equal', password='loginpass123')
    ok, err = pay_password.set_pay_password(u, 'loginpass123', login_password='loginpass123')
    assert ok is False
    assert '登录密码' in err


def test_step_up_with_pay_password_and_wrong_attempts():
    u = _mk_user('pw_use', password='loginpass123')
    ok, _ = pay_password.set_pay_password(u, 'paypass456', login_password='loginpass123')
    assert ok

    ok, reason = pay_password.step_up(u, pay_password='paypass456')
    assert ok is True and reason == 'pay_password'

    # 登录密码依然不能当资金口令
    ok, reason = pay_password.step_up(u, pay_password='loginpass123')
    assert ok is False


def test_lockout_after_repeated_failures():
    u = _mk_user('pw_lock', password='loginpass123')
    pay_password.set_pay_password(u, 'paypass456', login_password='loginpass123')
    pay_password._clear_fails(u)

    for _ in range(pay_password._FAIL_LIMIT):
        pay_password.step_up(u, pay_password='wrongpass')

    ok, reason = pay_password.step_up(u, pay_password='paypass456')
    assert ok is False and reason == 'attempts_exceeded'
    pay_password._clear_fails(u)


def test_totp_works_as_fund_factor():
    u = _mk_user('pw_totp', password='loginpass123')
    secret, _uri = twofa.begin_setup(u)
    assert secret
    codes, err = twofa.confirm_enable(u, twofa.code_at(secret))
    assert codes, err

    ok, reason = pay_password.step_up(u, totp_code=twofa.code_at(secret))
    assert ok is True and reason == 'totp'

    # 未验证码时 fail
    ok, _ = pay_password.step_up(u, totp_code='000000')
    assert ok is False


def test_matches_pay_password_does_not_count_as_failure():
    u = _mk_user('pw_match', password='loginpass123')
    pay_password.set_pay_password(u, 'paypass456', login_password='loginpass123')
    pay_password._clear_fails(u)
    for _ in range(pay_password._FAIL_LIMIT + 2):
        assert pay_password.matches_pay_password(u, 'nope') is False
    # 不进入锁定
    ok, reason = pay_password.step_up(u, pay_password='paypass456')
    assert ok is True, reason


def _mk_oidc_user(name: str) -> str:
    """模拟 OIDC 自动建号：有随机占位密码，但 password_set=0。"""
    import hashlib
    uid = hashlib.md5(('oidc:' + name).encode()).hexdigest()[:12]
    conn = core._get_conn()
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM users WHERE user_name = ?", (name,))
            cur.execute(
                "INSERT INTO users (user_name, user_password, uid, balence, password_set) "
                "VALUES (?,?,?,0,0)",
                (name, apikey.hash_password('random-placeholder-pw'), uid))
            conn.commit()
    finally:
        conn.close()
    pay_password.ensure_once()
    pay_password._clear_fails(name)
    return name


def test_oidc_user_is_not_asked_for_login_password():
    """OIDC 建号不该被判成「有登录密码」——那正是用户被要求输密码的根因。"""
    u = _mk_oidc_user('pw_oidc')
    assert pay_password.has_local_login_password(u) is False
    # 首次设置支付密码不需要登录密码
    ok, err = pay_password.set_pay_password(u, 'paypass789')
    assert ok is True, err
    ok, reason = pay_password.step_up(u, pay_password='paypass789')
    assert ok is True and reason == 'pay_password'


def test_legacy_null_password_set_without_oidc_link_counts_as_password():
    u = _mk_user('pw_legacy')
    # 模拟迁移前存量数据：password_set 为 NULL
    conn = core._get_conn()
    try:
        with conn:
            conn.execute("UPDATE users SET password_set = NULL WHERE user_name = ?", (u,))
            conn.commit()
    finally:
        conn.close()
    assert pay_password.has_local_login_password(u) is True
