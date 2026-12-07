# -*- coding: utf-8 -*-
"""只读 SQL 守卫（Debug Console 执行 SQL 入口）。"""

import pytest

from APIProxy.sql_guard import SqlGuardError, validate_readonly_sql


def test_plain_select_is_wrapped_with_limit():
    out = validate_readonly_sql('SELECT * FROM users', 10)
    assert out == 'SELECT * FROM (SELECT * FROM users) AS _apx_q LIMIT 10'


def test_trailing_semicolon_is_tolerated():
    out = validate_readonly_sql('SELECT 1;  ', 5)
    assert 'LIMIT 5' in out


def test_multiple_statements_rejected():
    with pytest.raises(SqlGuardError):
        validate_readonly_sql('SELECT 1; DROP TABLE users')


def test_non_select_rejected():
    for sql in ('UPDATE users SET balence = 0', 'DELETE FROM users',
                'CREATE TABLE x (a INT)', 'PRAGMA table_info(users)',
                'ATTACH DATABASE "x" AS y'):
        with pytest.raises(SqlGuardError):
            validate_readonly_sql(sql)


def test_pg_sleep_rejected():
    """一个 SELECT pg_sleep(300) 就能把线程池挂住，必须挡。"""
    with pytest.raises(SqlGuardError):
        validate_readonly_sql('SELECT pg_sleep(300)')
    with pytest.raises(SqlGuardError):
        validate_readonly_sql('SELECT pg_sleep(1) FROM users')


def test_file_and_extension_functions_rejected():
    for sql in ('SELECT load_extension("evil")',
                'SELECT lo_import(\'/etc/passwd\')',
                'SELECT pg_read_file(\'/etc/passwd\')',
                'SELECT pg_ls_dir(\'.\')',
                'SELECT set_config(\'a\',\'b\',false)',
                'SELECT dblink_exec(\'x\',\'delete from t\')'):
        with pytest.raises(SqlGuardError):
            validate_readonly_sql(sql)


def test_with_cte_allowed():
    out = validate_readonly_sql('WITH x AS (SELECT 1) SELECT * FROM x', 3)
    assert out.endswith('LIMIT 3')


def test_literals_do_not_trigger_denylist():
    """字面量里出现 sleep 等词不该被误杀。"""
    out = validate_readonly_sql("SELECT * FROM t WHERE note = 'pg_sleep(1)'", 5)
    assert 'pg_sleep(1)' in out


def test_comments_are_ignored():
    out = validate_readonly_sql('SELECT 1 -- pg_sleep(300)\n', 5)
    assert 'LIMIT 5' in out


def test_limit_is_clamped():
    out = validate_readonly_sql('SELECT 1', 99999)
    assert out.endswith('LIMIT 500')
    out2 = validate_readonly_sql('SELECT 1', 0)
    assert out2.endswith('LIMIT 1')


def test_inner_limit_is_narrowed_not_widened():
    """原语句自带 LIMIT 时，外层再包一层只会更小，不会放大结果集。"""
    out = validate_readonly_sql('SELECT * FROM users LIMIT 5', 100)
    assert 'LIMIT 5' in out and out.endswith('LIMIT 100')


def test_empty_rejected():
    with pytest.raises(SqlGuardError):
        validate_readonly_sql('   ')
    with pytest.raises(SqlGuardError):
        validate_readonly_sql(None)
