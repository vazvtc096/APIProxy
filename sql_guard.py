# -*- coding: utf-8 -*-
"""只读 SQL 校验（Debug Console 的「执行 SQL」入口）。

历史实现只判断「是不是以 SELECT 开头」，这挡不住任何真正危险的东西：

* ``SELECT pg_sleep(300)`` —— 挂住线程池，管理员面板一个请求就能让全站排队；
* ``SELECT load_extension(...)``（SQLite）/ ``lo_import``、``COPY ... FROM PROGRAM``（PG）
  —— 读写服务器文件甚至执行命令；
* ``SELECT ... FROM huge_table`` —— 无界全表扫描，直接把内存打满；
* ``SELECT 1; DROP TABLE users`` —— 多语句。

本模块用**白名单式结构校验 + 危险函数黑名单 + 强制外层 LIMIT**收口，
并且做成纯函数，便于单测（不需要真数据库）。
"""

from __future__ import annotations

import re

__all__ = ['SqlGuardError', 'validate_readonly_sql', 'MAX_LIMIT']

MAX_LIMIT = 500

# 危险函数/关键字：跨方言的「能造成副作用或拖死实例」清单。
# 注意只匹配函数调用形态（后跟可选空白 + 左括号），避免误伤列名。
_DENY_PATTERNS = (
    r'\bpg_sleep\s*\(',
    r'\bpg_sleep_for\s*\(',
    r'\bpg_sleep_until\s*\(',
    r'\bpg_read_file\s*\(',
    r'\bpg_read_binary_file\s*\(',
    r'\bpg_ls_dir\s*\(',
    r'\bpg_stat_file\s*\(',
    r'\blo_import\s*\(',
    r'\blo_export\s*\(',
    r'\bdblink\s*\(',
    r'\bdblink_exec\s*\(',
    r'\bload_extension\s*\(',
    r'\bset_config\s*\(',
    r'\bpg_terminate_backend\s*\(',
    r'\bpg_cancel_backend\s*\(',
    r'\bcurrent_setting\s*\(',
    r'\bsleep\s*\(',
    r'\bbenchmark\s*\(',
    r'\bxp_cmdshell\b',
)

# 语句级禁区（写入/执行/导出）
_DENY_KEYWORDS = (
    ' insert ', ' update ', ' delete ', ' merge ', ' drop ', ' alter ',
    ' create ', ' truncate ', ' grant ', ' revoke ', ' copy ', ' call ',
    ' do ', ' vacuum ', ' analyze ', ' attach ', ' detach ', ' pragma ',
    ' into outfile', ' into dumpfile', ' set ', ' begin ', ' commit ', ' rollback ',
)

_DENY_RE = [re.compile(p, re.IGNORECASE) for p in _DENY_PATTERNS]

# 顶层 LIMIT 检测：只在括号深度 0 处找
_LIMIT_RE = re.compile(r'\blimit\b', re.IGNORECASE)


class SqlGuardError(ValueError):
    """SQL 被拒绝（附带给用户看的原因）。"""


def _strip_literals(sql: str) -> str:
    """把字符串字面量替换成占位，避免注释/字面量里的词触发误判。"""
    sql = re.sub(r"'(?:''|[^'])*'", "''", sql)
    sql = re.sub(r'"(?:""|[^"])*"', '""', sql)
    sql = re.sub(r'--[^\n]*', ' ', sql)
    sql = re.sub(r'/\*.*?\*/', ' ', sql, flags=re.DOTALL)
    return sql


def _has_top_level_limit(sql: str) -> bool:
    depth = 0
    for i, ch in enumerate(sql):
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth = max(0, depth - 1)
        elif depth == 0 and _LIMIT_RE.match(sql, i):
            return True
    return False


def validate_readonly_sql(sql: str, limit: int = 100) -> str:
    """校验并返回可安全执行的 SQL（已套上外层 LIMIT）。

    校验规则：
    1. 必须是**单条**语句（尾部可有分号，中间不允许出现分号）；
    2. 必须以 ``SELECT`` 或 ``WITH`` 开头；
    3. 不得出现任何写/执行/导出关键字或危险函数；
    4. 统一包成 ``SELECT * FROM (原语句) AS _apx_q LIMIT n``，
       这样即便原语句自带 LIMIT 也只是被收窄，不会出现无界结果集。
    """
    if not isinstance(sql, str) or not sql.strip():
        raise SqlGuardError('SQL 不能为空')
    raw = sql.strip()
    # 允许尾部一个分号
    body = raw[:-1].rstrip() if raw.endswith(';') else raw
    if ';' in _strip_literals(body):
        raise SqlGuardError('只允许单条语句（检测到多语句分隔符）')

    normalized = _strip_literals(body).strip()
    upper = normalized.upper()
    if not (upper.startswith('SELECT') or upper.startswith('WITH')):
        raise SqlGuardError('只允许 SELECT / WITH 查询')

    for rx in _DENY_RE:
        m = rx.search(normalized)
        if m:
            raise SqlGuardError(f'query 被拒绝：包含危险函数 {m.group(0).strip()}')

    padded = ' ' + ' '.join(normalized.lower().split()) + ' '
    for kw in _DENY_KEYWORDS:
        if kw in padded:
            raise SqlGuardError(f'query 被拒绝：包含非只读关键字 {kw.strip()}')

    try:
        cap = int(limit)
    except (TypeError, ValueError):
        cap = 100
    cap = max(1, min(cap, MAX_LIMIT))

    # 已自带顶层 LIMIT 的语句也一并包起来：嵌套 LIMIT 只会更小，不会更大
    return f'SELECT * FROM ({body}) AS _apx_q LIMIT {cap}'
