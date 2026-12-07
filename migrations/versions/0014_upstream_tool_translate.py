"""上游「工具调用能力 / 工具提示词位置」

背景：部分上游不支持原生 Function Calling（不认识 tools / tool_choice，甚至
见到 role=tool 就 400）。`tool_translate.py` 提供双向翻译层：请求侧把工具定义
写成结构化工具提示词，响应侧把模型输出的结构化动作 JSON 翻译回标准 tool_calls。

本迁移只加两列，默认「支持原生 FC / 提示词放 system」= 完全不改变既有行为：

  - tool_calls             INTEGER DEFAULT 1   0 = 不支持原生 FC -> 启用翻译层
  - tool_prompt_placement  TEXT DEFAULT 'system'   system | user | both

Revision ID: 0014_upstream_tool_translate
Revises: 0013_upstream_raw_mode
Create Date: 2026-11-09
"""

from alembic import op
from sqlalchemy import inspect

revision = "0014_upstream_tool_translate"
down_revision = "0013_upstream_raw_mode"
branch_labels = None
depends_on = None

_TABLE = "upstreams"
# (列名, DDL)
_COLUMNS = (
    ("tool_calls", "INTEGER DEFAULT 1"),
    ("tool_prompt_placement", "TEXT DEFAULT 'system'"),
)


def upgrade():
    bind = op.get_bind()
    insp = inspect(bind)
    if not insp.has_table(_TABLE):
        return
    existing = {c["name"] for c in insp.get_columns(_TABLE)}
    for column, ddl in _COLUMNS:
        if column in existing:
            continue
        try:
            op.execute(f"ALTER TABLE {_TABLE} ADD COLUMN {column} {ddl}")
        except Exception:
            # 并发部署下多实例同时迁移的重复加列，忽略
            pass


def downgrade():
    bind = op.get_bind()
    insp = inspect(bind)
    if not insp.has_table(_TABLE):
        return
    existing = {c["name"] for c in insp.get_columns(_TABLE)}
    for column, _ddl in _COLUMNS:
        if column not in existing:
            continue
        try:
            op.execute(f"ALTER TABLE {_TABLE} DROP COLUMN {column}")
        except Exception:
            # SQLite 3.35 以下不支持 DROP COLUMN，降级失败不阻断
            pass
