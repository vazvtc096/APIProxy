"""上游「原始模式」开关（raw_mode）

背景：部分上游（自建 / 中转 / 逆向 / 部分国产模型）不把思考内容放进
`delta.reasoning_content`，而是内联在正文里：

    <think>先算一下 3+4……</think>答案是 7

按标准 OpenAI 语义解析时，`<think>` 标签会被当成正文原样显示。给上游加一个
`raw_mode` 开关后，网关在出口处把内联思考块搬到 `reasoning_content`，正文只留
真正的回答（实现见 `raw_rewrite.py`）。

本迁移只加一列，语义与 `weight`/`model_configs` 同款：整数 0/1，默认 0（关闭），
关闭时行为与加列前完全一致。

Revision ID: 0013_upstream_raw_mode
Revises: 0012_oauth_apps_grants
Create Date: 2026-11-08
"""

from alembic import op
from sqlalchemy import inspect

revision = "0013_upstream_raw_mode"
down_revision = "0012_oauth_apps_grants"
branch_labels = None
depends_on = None

_TABLE = "upstreams"
_COLUMN = "raw_mode"
_DDL = "INTEGER DEFAULT 0"


def upgrade():
    bind = op.get_bind()
    insp = inspect(bind)
    # upstreams 表由 smart_init 基线创建；缺表时跳过（首次启动会由 smart_init 建全）
    if not insp.has_table(_TABLE):
        return
    existing = {c["name"] for c in insp.get_columns(_TABLE)}
    if _COLUMN in existing:
        return
    try:
        op.execute(f"ALTER TABLE {_TABLE} ADD COLUMN {_COLUMN} {_DDL}")
    except Exception:
        # 并发部署下多实例同时迁移的重复加列，忽略
        pass


def downgrade():
    bind = op.get_bind()
    insp = inspect(bind)
    if not insp.has_table(_TABLE):
        return
    existing = {c["name"] for c in insp.get_columns(_TABLE)}
    if _COLUMN not in existing:
        return
    try:
        op.execute(f"ALTER TABLE {_TABLE} DROP COLUMN {_COLUMN}")
    except Exception:
        # SQLite 3.35 以下不支持 DROP COLUMN，降级失败不阻断
        pass
