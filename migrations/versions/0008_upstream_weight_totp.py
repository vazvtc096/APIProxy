"""渠道权重 + 两步验证（TOTP）

- upstreams 新列：weight（同优先级内加权随机，0 = 不参与调度，默认 1）
- users 新列：totp_secret（Base32 密钥）/ totp_enabled（开关）/ totp_recovery（恢复码哈希，
  逗号分隔）/ totp_pending_at（setup 时间戳，用于未完成绑定的过期清理）

幂等可重入，且方言无关（SQLite / PostgreSQL 通用）。

Revision ID: 0008_upstream_weight_totp
Revises: 0007_payment_columns
Create Date: 2026-10-19
"""

from alembic import op
from sqlalchemy import inspect

revision = "0008_upstream_weight_totp"
down_revision = "0007_payment_columns"
branch_labels = None
depends_on = None


def _add_column(table: str, column: str, ddl: str) -> None:
    insp = inspect(op.get_bind())
    if table not in insp.get_table_names():
        return
    if column not in {c["name"] for c in insp.get_columns(table)}:
        op.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def upgrade() -> None:
    _add_column("upstreams", "weight", "INTEGER DEFAULT 1")
    _add_column("users", "totp_secret", "TEXT DEFAULT ''")
    _add_column("users", "totp_enabled", "INTEGER DEFAULT 0")
    _add_column("users", "totp_recovery", "TEXT DEFAULT ''")
    _add_column("users", "totp_pending_at", "TIMESTAMP")


def downgrade() -> None:
    # 保留列不删（列回删丢数据；空/0 即视为未启用）
    pass
