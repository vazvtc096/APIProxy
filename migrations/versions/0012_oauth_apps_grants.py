"""OAuth：应用图标资料 + 用户授权有效期（7 天）

背景（本轮改革的三个诉求）：

1. **注册式应用**：原先内置的 `default` 客户端是「免注册、任意回调」的公开特例，
   第三方只要知道地址就能发起授权。改为必须先创建应用、拿到 App ID / App Secret，
   授权页展示的应用名与图标也从服务端库里读，不再由调用方随意传。
2. **授权有效期**：同一用户对同一应用的授权 7 天内有效，期间不必重复确认；
   超过 7 天（或 scope 有扩大）才重新弹授权页。
3. **授权页图标**：卡片顶部要显示被授权应用自己的图标。

本迁移只做存储层，业务逻辑见 `oauth.py`：
- `oauth_clients` 增加 `logo_base64`（图标，data URL 或裸 base64）、`description`、`client_url`
- 新建 `oauth_grants` 记录「谁在什么时候授权了哪个应用的哪些 scope」，`expires_at` 为整数
  epoch 秒（刻意不用 REAL，避免 PG float4 的 64 秒级精度漂移影响有效期判断）

Revision ID: 0012_oauth_apps_grants
Revises: 0011_subscription_quota
Create Date: 2026-11-08
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "0012_oauth_apps_grants"
down_revision = "0011_subscription_quota"
branch_labels = None
depends_on = None

# (表名, 列名, 类型)
_COLUMNS = (
    ("oauth_clients", "logo_base64", "TEXT DEFAULT ''"),
    ("oauth_clients", "description", "TEXT DEFAULT ''"),
    ("oauth_clients", "client_url", "TEXT DEFAULT ''"),
)


def upgrade():
    bind = op.get_bind()
    insp = inspect(bind)

    # 1) oauth_clients 补应用资料列（表由 smart_init 基线创建，缺表时跳过）
    for table, column, ddl in _COLUMNS:
        if not insp.has_table(table):
            continue
        existing = {c["name"] for c in insp.get_columns(table)}
        if column in existing:
            continue
        try:
            op.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
        except Exception:
            # 并发部署下多实例同时迁移的重复加列，忽略
            pass

    # 2) 授权记录表（用户 × 应用，唯一一条，含 7 天有效期）
    insp = inspect(bind)
    if not insp.has_table("oauth_grants"):
        op.create_table(
            "oauth_grants",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("client_id", sa.Text, nullable=False),
            sa.Column("user_uid", sa.Text, nullable=False),
            sa.Column("user_name", sa.Text),
            sa.Column("scope", sa.Text),
            # 整数 epoch 秒：跨 SQLite / PostgreSQL 精确一致
            sa.Column("granted_at", sa.BigInteger),
            sa.Column("expires_at", sa.BigInteger),
            sa.Column("revoked", sa.Integer, server_default="0"),
        )
        op.create_index(
            "uq_oauth_grants_client_user", "oauth_grants",
            ["client_id", "user_uid"], unique=True,
        )
        op.create_index("idx_oauth_grants_user", "oauth_grants", ["user_uid"])


def downgrade():
    bind = op.get_bind()
    insp = inspect(bind)
    if insp.has_table("oauth_grants"):
        try:
            op.drop_table("oauth_grants")
        except Exception:
            pass

    insp = inspect(bind)
    for table, column, _ddl in _COLUMNS:
        if not insp.has_table(table):
            continue
        existing = {c["name"] for c in insp.get_columns(table)}
        if column not in existing:
            continue
        try:
            op.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
        except Exception:
            # SQLite 3.35 以下不支持 DROP COLUMN，降级失败不阻断
            pass
