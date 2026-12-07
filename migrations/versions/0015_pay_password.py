"""独立支付密码（users.pay_password_hash / pay_password_set_at）

背景：历史上转账、红包、注销账号等高风险操作直接复用**登录密码**做二次确认，
一旦登录密码泄露或被会话劫持，资金就没有独立闸门；而 OIDC 外部登录自动建的
账号拿到的是随机密码（用户不知道），资金操作被彻底锁死。

本迁移把支付密码拆成独立凭据：

  - pay_password_hash    TEXT DEFAULT ''   独立支付口令哈希（pbkdf2:sha256）
  - pay_password_set_at  TIMESTAMP         设置时间（仅展示用）

两列默认空 = 行为完全不变（存量用户首次做资金操作时会被引导设置支付密码）。

Revision ID: 0015_pay_password
Revises: 0014_upstream_tool_translate
Create Date: 2026-12-08
"""

from alembic import op
from sqlalchemy import inspect

revision = "0015_pay_password"
down_revision = "0014_upstream_tool_translate"
branch_labels = None
depends_on = None

_TABLE = "users"
_COLUMNS = (
    ("pay_password_hash", "TEXT DEFAULT ''"),
    ("pay_password_set_at", "TIMESTAMP"),
    # 用户是否「自己知道」本地登录密码。OIDC 自动建号的 user_password 是随机占位值，
    # 只看该列非空会把外部登录账号判成「有密码」，于是要求用户输一个他不可能知道的密码。
    #   1 = 注册 / 改密 / 管理员重置过
    #   0 = 外部登录自动建号
    #   NULL = 迁移前的存量数据（按是否存在 OIDC 绑定推断）
    ("password_set", "INTEGER"),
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
            # 并发部署下多实例同时加列，忽略重复列错误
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
