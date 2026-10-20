"""订阅套餐额度权益（对齐 NewAPI「订阅套餐」的额度语义）

此前订阅是空壳：套餐只有展示用的 features 文案，计费链路只读 users.balence，
订阅与否对调用没有任何影响（花钱买了个标签）。本迁移补上真正的权益载体：

- subscription_plans.quota       套餐每周期赠送的额度（元）；0 = 纯展示套餐，行为不变
- user_subscriptions.quota_granted  订阅时锁定的额度快照（套餐后续改价不影响已生效订阅）
- user_subscriptions.quota_used     本周期已消耗额度；退款时回退，不会沉淀成余额

扣费顺序：先扣订阅额度，额度不足的部分再扣余额 —— 未配置 quota 的套餐等价于
不参与计费，因此本迁移对既有部署零行为变化。

Revision ID: 0011_subscription_quota
Revises: 0010_webauthn
Create Date: 2026-10-20
"""

from alembic import op
from sqlalchemy import inspect

revision = "0011_subscription_quota"
down_revision = "0010_webauthn"
branch_labels = None
depends_on = None

# (表名, 列名, 类型)
_COLUMNS = (
    ("subscription_plans", "quota", "REAL DEFAULT 0"),
    ("user_subscriptions", "quota_granted", "REAL DEFAULT 0"),
    ("user_subscriptions", "quota_used", "REAL DEFAULT 0"),
)


def upgrade():
    bind = op.get_bind()
    insp = inspect(bind)
    for table, column, ddl in _COLUMNS:
        if not insp.has_table(table):
            continue  # 表由 smart_init 兜底创建，缺表时跳过交由其处理
        existing = {c["name"] for c in insp.get_columns(table)}
        if column in existing:
            continue
        try:
            op.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
        except Exception:
            # 并发部署下多实例同时迁移时的重复加列，忽略
            pass


def downgrade():
    bind = op.get_bind()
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
