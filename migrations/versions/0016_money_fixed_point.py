"""金额改为定点数（整数 micro 元）

背景：余额、订阅额度、计费单价一直用 float / SQL REAL 存算，靠 ``round(x, 6)``
兜精度。token 计费单笔常在 1e-6 元量级，几十万次累加后会漂移到分位，对账无法
归因；float 比较还会在「余额刚好够」时误判。

本迁移新增整数真相源列，并把旧浮点列降级为**只读镜像**（由 money.py 在同一事务
内同步写入，供未迁移的读路径 / 模板 / Java 侧继续使用）：

  users.balance_micro                    BIGINT   余额，1 元 = 1_000_000
  user_subscriptions.quota_granted_micro BIGINT   套餐额度快照
  user_subscriptions.quota_used_micro    BIGINT   本周期已用额度

回填口径：``ROUND(balence * 1000000)``（四舍五入到 6 位小数，与旧 round(..., 6)
对齐）。列可空，NULL 表示尚未回填；运行时 money.py 会就地回填，保证滚动升级时
旧代码写入的行也能被正确接管。

Revision ID: 0016_money_fixed_point
Revises: 0015_pay_password
Create Date: 2026-12-08
"""

from alembic import op
from sqlalchemy import inspect

revision = "0016_money_fixed_point"
down_revision = "0015_pay_password"
branch_labels = None
depends_on = None

# (表, 真相源列, 旧浮点列)
_COLUMNS = (
    ("users", "balance_micro", "balence"),
    ("user_subscriptions", "quota_granted_micro", "quota_granted"),
    ("user_subscriptions", "quota_used_micro", "quota_used"),
)


def _has_column(insp, table: str, column: str) -> bool:
    try:
        return column in {c["name"] for c in insp.get_columns(table)}
    except Exception:
        return False


def upgrade():
    bind = op.get_bind()
    insp = inspect(bind)
    for table, column, legacy in _COLUMNS:
        if not insp.has_table(table):
            continue
        if not _has_column(insp, table, column):
            try:
                op.execute(f"ALTER TABLE {table} ADD COLUMN {column} BIGINT")
            except Exception:
                # 并发部署下多实例同时加列，忽略重复列错误
                pass
        if not _has_column(insp, table, column) or not _has_column(insp, table, legacy):
            continue
        try:
            op.execute(
                f"UPDATE {table} SET {column} = "
                f"CAST(ROUND(COALESCE({legacy}, 0) * 1000000) AS BIGINT) "
                f"WHERE {column} IS NULL"
            )
        except Exception:
            # 回填失败不阻断迁移：money.py 启动时会再补一次
            pass


def downgrade():
    bind = op.get_bind()
    insp = inspect(bind)
    for table, column, _legacy in _COLUMNS:
        if not insp.has_table(table) or not _has_column(insp, table, column):
            continue
        try:
            op.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
        except Exception:
            # SQLite 3.35 以下不支持 DROP COLUMN，降级失败不阻断
            pass
