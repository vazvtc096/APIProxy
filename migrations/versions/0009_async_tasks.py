"""异步任务：统一任务 API 的持久化记录（对齐 NewAPI /v1/tasks 任务制）

- async_tasks 表：提交异步媒体/文本任务后返回 task_id，客户端轮询状态与产物
- 用途：视频生成等长耗时请求不必长时间挂住 HTTP 连接（原同步链路会撞网关/反代超时）
- 幂等可重入，方言无关（SQLite / PostgreSQL 通用；主键类型按方言选择）

Revision ID: 0009_async_tasks
Revises: 0008_upstream_weight_totp
Create Date: 2026-10-20
"""

from alembic import op
from sqlalchemy import inspect

revision = "0009_async_tasks"
down_revision = "0008_upstream_weight_totp"
branch_labels = None
depends_on = None


def _dialect() -> str:
    return op.get_bind().dialect.name


def _pk_type() -> str:
    """自增主键类型：PG 用 SERIAL，SQLite 用 INTEGER PRIMARY KEY AUTOINCREMENT。"""
    return "SERIAL PRIMARY KEY" if _dialect() == "postgresql" else "INTEGER PRIMARY KEY AUTOINCREMENT"


def upgrade() -> None:
    insp = inspect(op.get_bind())
    if "async_tasks" in insp.get_table_names():
        return
    op.execute(f"""
        CREATE TABLE IF NOT EXISTS async_tasks (
            id {_pk_type()},
            task_id VARCHAR NOT NULL UNIQUE,
            owner VARCHAR NOT NULL,
            plugin_key VARCHAR NOT NULL,
            kind VARCHAR NOT NULL,
            model VARCHAR,
            status VARCHAR DEFAULT 'pending',
            progress INTEGER DEFAULT 0,
            result_json TEXT,
            error VARCHAR,
            poll_count INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            finished_at TIMESTAMP
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS idx_async_tasks_owner ON async_tasks(owner)")
    op.execute("CREATE INDEX IF NOT EXISTS idx_async_tasks_status ON async_tasks(status)")


def downgrade() -> None:
    insp = inspect(op.get_bind())
    if "async_tasks" not in insp.get_table_names():
        return
    op.execute("DROP TABLE async_tasks")
