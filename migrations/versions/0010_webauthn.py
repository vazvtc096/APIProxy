"""WebAuthn / 通行密钥凭据表（对齐 NewAPI 通行密钥登录）

- webauthn_credentials：注册后的 COSE 公钥与签名计数器
- 用途：① 登录第二因素（密码通过后）；② 无密码登录（discoverable credential）
- 方言无关（SQLite / PostgreSQL 通用）；幂等可重入

Revision ID: 0010_webauthn
Revises: 0009_async_tasks
Create Date: 2026-10-20
"""

from alembic import op
from sqlalchemy import inspect

revision = "0010_webauthn"
down_revision = "0009_async_tasks"
branch_labels = None
depends_on = None

_TABLE = "webauthn_credentials"


def upgrade():
    bind = op.get_bind()
    if inspect(bind).has_table(_TABLE):
        return
    op.execute(
        """
        CREATE TABLE webauthn_credentials (
            credential_id TEXT PRIMARY KEY,
            user_name     TEXT NOT NULL,
            public_key    TEXT NOT NULL,
            alg           INTEGER NOT NULL,
            sign_count    INTEGER DEFAULT 0,
            transports    TEXT DEFAULT '',
            aaguid        TEXT DEFAULT '',
            label         TEXT DEFAULT '',
            rp_id         TEXT DEFAULT '',
            created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_used_at  TIMESTAMP
        )
        """
    )
    try:
        op.execute("CREATE INDEX idx_webauthn_user ON webauthn_credentials(user_name)")
    except Exception:
        pass


def downgrade():
    bind = op.get_bind()
    if not inspect(bind).has_table(_TABLE):
        return
    try:
        op.execute("DROP INDEX idx_webauthn_user")
    except Exception:
        pass
    op.execute("DROP TABLE webauthn_credentials")
