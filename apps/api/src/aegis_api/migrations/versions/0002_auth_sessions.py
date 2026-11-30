"""auth sessions（AL-005）: ローカル認証の秘密ハッシュとセッション。

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-30 06:15:28.954208
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import aegis_api.db.types

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "auth_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("actor", sa.String(length=100), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("expires_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("revoked_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.CheckConstraint(
            "length(csrf_hash) = 64 AND csrf_hash NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_auth_sessions_csrf_sha256"),
        ),
        sa.CheckConstraint(
            "length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_auth_sessions_token_sha256"),
        ),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_auth_sessions_expiry_order")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_auth_sessions")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_auth_sessions_token_hash")),
    )
    with op.batch_alter_table("auth_sessions", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_auth_sessions_expires_at"), ["expires_at"], unique=False
        )

    op.create_table(
        "local_credentials",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("salt", sa.String(length=32), nullable=False),
        sa.Column("secret_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "length(salt) = 32 AND salt NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_local_credentials_salt_hex"),
        ),
        sa.CheckConstraint(
            "length(secret_hash) = 64 AND secret_hash NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_local_credentials_hash_hex"),
        ),
        sa.CheckConstraint("id = 1", name=op.f("ck_local_credentials_single_row")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_local_credentials")),
    )


def downgrade() -> None:
    op.drop_table("local_credentials")
    with op.batch_alter_table("auth_sessions", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_auth_sessions_expires_at"))

    op.drop_table("auth_sessions")
