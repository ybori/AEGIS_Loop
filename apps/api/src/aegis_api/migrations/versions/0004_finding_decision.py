"""finding decision（AL-017）: 判定の理由・期限・操作者・説明テンプレート。

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-30 11:14:22.274158
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import aegis_api.db.types

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(sa.Column("decision_reason", sa.String(length=1000), nullable=True))
        batch_op.add_column(sa.Column("decided_by", sa.String(length=100), nullable=True))
        batch_op.add_column(
            sa.Column("decided_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True)
        )
        batch_op.add_column(
            sa.Column("risk_expires_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True)
        )
        batch_op.add_column(sa.Column("explanation_rule_id", sa.String(length=200), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_column("explanation_rule_id")
        batch_op.drop_column("risk_expires_at")
        batch_op.drop_column("decided_at")
        batch_op.drop_column("decided_by")
        batch_op.drop_column("decision_reason")
