"""project registration（AL-006）: 登録時のコミット SHA と表示用パス。

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-30 06:44:50.654162
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.add_column(sa.Column("registered_commit_sha", sa.String(length=40), nullable=True))
        batch_op.add_column(sa.Column("display_path", sa.String(length=4096), nullable=True))
        batch_op.create_check_constraint(
            "registered_sha",
            "registered_commit_sha IS NULL OR (length(registered_commit_sha) = 40 "
            "AND registered_commit_sha NOT GLOB '*[^0-9a-f]*')",
        )


def downgrade() -> None:
    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.drop_constraint(op.f("ck_projects_registered_sha"), type_="check")
        batch_op.drop_column("display_path")
        batch_op.drop_column("registered_commit_sha")
