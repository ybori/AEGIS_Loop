"""send approvals（AL-119 / AL-101 G4-F10）: AI への送信の承認を、1 回だけ使える記録として残す。

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-03 00:00:00.000000

新しいテーブルを足すだけ（既存のテーブル・行は変えない）。repair_id の一意制約で、1 つの下書きの
承認は 1 回だけ使える（失敗のあとの再送は新しい下書きと承認が要る）。
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import aegis_api.db.types

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "send_approvals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("repair_id", sa.Uuid(), nullable=False),
        sa.Column("actor", sa.String(length=100), nullable=False),
        sa.Column("subject_digest", sa.String(length=64), nullable=False),
        sa.Column("policy_digest", sa.String(length=64), nullable=False),
        sa.Column("provider", sa.String(length=50), nullable=False),
        sa.Column("model", sa.String(length=100), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("expires_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_send_approvals_expiry_order")),
        sa.CheckConstraint(
            "length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_send_approvals_policy_sha256"),
        ),
        sa.CheckConstraint(
            "length(subject_digest) = 64 AND subject_digest NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_send_approvals_subject_sha256"),
        ),
        sa.ForeignKeyConstraint(
            ["repair_id"],
            ["repairs.id"],
            name=op.f("fk_send_approvals_repair_id_repairs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_send_approvals")),
        sa.UniqueConstraint("repair_id", name=op.f("uq_send_approvals_repair_id")),
    )
    with op.batch_alter_table("send_approvals", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_send_approvals_repair_id"), ["repair_id"], unique=False
        )


def downgrade() -> None:
    # 承認の記録が残っていれば失敗させる（記録を黙って消さない。0006 と同じ扱い）
    count = op.get_bind().execute(sa.text("SELECT count(*) FROM send_approvals")).scalar()
    if count:
        raise RuntimeError("send_approvals has records; refusing to drop them on downgrade")
    with op.batch_alter_table("send_approvals", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_send_approvals_repair_id"))
    op.drop_table("send_approvals")
