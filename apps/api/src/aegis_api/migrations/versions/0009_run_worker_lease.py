"""run worker lease（AL-117 / T24, NFR03）: 実行中の run を持つワーカーと、その生存の印。

Revision ID: 0009
Revises: 0006
Create Date: 2026-12-03 00:00:00.000000

`run_leases` は run ごとに、run を取り出したワーカーの識別子（`worker_id`）と最後に生存を
示した時刻（`heartbeat_at`）を持つ。再起動時の孤児清掃は、生存の印が期限切れ（または無い）の
実行中 run だけを終端化する（生きているワーカーの run と、まだ始まっていない queued の run は
倒さない）。

runs には列を足さず別表にする（runs の作り直しを避け、終端不変トリガーに触れない。終端化した
run の行は不変のまま、生存の印だけを更新できる）。
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import aegis_api.db.types

revision: str = "0009"
# 統合時に down_revision を "0008"（AL-119）へ付け替える。この枝の土台には 0007・0008 が無い
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "run_leases",
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("worker_id", sa.String(length=64), nullable=False),
        sa.Column("heartbeat_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "length(worker_id) BETWEEN 8 AND 64", name=op.f("ck_run_leases_worker_len")
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["runs.id"],
            name=op.f("fk_run_leases_run_id_runs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("run_id", name=op.f("pk_run_leases")),
    )


def downgrade() -> None:
    op.drop_table("run_leases")
