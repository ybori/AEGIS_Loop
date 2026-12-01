"""run trigger import（AL-044 / ADR-020）: 外部の検出結果の取り込みを run として記録する。

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-01 00:00:00.000000

SQLite は CHECK 制約を変更できないため runs を作り直す（batch）。SQLite の手順
（https://www.sqlite.org/lang_altertable.html の 12 手順）どおり、作り直しの間だけ外部キー検査を
止め、終了前に PRAGMA foreign_key_check で参照の整合を確認する（違反があれば失敗させる）。
作り直しで消える終端不変トリガー（AL-004）は同じ定義で作り直す。
"""

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TERMINAL_TRIGGER = (
    "CREATE TRIGGER trg_runs_terminal_immutable BEFORE UPDATE ON runs "
    "WHEN OLD.status IN ('blocked', 'canceled', 'completed', 'failed', 'partial') "
    "BEGIN SELECT RAISE(ABORT, 'terminal run is immutable'); END"
)


def _replace_trigger_check(values: str) -> None:
    bind = op.get_bind()
    # トランザクション外でしか効かない（env.py は transaction_per_migration=True）
    bind.execute(text("PRAGMA foreign_keys = OFF"))
    if bind.execute(text("PRAGMA foreign_keys")).scalar() != 0:
        raise RuntimeError("cannot disable foreign keys for table rebuild (open transaction)")
    try:
        op.execute("DROP TRIGGER IF EXISTS trg_runs_terminal_immutable")
        with op.batch_alter_table("runs", schema=None, recreate="always") as batch_op:
            batch_op.drop_constraint(op.f("ck_runs_trigger"), type_="check")
            batch_op.create_check_constraint("trigger", f"trigger IN ({values})")
        op.execute(_TERMINAL_TRIGGER)
        if bind.execute(text("PRAGMA foreign_key_check")).fetchall():
            raise RuntimeError("foreign key check failed after rebuilding runs")
    finally:
        # トランザクション内では効かないが、接続はマイグレーション後に破棄される
        bind.execute(text("PRAGMA foreign_keys = ON"))


def upgrade() -> None:
    _replace_trigger_check("'manual', 'schedule', 'import'")


def downgrade() -> None:
    # 取り込みの run が残っている場合、制約違反で失敗する（記録を黙って消さない）
    _replace_trigger_check("'manual', 'schedule'")
