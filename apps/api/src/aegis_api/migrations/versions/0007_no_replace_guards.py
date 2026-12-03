"""no replace guards（AL-116 / NFR07, 02-design §4）: 監査と終端 run を REPLACE・DELETE で崩さない。

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-03 00:00:00.000000

0001 / 0006 のトリガーは BEFORE UPDATE/DELETE だけだった。SQLite の `INSERT OR REPLACE` と
`UPDATE OR REPLACE` は衝突した既存行を消してから書くが、再帰トリガーが無効（SQLite の既定）だと
その削除で DELETE トリガーが発火しないため、監査の denied を success に、failed の run を
completed に書き換えられた（AL-101 の G1-F5）。ここでは接続の設定に依らず効くように:

- 既存行（主キー・一意キー）と衝突する INSERT を、書く前に拒否する（audit_events・runs）
- runs の id・idempotency_key を、他の行と衝突する値へ変える UPDATE を拒否する
- 終端状態の run の DELETE を拒否する（G1-F6。run を消す製品の経路は無い。保存期限 AL-027 は
  artifacts だけを消し、バックアップの復元は DB ファイルを置き換える）

製品のエンジン（aegis_api.db.engine）は加えて接続ごとに recursive_triggers を有効にし、REPLACE の
削除で既存の DELETE トリガーも発火させる（多重防御）。

runs を作り直すマイグレーション（batch）では、表のトリガーが全て消える。0006 と同じく、ここで
作ったトリガーも同じ定義で作り直すこと（backup の REQUIRED_TRIGGERS と試験が欠落を検出する）。
終端状態の一覧は定義時点の値を固定で埋め込み、コードの RUN_TERMINAL との一致を試験で確かめる。
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TRIGGERS = {
    "trg_audit_events_no_replace": (
        "CREATE TRIGGER trg_audit_events_no_replace BEFORE INSERT ON audit_events "
        "WHEN EXISTS (SELECT 1 FROM audit_events WHERE id = NEW.id) "
        "BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END"
    ),
    "trg_runs_no_replace_insert": (
        "CREATE TRIGGER trg_runs_no_replace_insert BEFORE INSERT ON runs "
        "WHEN EXISTS (SELECT 1 FROM runs WHERE id = NEW.id "
        "OR idempotency_key = NEW.idempotency_key) "
        "BEGIN SELECT RAISE(ABORT, 'run already exists'); END"
    ),
    "trg_runs_no_replace_update": (
        "CREATE TRIGGER trg_runs_no_replace_update BEFORE UPDATE OF id, idempotency_key ON runs "
        "WHEN EXISTS (SELECT 1 FROM runs WHERE rowid <> OLD.rowid "
        "AND (id = NEW.id OR idempotency_key = NEW.idempotency_key)) "
        "BEGIN SELECT RAISE(ABORT, 'run already exists'); END"
    ),
    "trg_runs_terminal_no_delete": (
        "CREATE TRIGGER trg_runs_terminal_no_delete BEFORE DELETE ON runs "
        "WHEN OLD.status IN ('blocked', 'canceled', 'completed', 'failed', 'partial') "
        "BEGIN SELECT RAISE(ABORT, 'terminal run is immutable'); END"
    ),
}


def upgrade() -> None:
    for sql in _TRIGGERS.values():
        op.execute(sql)


def downgrade() -> None:
    for name in reversed(_TRIGGERS):
        op.execute(f"DROP TRIGGER IF EXISTS {name}")
