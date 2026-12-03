# AL-116 DB の完全性（監査の追記専用・終端 run の不変）と拒否の監査・経路の網羅の試験

- 日付: 2026-12-03
- Issue: [AL-116](../issues/AL-116.md)（NFR02 NFR03 NFR07 FR02 / T02 T19 T20）。
- 指摘: AL-101（ADR-034 の AI レビュー）の G1-F5（medium）・G1-F6（low）・G1-F7（low）・G1-F4（medium）・G2-F10（low）・G2-F11（low）・G2-F12（info）。
- ブランチ: `claude/al-116-db-integrity`（基点 `b072462`）。
- 安全境界は緩めていない。変更はどれも拒否を増やす側（トリガーの追加・接続の設定の追加・Origin の複数の拒否）と試験の追加だけ。既存の試験・マイグレーションは変えていない。

## 1. 指摘の確認（修正前、`b072462`）

- G1-F5: `make_engine` の接続で、`denied` の監査を `INSERT OR REPLACE` すると `run.create.forged` / `success` に置き換わった（行数は 1 のまま）。
  再現スクリプトで確認。`PRAGMA recursive_triggers` は 0 で、REPLACE の削除で `trg_audit_events_no_delete` が発火しない。
- G1-F6: 終端 run の DELETE を拒否するトリガーは無い。製品のコードで runs・audit_events を消す経路は無い（`DELETE FROM`・`.delete(` を検索。
  `retention.py:54` の `db.delete(art)` は artifacts だけ）。バックアップの取得は複製を読むだけ、復元は DB ファイルを置き換えて監査を追記するだけ。
- G1-F7: 0001 / 0006 のトリガーの一覧と `RUN_TERMINAL` を結ぶ試験は無い（既存の試験は固定の一覧で列挙）。
- G1-F4・G2-F10: `routes/runs.py` と `routes/policy.py` の拒否分岐は `record_audit` を呼ぶが、それを確かめる API 試験は無かった。
- G2-F11: 全 15 の変更操作の経路は保護されている（新しい試験は修正前のコードでも合格）。網羅する試験が無かった。
- G2-F12: Origin を 2 つ付けた変更要求（許可された値が先頭）は 204 で通った（新しい試験で再現）。

## 2. 変更

| 指摘 | 場所 | 変更 |
|---|---|---|
| G1-F5 | `migrations/versions/0007_no_replace_guards.py`（新規） | `trg_audit_events_no_replace`・`trg_runs_no_replace_insert`・`trg_runs_no_replace_update` を追加。衝突する既存行がある INSERT / id・idempotency_key の UPDATE を書く前に `RAISE(ABORT)` |
| G1-F5 | `db/engine.py` | 接続ごとに `PRAGMA recursive_triggers=ON`、読み返して 1 でなければ `RuntimeError` |
| G1-F6 | 0007 | `trg_runs_terminal_no_delete`（終端状態の run の DELETE を拒否） |
| G1-F5/F6 | `backup.py` | `REQUIRED_TRIGGERS` に 0007 の 4 つを追加（`test_reference_covers_every_object_kind` が全トリガーとの一致を要求） |
| G2-F12 | `security.py` | `_single_allowed_origin`: 変更操作の Origin がちょうど 1 つで許可一覧に一致するときだけ通す |
| 文書 | `docs/adr/ADR-010-db-schema-additions.md`、`db/models.py` の docstring | 0007 と、直接ファイルを書ける者には効かないことを追記 |

## 3. 試験（先に書き、修正前に失敗することを確認）

| ファイル | 試験 | 修正前 | 修正後 |
|---|---|---|---|
| `tests/integration/test_db_no_replace.py` | REPLACE・DELETE 8 種 × 製品の接続 / 素の sqlite3、終端 5 種の DELETE、`recursive_triggers`、多重防御、通常の書き込み、一覧の一致、0006→0007→0006 | 23 失敗・3 合格（合格は既存のトリガーで拒否される監査の DELETE 2 つと通常の書き込み） | 26 合格 |
| `tests/integration/test_denied_run_audit.py` | 開始と preflight の拒否 × 6 状況、許可の対照 | 13 合格（製品は監査を書いていた。試験の欠落の補填） | 13 合格 |
| `tests/integration/test_route_auth_inventory.py` | 全経路の 401 / 403、Origin の複数 3 通り、単一の Origin の対照 | 2 失敗（Origin の複数で許可の値が先頭の 2 通り）・4 合格 | 6 合格 |

全て `pytestmark = pytest.mark.safety`。合成の DB（試験ごとの一時ディレクトリ）と合成のリポジトリだけを使い、ネットワーク・Docker は使わない。

### 実行した確認（このコンテナ、Python 3.13.18、SQLite は Python 同梱）
- `uv run ruff check .`: All checks passed
- `uv run ruff format --check .`: 623 files already formatted
- `uv run mypy`: Success: no issues found in 127 source files
- `pytest tests/integration/test_db_no_replace.py tests/integration/test_denied_run_audit.py tests/integration/test_route_auth_inventory.py tests/integration/test_db_migrations.py tests/integration/test_api_auth.py`: 120 passed
- 影響する既存の試験（DB・バックアップ・API・ワーカー。Docker を使わないもの）: `test_backup.py`・`test_backup_schema_exact.py`・
  `test_backup_schema_unicode_ws.py`・`tests/unit/test_backup_format.py`・`test_retention.py`・`test_runs_api.py`・`test_policy_api.py`・`test_audit_api.py`・
  `test_projects.py`・`test_sarif_import_api.py`・`test_sarif_source_reserve_api.py`・`test_schedule_api.py`: 226 passed。
  `test_scan_worker.py`・`test_review.py`・`test_repairs_send.py`・`test_repair_approve.py`・`test_verify_api.py`・`test_verify_worker.py`・`test_ingest.py`・
  `test_digest.py`・`test_reporting.py`・`test_redteam_api.py`・`tests/unit/test_runmachine.py`: 200 passed。
- 全体の試験は実行していない（他の作業と機械を共有しているため）。

## 4. 既知の制限
[AL-116 の既知の制限](../issues/AL-116.md#既知の制限) を参照。要点: DB ファイルを直接書ける者（`DROP TRIGGER`・`writable_schema`・バイトの書き換え）
からは守れない（バックアップ時のスキーマ照合で検出する範囲だけ）。素の sqlite3 接続では `recursive_triggers` は無効のままだが、0007 のトリガーだけで
REPLACE・終端 run の DELETE は拒否される（試験で確認）。（注 2026-12-03、AL-101 再レビュー R1-N4: 試験した 8 種に限る。rowid を指定した
REPLACE は素の接続では通る。製品のエンジンでは拒否される。[AL-116 の既知の制限](../issues/AL-116.md#既知の制限)）0006 で取得したバックアップはスキーマ版が古いとして拒否される。
