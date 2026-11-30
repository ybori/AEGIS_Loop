# AL-027 保存期限と復旧の記録

- 実施日: 2026-11-30 / 実装: `apps/api/src/aegis_api/retention.py`

## 方式（NFR11, NFR03, T20, T24）
- 既定保存期限: ログ 30 日、要約(report) 90 日。content_type で判定し set_artifact_expiry で付与。
- 期限超過の成果物を purge。ただし参照中（scanner_runs/repairs/control_checks が指す）artifact は外部キー RESTRICT で守られるためスキップ（孤立分のみ削除）。
- 監査ログは追記専用（削除不可、NFR07/ADR-010）のため保存期限の対象外。purge 操作自体は監査に残す。
- integrity_ok で PRAGMA integrity_check / foreign_key_check を確認（バックアップ前後に実行）。

## 試験（tests/integration/test_retention.py、全件 safety、5件 PASS）
整合性確認、type 別の期限付与、期限切れ・未参照の削除、参照中は削除しない、監査は削除されない。

全体: `scripts/check-python.sh` safety SKIP なし。ruff(0.17.6) / mypy strict 成功。

## 既知制限
- 実ファイル削除・暗号化バックアップ先への複製・復元手順の実行は運用/worker 側。本 Issue は期限判定・参照保護・整合性確認・監査。
- 復元テストはリリース前（AL-031）に新規環境で実施。
