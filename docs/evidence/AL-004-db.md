# AL-004 DB とマイグレーションの記録

- 実施日: 2026-11-30 / 環境: linux/amd64, Python 3.13.18, SQLAlchemy 2.1.9, Alembic 1.20.1, SQLite（Python 同梱）
- 実装: `apps/api/src/aegis_api/db/`（models, types, engine, audit, migrate）、`apps/api/src/aegis_api/migrations/versions/0001_initial_schema.py`
- 設計からの差分: ADR-010

## 受入基準と試験（tests/integration/test_db_migrations.py）
| 受入基準 / 要件 | 試験 | 結果 |
|---|---|---|
| 空 DB に適用できる | `test_empty_db_upgrade_creates_all_tables` | PASS |
| 再実行で整合性維持 | `test_upgrade_rerun_is_noop`（スキーマ完全一致） | PASS |
| downgrade→upgrade で同一スキーマ | `test_downgrade_then_upgrade_reproduces_schema` | PASS |
| モデルとマイグレーションの一致 | `test_models_match_migration`（autogenerate 差分なし） | PASS |
| integrity_check / foreign_key_check | `test_integrity_and_fk_check_clean_after_upgrade` | PASS |
| 外部キー・一意・CHECK 制約 | `test_foreign_key_enforced` ほか | PASS |
| UTC 以外の日時を拒否 | `test_non_utc_datetime_rejected` | PASS |
| NFR07 監査の追記専用（safety） | `test_audit_events_append_only` | PASS |
| 状態更新と監査の同一トランザクション | `test_audit_rolls_back_with_state_change` | PASS |
| 終端 run の不変（safety） | `test_terminal_run_is_immutable` ×5 | PASS |

全体: `scripts/check-python.sh` 114 passed、safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- T20 のうちバックアップ・復元・期限削除は AL-027 で実施（本 Issue では未実施）。
- 監査 metadata の秘密情報マスクは AL-010 で `record_audit` に組み込む。現状はスカラー値・8 KiB 上限の型チェックのみ。
- マイグレーションはオンラインのみ対応（オフライン SQL 生成は非対応）。
