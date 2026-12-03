# ADR-010 DB スキーマの設計書からの追加・変更

- 状態: 修正つきで採用（2026-12-03、ADR-034 の AI レビュー）
- 日付: 2026-11-30
- 関連: AL-004, NFR03, NFR07, FR02, 02-design §5

## 決定
02-design §5 のテーブルを基に、以下を追加・変更した。安全境界を緩める変更はない。

| 対象 | 変更 | 理由 |
|---|---|---|
| policies.allowed_operations | 追加（JSON 配列、既定 `[]`） | 安全判定（AL-003 `PolicySnapshot.allowed_operations`）に必要。既定は何も許可しない |
| policies.revoked_at | 追加 | 取消（`PolicyState.REVOKED`）を表現するため |
| policies.expires_at | NOT NULL | FR02: 期限なしの許可を認めない |
| policies.max_ai_cost → max_ai_cost_micros | 整数（100 万分の 1 単位） | 浮動小数・SQLite の Numeric 近似による誤差を避ける |
| model_runs.cost_estimate → cost_estimate_micros | 同上 | 同上 |
| scanner_runs.artifact_ref → artifact_id、repairs.patch_ref → patch_artifact_id、control_checks.evidence_ref → evidence_artifact_id | artifacts への外部キー | 参照先の存在を DB で保証 |
| runs.created_at、observations.observed_at、repairs/verifications/model_runs/artifacts.created_at | 追加 | 監査・保存期限（NFR07, NFR11）に必要 |
| scanner_runs | unique(run_id, scanner) | 同じ run で同じ検査を重複記録しない |
| schedules | unique(project_id) | MVP は 1 プロジェクト 1 スケジュール |
| control_checks | unique(run_id, standard_version, control_id) | 重複判定の防止 |
| 全外部キー | ON DELETE RESTRICT | 参照中の記録を消せない。期限削除（AL-027）は依存順に明示的に行う |

## DB で強制する不変条件
- 状態・区分は `aegis_core.states` の値のみ（CHECK）。マイグレーションには定義時点の値を文字列で固定する。
- コミット SHA は小文字 16 進 40 桁、ダイジェストは小文字 16 進 64 桁（`main` などの参照名は保存できない）。
- 日時は UTC のみ（`UTCDateTime`。naive・他オフセットは保存時に拒否）。固定長文字列で保存し文字列順＝時刻順。
- observations.relative_path、artifacts.safe_path は相対パスのみ（絶対パス・`..`・バックスラッシュ拒否）。
- audit_events は UPDATE/DELETE をトリガーで拒否（アプリ経由は追記のみ。DB ファイルを直接操作できる者への耐性はない）。
- runs は終端状態（completed/partial/failed/canceled/blocked）からの UPDATE をトリガーで拒否。遷移規則本体は AL-008。
- 接続ごとに `foreign_keys=ON`（有効化を確認できなければ接続失敗）、`journal_mode=WAL`、`synchronous=FULL`、`trusted_schema=OFF`。
- 追記（AL-116、0007）: 上の 2 つは BEFORE UPDATE/DELETE だけで、`INSERT OR REPLACE`・`UPDATE OR REPLACE`（衝突行を消して書く）で
  迂回できた。0007 で、既存行と衝突する INSERT（audit_events・runs）と、runs の id・idempotency_key を他の行と衝突させる UPDATE を
  書く前に拒否し、終端 run の DELETE も拒否する。製品の接続は加えて `recursive_triggers=ON`（確認できなければ接続失敗）。
  トリガーの終端状態の一覧は `RUN_TERMINAL` との一致を試験で確かめる。DB ファイルを直接操作できる者（`DROP TRIGGER`・
  `writable_schema`・ファイルの書き換え）への耐性がないことは変わらない（バックアップの取得・復元時のスキーマ照合で検出する範囲だけ）。

## 未決事項
- 保存期限による削除と終端 run・監査ログの扱い（追記専用との両立）は AL-027 で決める。現状のトリガーでは監査ログは削除できない。
- 暗号化バックアップ・復元手順は AL-027。

## 決定（2026-12-03、ADR-034 の AI レビュー。人間のレビューではない）
P0 の AI レビュー（[記録](../review/P0-ai-review-2026-12-03.md) §3、[ADR-034](ADR-034-ai-review-for-p0.md) 条件 7）の推奨に従い、次の修正をつけて採用する。番号つきの項目は規範（守るべき決まり）で、元の決定と食い違う所はこちらが優先する。各項目に、2026-12-03 にコードで確かめた状態と、直す Issue を書く。

1. **トリガーの修正を規範にする**: 監査ログと run を衝突する書き込み（`INSERT OR REPLACE`・`UPDATE OR REPLACE`）で消せないこと、
   終端 run を DELETE できないこと、製品の接続で `recursive_triggers=ON` を確かめること（上の「追記（AL-116、0007）」）。
   - 状態: 満たしている（`apps/api/src/aegis_api/migrations/versions/0007_no_replace_guards.py`、`db/engine.py`、
     `tests/integration/test_db_no_replace.py`）。AL-116 は統合済みで、再レビュー待ち。
2. **未決事項を次のとおり更新する**（下の「未決事項」の 2 行は、次の決定で解消した）。
   - 保存期限による削除: AL-027 で決めた。監査ログは追記専用のため保存期限の対象にしない。期限切れでも参照中の記録は消さない
     （`apps/api/src/aegis_api/retention.py`、`tests/integration/test_retention.py`、[AL-027 の記録](../evidence/AL-027-retention.md)）。
   - 暗号化バックアップ・復元: ADR-025 と AL-070 で決めて実装した。
   - 残る未決: DB ファイルを直接操作できる者への耐性は無い（上の追記のまま）。

採否の判断はレビュー用エージェントの推奨を AI が記録したもので、人間のレビューではない（ADR-034 条件 6）。修正の Issue が統合された後も、別の新しい文脈のエージェントの再レビュー（ADR-034 条件 4）が済むまで、その項目を「満たした」とは確定しない。
