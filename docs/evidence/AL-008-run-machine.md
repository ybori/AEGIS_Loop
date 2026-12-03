# AL-008 ジョブ状態機械の記録

- 実施日: 2026-11-30 / 実装: `aegis_core.runmachine`、`apps/api/src/aegis_api/runs.py`、`routes/runs.py`、`main.py`(起動時清掃)

## 方式（NFR03, NFR04）
- 遷移: queued→policy_check→running→normalizing→completed/partial/failed/canceled/blocked（02-design §4）。
- 前進遷移のみ許可し、不正・終端からの遷移は `InvalidTransition`。終端は DB トリガー（AL-004）でも保護（二重防御）。
- 生成は `idempotency_key` で重複防止。事前チェックに加え、DB の一意制約で競合時も既存 run を返す（二重防御）。
- run 生成は preflight と同じ既定拒否判定を通す（未許可は 403、監査に理由を記録）。
- 停止（cancel）は終端なら 409。状態更新と監査は同一トランザクション。
- 起動時に ACTIVE のまま残った run を failed（error_code=orphaned_on_restart）にする（NFR03, T24）。
  （注 2026-12-03、AL-117 で変更: 対象は実行を始めた run（policy_check・running・normalizing）のうち生存の印 `run_leases` が
  120 秒より古い・無い・未来すぎるものだけ。queued の run は倒さない。serve とワーカーの起動時とワーカーの巡回ごとに行う。
  この記録は AL-008 時点のまま残す。AL-101 再レビュー R2-N5）

## 受入基準と試験
| 受入基準 / テスト | 試験 | 結果 |
|---|---|---|
| 不正遷移拒否（T13/T17） | test_runmachine.py（valid 8・invalid 6・終端×5・分割） 20 件 | PASS |
| 重複防止（T13） | test_t13_idempotency_key_prevents_duplicate | PASS |
| 停止（T17） | test_t17_cancel_run / test_cancel_terminal_conflicts | PASS |
| 再起動時に孤児を終端化（T24） | test_t24_reap_orphans_on_restart / test_reap_is_idempotent_and_skips_terminal | PASS |
| 直接の不正遷移が例外 | test_direct_invalid_transition_raises | PASS |
| 全ライフサイクル | test_full_lifecycle_to_completed | PASS |
| 未許可・不正SHAの拒否 | test_run_denied_without_policy / test_invalid_commit_sha_rejected | PASS |

### 検出力確認（ミューテーション）
- 状態機械の終端チェックを無効化 → 終端遷移テストは**なお PASS**（DB トリガーと can_transition の二重防御による）。
- idempotency の事前チェックを無効化 → 重複防止テストは**なお PASS**（DB 一意制約のフォールバックによる）。
- いずれも「片方の防御を外しても安全側に倒れる」ことの確認であり、抜けではない。純粋な遷移規則自体は
  test_runmachine の終端チェック削除で別途失敗することを確認済み（check_transition の第2チェックが残るため、
  terminal→valid-forward の経路が無い限り影響しない設計）。

全体: `scripts/check-python.sh` 211 passed、safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 実際の検査実行（worker）は未実装（AL-011 以降）。本 Issue は状態機械・重複防止・停止・孤児清掃まで。
- 実行中のタイムアウト・資源超過による自動停止判定は `aegis_core.safety.stop_reasons`（AL-003）にあるが、
  worker への組み込みは AL-023/037。
- 孤児清掃は起動時のみ。実行中の環境破棄（VM）は AL-009。（注 2026-12-03: AL-117 でワーカーの巡回ごとにも行う）
