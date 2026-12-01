# AL-016 正規化・指紋・履歴の記録

- 実施日: 2026-11-30 / 実装: `apps/api/src/aegis_api/ingest.py`（`aegis_core.scanning` の指紋を使用）

## 方式（FR08, T08）
- 指紋で Finding を一意化（project + ルール名前空間 + ルール + 正規化相対パス + 10 行ブロック）。
- 同じ観測の再登場: Finding を統合し last_seen 更新。Observation は出現履歴として毎回 1 行追加（削除しない）。
- 検出されなくなっても Finding は消さない（02-design §8）。resolved の再観測は reopened に戻す。
- 重大度は「最も高い」を保持（統合で弱めない）。
- ツール間（別ルール名前空間）の指摘は自動統合しない（別 Finding）。
- 取り込み前に観測を再マスク検証（AL-010/011、多重防御）。
- scanner_runs は run×scanner 一意。DB 鮮度（db_updated_at）を記録（FR05 連携）。

## 試験（tests/integration/test_ingest.py、全件 safety）
| 内容 | 試験 | 結果 |
|---|---|---|
| 取り込みで Finding/Observation 生成 | test_ingest_creates_findings_and_observations | PASS |
| 同一観測を統合しつつ履歴保持（別 run で再観測） | test_same_observation_merges_but_keeps_history | PASS |
| 別ツールは自動統合しない | test_different_tools_not_auto_merged | PASS |
| resolved の再観測で reopened | test_resolved_finding_reopens_on_reobservation | PASS |
| 統合で重大度を弱めない | test_severity_not_downgraded_on_merge | PASS |

全体: `scripts/check-python.sh` 270 passed、safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 分類・説明テンプレートの紐付け（ADR-011）は AL-032。
- 重複候補（別ツール間の類似指摘のリンク表示）は未実装。現状は自動統合しないことのみ保証。
- run への検査実行の接続（worker が結果を ingest する流れ）は AL-012〜015 のアダプター統合後に結線。
