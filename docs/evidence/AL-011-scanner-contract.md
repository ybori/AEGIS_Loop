# AL-011 スキャナー契約とモックの記録

- 実施日: 2026-11-30 / 実装: `aegis_core.scanning`（共通型・指紋）、`packages/adapters`（base, mock）、`fixtures/`

## 方式（FR04, FR08）
- 共通結果型 `ScannerResult`/`Observation`。Observation は安全な要約のみ（秘密値・コード片・HTTP 本文を持たない）。
- アダプター契約 `ScannerAdapter`（capabilities/version/scan）。入力は承認済み不変スナップショット参照＋固定プロファイル。
  任意コマンド・AI 生成ルールを受け付けない。
- 出力検証 `validate_result`: 各観測を再マスクして変化があれば秘密混入とみなし拒否（多重防御、AL-010）。多行・長文も拒否。
- 指紋（02-design §8）: project + ルール名前空間 + ルール + 正規化相対パス + 安定位置（10 行ブロック）。
  絶対パス・親参照は正規化段階で拒否。
- 分類（ADR-011 §11.1）8種を Observation に持たせ、平易表示に接続。

## 受入基準と試験（T04, T08）
| 内容 | 試験 | 結果 |
|---|---|---|
| モックが契約(Protocol)を満たす | test_mock_satisfies_protocol | PASS |
| モック結果が固定期待値と一致・決定的 | test_mock_contract_matches_expected / test_mock_is_deterministic | PASS |
| 秘密混入・多行要約を拒否 | test_validate_result_rejects_unsafe_summary / test_multiline_summary_rejected | PASS |
| 同一観測は同一指紋（ブロック内の行ずれを吸収） | test_same_observation_same_fingerprint | PASS |
| ルール/パス/プロジェクト/別ブロックで別指紋 | test_different_rule_or_path_different_fingerprint | PASS |
| 正規化がエスケープを拒否・畳み込み | test_normalize_rejects_escape / test_normalize_collapses | PASS |

全体: `scripts/check-python.sh` 265 passed、safety SKIP なし。ruff / mypy strict 成功。
fixtures/synthetic-app は意図的に脆弱な合成コードのため lint 対象外。

## 既知制限
- 実スキャナー（Semgrep/Trivy/Gitleaks/ZAP）の取り込みは AL-012〜015。
- 指紋のブロック幅(10行)は暫定。誤統合/取りこぼしは実データで調整（AL-016）。
