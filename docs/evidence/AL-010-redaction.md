# AL-010 秘密情報マスク共通処理の記録

- 実施日: 2026-11-30 / 実装: `aegis_core.redaction`、`apps/api/src/aegis_api/db/audit.py`（監査に組込）、`logging_redaction.py`（ログに組込）

## 方式（FR06, NFR06）
- 単一の `redact`（構造）/`redact_text`（文字列）をログ・監査 metadata に適用。将来の検査結果・AI 送信も同処理を通す。
- 既知パターン: PEM, JWT, GitHub/Slack/AWS/Google/OpenAI トークン, 0x 長 hex, basic-auth URL, Authorization ヘッダー, 接続文字列。
- 機微な鍵名（password/secret/token/authorization/session/cookie 等）は値ごと `[REDACTED:sensitive_key]`。
- free-text（ログ）は高エントロピー塊も伏せる（aggressive=True）。構造データの素の値は既知パターンのみ
  （aggressive=False）とし、コミット SHA・ダイジェスト等の機能上必要な識別子を壊さない。
- 誤マスク（過剰）は許容し、秘密値の通り抜けを最優先。bytes は常に伏せる。再帰深さ上限あり。

## 受入基準と試験（T06）
| 内容 | 試験 | 結果 |
|---|---|---|
| 既知秘密7種が部分一致でも残らない | test_known_secret_is_redacted | PASS |
| basic-auth URL・Authorization ヘッダー | test_basic_auth_url/authorization_header | PASS |
| 機微な鍵名で値ごと伏せ、安全値は保持 | test_sensitive_keys_redacted_by_name | PASS |
| 高エントロピー塊 | test_high_entropy_blob_redacted | PASS |
| 通常テキストは保持 | test_normal_text_preserved | PASS |
| 監査 metadata に秘密が入らない（API 経由） | test_audit_metadata_is_redacted | PASS |
| ログに秘密が入らない | test_logs_are_redacted | PASS |

### 検出力確認（ミューテーション）
- `redact_text` を素通りに → 単体 10 件失敗。
- 監査への組込（`redact(meta)`）を外す → `test_audit_metadata_is_redacted` 失敗。
- いずれも元に戻して全件 PASS。

全体: `scripts/check-python.sh` 251 passed、safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- パターン＋エントロピー方式のため、未知形式で低エントロピーの秘密は取りこぼしうる（過剰マスク寄りに設計）。
- コミット SHA 等の識別子は意図的に保持する（秘密ではない）。検査結果・AI 入力のフィールド単位の適用は
  各アダプター（AL-012〜014, AL-019）で明示的に行う。
