# AL-019 モデル契約と送信承認の記録

- 実施日: 2026-11-30 / 実装: `packages/adapters/src/aegis_adapters/model.py`、`apps/api/src/aegis_api/repairs.py`, `routes/repairs.py`、マイグレーション 0005

## 方式（FR10, NFR05, NFR06）
- AI へ送るのはマスク済みの指摘要約と承認済みの最小コード範囲のみ（ModelInput）。送信前に全フィールド再マスク。
- 送信プレビュー（マスク済み）を人間が確認し、内容ダイジェストを承認。承認ダイジェストは draft 時に Repair.send_digest として保存（0005）。
- 送信は check_send_approval を通る: AI 有効・承認ダイジェスト一致・予算既知かつ見積もりが残予算内。1つでも欠ければ外部送信しない。
- モデル出力は未信頼データ。差分テキスト・説明・テスト候補のみ受け取り実行しない。再マスクして保存。
- 初期はモックモデル（外部送信なし）。ModelRun に使用量を記録。修正案は確認済み指摘のみ。

## 試験（tests/integration/test_repairs_send.py、全件 safety、5件 PASS）
AI 無効で下書き拒否(403)、承認付きで送信し ModelRun 記録、承認不一致で送信拒否かつ ModelRun 0(外部送信なし)、
予算なしで送信拒否かつ ModelRun 0、未確認指摘で下書き拒否。

### 検出力確認（ミューテーション）
- 承認ダイジェスト照合を無効化 → `test_t18_send_without_matching_approval_rejected` が失敗。
- AI 無効判定を無効化 → route 側の二重防御で `test_repair_denied_when_ai_disabled` は依然 PASS（下書き段階で拒否）。
- 戻して全件 PASS。

全体: `scripts/check-python.sh` safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 差分の永続化（artifacts・patch_digest）と適用検証は AL-020。本 Issue は送信承認と提案取得まで。
- 実モデルアダプター（承認済み API）は未実装（モックのみ）。接続時も送信承認ゲートは同じ。
