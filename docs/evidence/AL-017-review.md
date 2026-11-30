# AL-017 指摘レビューの記録

- 実施日: 2026-11-30 / 実装: `apps/api/src/aegis_api/review.py`, `routes/findings.py`, `explanation_service.py`、マイグレーション 0004

## 方式（FR09, T09）
- 判定: 確認済み / 誤検出 / リスク受容。許可遷移のみ（FINDING_DECISION_TRANSITIONS）。理由必須。
- リスク受容は UTC 期限必須・未来のみ。`expire_accepted_risks` が期限超過を reviewed に戻す（再確認）。
- 判定の理由・操作者・時刻を保存（0004 列追加）。監査に記録。
- 一覧は説明テンプレート（ADR-011）を適用した見出し・分類ラベルを含む。説明は固定テンプレートから生成（未登録は「説明未登録」）。

## 試験（tests/integration/test_review.py、全件 safety、14件 PASS）
見出し・分類表示、理由必須、確認/誤検出、リスク受容の期限必須・過去期限拒否、期限超過で reviewed 復帰、
不明 finding 404、未認証拒否。

全体: `scripts/check-python.sh` safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 期限超過の reviewed 復帰はバッチ（`expire_accepted_risks`）。定期実行への組込は AL-023。
- 重複候補の表示は未実装（AL-016 の既知制限と同様）。
