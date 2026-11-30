# AL-018 レポート生成の記録

- 実施日: 2026-11-30 / 実装: `apps/api/src/aegis_api/reporting.py`, `routes/reports.py`

## 方式（FR15, FR17, T15, T25）
- `GET /runs/{id}/report?format=json|markdown`。4層構成（要対応 → まだ分からないこと/未検査 → 内訳詳細）。
- 対象コミット SHA・プロジェクト・実行状態・検査の内訳・指摘・未検査/不完全/失敗・制限を含む。
- 平易な見出しは説明テンプレート（ADR-011）。深刻度は「早めに対応/確認推奨/低/影響不明」。
- Markdown 全文を再マスク（多重防御）。断定・煽り語を含めない。

## 試験（tests/integration/test_reporting.py、全件 safety、5件 PASS）
JSON に対象SHA・プロジェクト・指摘・未検査(partial)・制限を含む、Markdown の節構成と SHA、
禁止語を含まない、不明 run 404、未認証拒否。

全体: `scripts/check-python.sh` safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 指摘ごとの詳細（根拠・位置・差分）までは含めず要約レベル。詳細画面は AL-025。
- ASVS 対応表（FR16）は AL-028。
