# AL-033 週刊まとめの記録

- 実施日: 2026-11-30 / 実装: `apps/api/src/aegis_api/digest.py`, `routes/digest.py`

## 方式（FR18, NFR14）
- `GET /digest?format=json|markdown&days=7`。「今週の要対応 / 今週直ったこと / まだ分からないこと」の3段。
- 要対応=未解決の指摘（new/reviewed/confirmed/reopened）。直った=期間内に verified/published の修正。
- まだ分からないこと=partial/error/not_run の検査＋「動的・能動検査は境界未確認のため未実施」を必ず含める。
- 見出しは件数入りの一文。指摘の見出し・分類は説明テンプレート（ADR-011）。断定・煽り語なし。

## 試験（tests/integration/test_digest.py、全件 safety、4件 PASS）
件数が DB と一致、partial と境界注記が「まだ分からないこと」に入る、Markdown の3段構成、禁止語なし、未認証拒否。

全体: `scripts/check-python.sh` safety SKIP なし。ruff(0.17.6) / mypy strict 成功。

## 既知制限
- プロジェクト横断の集計（単一ユーザー前提）。共有用の配布（メール等）は運用側。
