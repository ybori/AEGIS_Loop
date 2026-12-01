# AL-028 ASVS 要件対応表の記録

- 実施日: 2026-11-30 / 実装: `aegis_core.controls`、`config/standards/asvs-5.0.0-subset.json`

## 方式（FR16, T16）
- ASVS 5.0.0 の代表サブセットを分類（Category）に紐づけ、要件ごとに「検査済/未検査/対象外」を表示。
- 要件に紐づく分類の検査が未実行なら not_verified（未検査）。実行済みなら verified（この観点を検査した、の意。合格ではない）。detail に指摘の有無を書く。
- ControlStatus に「適合」を意味する値を持たない（適合保証しない）。

## 試験（tests/unit/test_controls.py、全件 safety、5件 PASS）
ロード、未検査は合格扱いにしない、検査済・指摘なしでも合格の意味ではない、指摘ありの表示、
ControlStatus に適合値が無いこと。

全体: `scripts/check-python.sh` safety SKIP なし。ruff/mypy strict 成功。

## 既知制限
- サブセットのみ。全 ASVS 要件の網羅と自動マッピングは次期。P2 のため初回リリース必須条件ではない（ISSUES.md）。
- 画面・レポートへの組込は AL-025/018 の拡張で行う。
