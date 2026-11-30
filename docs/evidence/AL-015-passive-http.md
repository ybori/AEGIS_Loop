# AL-015 受動 HTTP 検査の取り込みの記録

- 実施日: 2026-11-30 / 実装: `packages/adapters/src/aegis_adapters/passive_http.py`

## 方式（FR07, T07）
- 固定の合成 HTTP テスト（正常系）の応答を受動観察した結果を取り込む。能動探索・攻撃はしない。
- 動的 VM 境界が VERIFIED のときだけ取り込む。未確認/失敗なら status=not_run（実行しない）。
  境界判定はポリシー評価（AL-007）とアダプターの二重防御。
- 送信先は登録対象のみ（ZAP 設定と egress 制御で固定、本環境は VM 無しのため実動作は無効）。
- 取り込み時に観測を validate_result で再マスク検証。

## 試験（tests/contract/test_passive_http.py、全件 safety、5件 PASS）
境界未確認/失敗で not_run、境界 VERIFIED で取り込み、VERIFIED だが結果なしで error、
秘密混入の観測を拒否。

全体: `scripts/check-python.sh` safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- VM 隔離方式が無いため、本環境では動的 VM 境界は常に未 VERIFIED → 受動検査は実動作しない（設計どおり）。
  実動作には VM 方式の導入が必要（AL-009 既知制限、ADR-012）。
- ZAP の実行・固定合成テストの定義・egress 制御の実装は VM 導入時に AL-034 と併せて行う。
