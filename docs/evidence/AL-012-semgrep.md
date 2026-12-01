# AL-012 静的解析アダプター（Semgrep）の記録

- 実施日: 2026-11-30 / 実装: `packages/adapters/src/aegis_adapters/semgrep.py`、`rules/semgrep-python-v1.yml`（並列サブエージェント実装、本体が統合）

## 方式（FR04, ADR-007）
- Semgrep 1.187.0 を隔離コンテナ（network none/read-only/cap-drop ALL/no-new-privileges/user 65534/上限）で実行。snapshot と固定ルールを :ro マウント。
- Semgrep Registry は使わず、リポジトリ内固定ルール（aegis 名前空間）のみ `--config`。`--metrics=off --disable-version-check` 必須。
- extra.lines（ソース行）は読まない・保存しない。safe_summary はルールごとの固定1行。rule_id は config-path 接頭辞を除去。
- Severity ERROR/WARNING/INFO→high/medium/low。分類はルール→Category（既定 OTHER）。validate_result で再マスク検証。

## 試験
- 契約＋単体 147 件、実 Docker 1 件（実 semgrep@sha256:0c8d… で fixtures/synthetic-app の 2 指摘を確認）。本統合環境で PASS。

## 既知制限
- 同梱ルールは代表 2 種（subprocess shell=True, yaml.load）。ルール拡充は別途。
