# 合成フィクスチャ

実データ・本番環境・実在の秘密値を含まない。検査ツールの期待結果の固定値を置く。
ダミー秘密値はリポジトリに保存せず、必要なテストで実行時に生成する（ADR-009）。

- `synthetic-app/`   検査対象の合成アプリ（Semgrep 等がルールに反応する最小コード）
- `expected/`        各スキャナーの期待観測（正規化済み、固定）

## semgrep-cases

Semgrep 固定ルールの回帰用合成ケース（`app/positive.py` は全行検出、`app/negative.py` は検出 0 件）。実行しない。
PyGoat 検証（docs/evidence/OSS-pygoat-validation.md）で判明した検出漏れの再発防止。

## codemap-cases

AL-048（ADR-021 §K）のコードの地図・経路の切り出しの単体試験用の合成コード（Flask・Django/DRF・FastAPI・GraphQL・Celery・LLM ツール・
ファイルをまたぐラッパー・別名・再帰）。実行しない。行の目印は `# MARK:<name>`。
