# AL-118 実装記録: 秘密マスクの抜け（形式・永続化先・ログ経路）

- Issue: [AL-118](../issues/AL-118.md)（AL-010 の追補。AL-101 G4-F1〜F6）
- 要件: FR06 NFR06 / テスト: T06
- 依存の追加: なし（試験で uvicorn 0.55.0 の `AccessFormatter`・`DefaultFormatter`・`LOGGING_CONFIG` を使う。既存の依存）

## 変えたこと

| 指摘 | 深刻度 | 変更 |
|---|---|---|
| G4-F1 | high | `packages/core/src/aegis_core/redaction.py`: 「秘密らしい名前 [:=] 値」の値を伏せる規則（`secret_assignment`）、分けて書いたトークン（`split_token`）、短い base64（`short_base64`）。辞書の鍵に既知の形式の規則。`contains_secret`（切り詰めずに判定）と `redact_path`（区切りごとにマスク）を追加 |
| G4-F2 | medium | `apps/api/src/aegis_api/ingest.py`: `observations.relative_path` に `stored_path`（`redact_path`、上限 4096 を超えたら固定の文字列）を保存 |
| G4-F3 | medium | `apps/api/src/aegis_api/repairs.py`: 承認時に `contains_secret` なら 422 `diff_contains_secret`（監査 DENIED、理由は固定の語だけ）。`store_patch_artifact` も同じ判定で書き出しを拒否 |
| G4-F4 | medium | `apps/api/src/aegis_api/logging_redaction.py`: `logging.Handler.format` を差し替え、整形済みの行全体をマスク。失敗時は `[REDACTED:log_format_error]` |
| G4-F5 | low | `tests/integration/test_t06_end_to_end.py`（T06 を端から端まで） |
| G4-F6 | low | `reporting.Report.to_safe_dict`（ID・SHA・日時以外を再マスク）を `GET /runs/{id}/report?format=json` で返す。`review.py` は判断理由を伏せてから切り詰めて保存 |

### 判断したこと
- **パス（G4-F2）**: 拒否・欠落扱いにはせず、伏せて保存する。保存したパスを使うのは AI 送信の入力だけで、そこでは従来から
  `ModelInput.redacted()` がパス全体を `redact_text` で伏せている。指紋（`Observation.fingerprint`）・SARIF 取り込みの
  `known_paths` との突き合わせ・再検証の行対応（`verify_worker._side_fingerprint`）は、どれも保存前の元のパスでメモリ上で行うため
  影響しない（`test_masked_path_keeps_dedup_by_original_path` で確認）。区切りごとに伏せるので、DB の CHECK 制約（相対・`..` なし・
  バックスラッシュなし）も保つ。
- **差分（G4-F3）**: 承認した差分は `patch_digest` に結び付け、適用でもそのまま使う（AL-038）。伏せて保存すると適用できないため、
  秘密らしい内容を含む差分は承認しない（FR06「秘密値を保存せず」）。モデルの差分は同じ規則で既に伏せてあるので、
  そのまま承認する経路は通る（`test_t06_end_to_end` で確認）。
- **保存期限（G4-F3）**: AL-027 の `set_artifact_expiry`・`purge_expired_artifacts` は製品のどこからも呼ばれず、修正が参照する
  成果物は外部キー（RESTRICT）で削除の対象外。AL-070 はバックアップで、期限は扱わない。適用できる仕組みが無いため、配線は行わず既知の制限とした。
- **ADR-023**: 実装しない（レビューの推奨どおり）。既存の識別子の例外（名前に付いていない 40/64 桁の 16 進、SARIF のルール ID）の範囲は変えていない。

## 回帰試験（新規。すべて `pytest.mark.safety`）

| ファイル | 件数 | 旧コードでの結果 |
|---|---|---|
| `tests/unit/test_redaction_forms.py` | 72 | 31 failed（11 形式中 8 形式・書き方の違い・パス・切り詰め・鍵） |
| `tests/integration/test_log_redaction_paths.py` | 4 | 4 failed |
| `tests/integration/test_redaction_sinks.py` | 10 | 9 failed（残る 1 件は秘密のない差分の承認で、変わらないことの確認） |
| `tests/integration/test_t06_end_to_end.py` | 1 | failed |

旧コード（b072462）には `contains_secret`・`redact_path`・`stored_path`・`to_safe_dict` が無いため、何もしない最小の代用を
足して実行した（合計 45 failed・42 passed）。

T06 の端から端までの試験は、データディレクトリの全ファイル（SQLite の本体・WAL・SHM、成果物、作業領域）・レポート（JSON・Markdown）・
ログ（caplog とルートロガーのハンドラ）・偽モデルサーバーが受けた要求本文・API の応答（送信プレビューを含む）のバイト列に、
32 種の合成値・ファイル名の 2 種・判断理由と例外の本文の値が無いことを確かめる。

## 確認した結果（2026-12-03、このブランチ）
- `uv run ruff check .`: All checks passed
- `uv run ruff format --check .`: 623 files already formatted
- `uv run mypy`: Success: no issues found in 126 source files
- pytest（`tests/unit`・`tests/contract`・変更に関係する `tests/integration`・`tests/security` のうち名前に docker を含まない 52 ファイル）:
  4676 passed（SKIP 0）。その後に引用符なしの値の例外を狭めた（`hunter(…`・`$…` を伏せる）後、`tests/unit` 全体と本 Issue・マスク・AI 送信・
  SARIF 取り込みの試験を再実行して 3616 passed（SKIP 0）
- 全体の試験（`scripts/check-python.sh`）は、共用の機械のため実行していない（ADR-034 条件 3 の確認は調整役が行う）
- Docker を使う修正の承認・再検証の試験（`test_verify_worker*.py` などを含む 24 ファイル）: 途中の版で 325 passed・2 failed。
  失敗 2 件は辞書の鍵に高エントロピーの規則を当てたため（`accept_static_container_boundary` が伏せられた）で、鍵には既知の形式の規則だけを
  当てるよう直し、その 2 件を含むファイルは再実行で合格

## 既知の制限
[AL-118 の既知の制限](../issues/AL-118.md#既知の制限) を参照。
