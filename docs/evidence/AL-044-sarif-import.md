# AL-044 外部の検出結果（SARIF 2.1.0）の取り込みの記録

- 実施日: 2026-12-01 / 設計: [ADR-020](../adr/ADR-020-verification-first-and-external-findings.md) §決定 2（提案・レビュー待ち）
- 実装:
  - `packages/adapters/src/aegis_adapters/sarif.py`（純粋な解析器。I/O なし）
  - `apps/api/src/aegis_api/imports.py`（入れ子の深さの事前検査、コミットの木のパス集合、run と監査の記録）
  - `apps/api/src/aegis_api/routes/imports.py`（`POST /api/v1/projects/{id}/imports/sarif`）
  - `apps/api/src/aegis_api/ingest.py`（`external:` 名前空間の指摘は説明テンプレートの引き当てキーを名前空間付きにする）
  - `packages/core/src/aegis_core/states.py`（`RunTrigger.IMPORT`）
  - `apps/api/src/aegis_api/migrations/versions/0006_run_trigger_import.py`（runs.trigger の CHECK に `import` を追加）、
    `migrations/env.py`（`transaction_per_migration=True` と適用後の `PRAGMA foreign_key_check`）

## 方法
1. 認証・CSRF・オリジン検査（既存の共通処理）を通ったあとでだけ本文を読む。`Content-Type: application/json` 以外は 415。
   `Content-Length` と実際に読んだ量の両方で 10 MB を超えたら 413。復号前に JSON の入れ子を数え、64 段を超えたら 422
   （文字列の中の括弧は数えない）。
2. 本文は `{commit_sha（40 桁 16 進）, source_name（英数字と ._-、64 文字以下）, sarif（object）}` のみ（他の項目は 422）。
3. 可否は検査の開始と同じ既定拒否の判定（`START_STATIC_SCAN`、プロファイルは最新ポリシーのもの）に、
   プロジェクトが有効であること・登録パスがすり替えられていないこと（`registered_root_intact`）を加える。拒否は 403 と監査 `run.import` denied。
4. コミットは gitsafe の `rev-parse` で登録リポジトリ内に解決できることを確認し、`ls-tree` だけでその木の通常ファイルの集合を得る（checkout しない）。
5. SARIF の解析（`aegis_adapters.sarif.parse_sarif`）:
   - `version` は `2.1.0` のみ。run 50 件・結果 20,000 件を超えたら文書全体を 422。
   - ルール: `ruleId` → `rule.id` → `ruleIndex`（`rule.index`）の順。ルール定義は index または id で引く。
   - 重大度: `properties.security-severity`（結果・ルール）があれば ≥9 critical、≥7 high、≥4 medium、それ以外 low。
     無ければ `level`（結果、無ければルールの `defaultConfiguration.level`、それも無ければ SARIF 既定の warning）で
     error→high、warning→medium、note→low、none→info。
   - 確度: ルールの `properties.precision`（very-high/high→high、medium、low）。無ければ unknown。
   - 分類: タグ・`properties.cwe`・`taxa`・`relationships` の CWE 番号で、78/77/89/79/22→input、798/259/327/328→secrets、16/489→config、他は other。
   - パス: `locations[0].physicalLocation.artifactLocation.uri`（無ければ `artifacts[index].location.uri`）。相対参照か `file:` のみ、
     percent-decoding は 1 回、制御文字・書式文字・`?`・`#`・バックスラッシュ・`..` 要素・`.git` を拒否。絶対パスは
     その run の `originalUriBaseIds` にある絶対 `file:` 基準の配下だけを相対にする。`uriBaseId` は無視。
   - 要約: `message.text`（無ければルールの `shortDescription.text`）を 1 行に畳み、200 文字以下・制御文字なし・秘密情報の除去で変化しない場合だけ使う。
     それ以外は固定文 `external tool finding`。
   - ルール ID: `[A-Za-z0-9._/@+-]{1,120}` かつ既知の秘密の形でないものだけ。それ以外は `rule-<sha256 先頭 32 桁>`。
   - `kind` が pass / notApplicable / informational の結果は指摘にしない。同じ (ルール, パス, 行) は 1 件にまとめる。順序はパス・行・ルール順。
   - `snippet`・`contextRegion`・`fixes`・`codeFlows`・`threadFlows`・`attachments`・`graphs`・`webRequest`/`webResponse`・`relatedLocations` は参照しない。
6. コミットの木に無いパスの指摘は捨てて `dropped_unknown_path` に数える。何かを捨てた場合、run と ScannerRun は partial（`import_partial`）。
7. run（trigger=`import`）を作り、queued → policy_check → running → normalizing → completed/partial を 1 つのトランザクションで進めて確定する
   （queued のまま確定しないので検査ワーカーは拾わない）。ScannerRun は `external:<source_name>`、`rules_digest` は SARIF の正規形の sha256。
   取り込みは既存の `ingest_result`（`rule_namespace = external:<source_name>`、観測の安全検証つき）。
8. 同じ (プロジェクト, コミット, 取り込み元, SARIF の sha256) は idempotency_key で一意にし、再送は 409 `already_imported`。
9. 監査 `run.import`（success）に件数・取り込み元・コミット・SARIF の sha256 だけを残す（本文・メッセージは残さない）。

## 試験（すべて合成フィクスチャ。safety マーカー付き）
| ファイル | 件数 | 内容 |
|---|---|---|
| tests/unit/test_sarif_parser.py | 109 | 対応付け（level 6 種、security-severity 6 種と不正値 7 種、CWE 11 種と taxa/relationships、ルール ID の 3 経路、artifacts index、行番号の不正値、決定的な順序と重複統合、根拠ダイジェスト）、文書の拒否 8 種、run・結果の上限、取り込み元名の拒否 6 種、パス攻撃 30 種（`../`、畳み込み、絶対、`file:///etc/passwd`、他ホストの file、http/https/data、`C:`、バックスラッシュ、percent-encoded の `..`・`/`・NUL、改行、双方向制御文字、不正 UTF-8、`?`/`#`、`.git`、空、長大、非文字列）、正規化 6 種（二重デコードしない）、`originalUriBaseIds` 配下だけ絶対パスを受け付ける、秘密・超過・空・書式文字の要約が固定文になる、コード系の項目を読まない、記録済み Semgrep SARIF の解析 |
| tests/integration/test_sarif_import_api.py | 24 | 記録済み Semgrep SARIF の取り込み（件数・一覧・レポート・週刊まとめ、snippet 文字列が DB ファイル（WAL 含む）に無い）、合成 SARIF の件数と partial・秘密値と一意の目印文字列が DB に無い・`/etc/passwd` が DB に無い、外部の ID が AEGIS の説明テンプレートを借りられない、検査ワーカーが取り込み run を拾わない、空の結果、重複 409 と取り込み元違いの別取り込み、監査の内容、未ログイン 401、CSRF 欠落・不一致 403、不許可オリジン 403、未知コミット 422、期限切れポリシー 403 と監査 denied（run・指摘を作らない）、ポリシー無し 403、未知プロジェクト 404、登録パスのすり替え 403、不正 SARIF 422、取り込み元名の拒否 6 種、余分な項目 422、本文 413・深さ 422・括弧入り文字列は許可・不正 JSON 422・Content-Type 415 |
| tests/integration/test_db_migrations.py（追加） | 2 | 既存データ（runs を参照する行あり）の DB に 0004 または 0005 から 0006 を適用しても外部キー・整合性検査が通り、終端不変トリガーが作り直されている |

既存の試験は変更していない（`test_db_migrations.py` には試験を追加のみ）。

## 実ツールの SARIF
- `fixtures/expected/semgrep-1.187.0-semgrep-cases.sarif`: 固定版 Semgrep（`semgrep/semgrep@sha256:0c8dfa7a…3e062`、1.187.0）を
  AEGIS と同じ隔離条件（network none・read-only・cap-drop ALL・no-new-privileges・非 root）で `fixtures/semgrep-cases` に対し
  `semgrep scan --config semgrep-python-v1.yml --sarif --disable-nosem --metrics=off --disable-version-check --quiet .` を実行して記録した（57,164 バイト）。
- 結果 89 件 → 取り込み 88 件（同じルール・パス・行の重複 1 件を統合）、捨てたもの 0 件、固定文への置き換え 0 件。
  重大度は high 46 件・medium 42 件（ルールの `defaultConfiguration.level` から）、確度は全件 high（`precision: very-high`）、
  分類は全件 other（AEGIS の固定ルールには CWE タグが無いため）。
- この SARIF は各結果に `region.snippet.text`（ソース行）を含む。取り込み後の DB ファイル（本体と WAL）に、25 文字以上の snippet 文字列はどれも現れなかった。

## 実測
- `scripts/check-python.sh`: 1156 passed / 1 skipped（Trivy の DB 取得がこの環境のネットワークで失敗。safety マーカーではない）、safety SKIP なし、160 秒。
  ruff 0.17.6（check / format --check）、mypy 1.20.2 strict 成功、pytest 9.2.0、SQLite 3.53.1。
- 解析時間（この環境、参考）: 記録済み Semgrep SARIF（89 件）4.7 ms。合成 20,000 件（本文 4,549,553 バイト）で深さ検査 266 ms・解析 603 ms。

## 依存・ツールの版
- 新たな Python・Node の依存は追加していない（標準ライブラリの `urllib.parse`・`unicodedata`・`json` のみ）。
- Semgrep 1.187.0（LGPL-2.1、固定イメージ。SARIF の記録にのみ使用）、Docker 29.9.3。

## 既知の制限
- 取り込みの可否は `START_STATIC_SCAN` の判定を使うため、静的コンテナ境界が VERIFIED でない環境では取り込めない（既定拒否側に倒している）。
  取り込み専用の操作（例 `import_findings`）を設けるかはレビューで決める。
- `ScannerRun.scanner` 列は `String(50)` だが `external:` + 取り込み元（最大 64 文字）は最大 73 文字になる。SQLite は長さを強制しないため動作するが、
  他の DB へ移す場合は列の拡張が必要。
- ルール ID は 120 文字までに制限した（ADR の例より短い）。説明テンプレートの引き当てキー `external:<取り込み元>/<ルール ID>` を既存の列（200 文字）に収めるため。
- 外部の指摘は AEGIS の説明テンプレートを使わず「説明がまだ用意されていない」と表示する（`aegis.*`・`bandit.*`・Gitleaks のルール名を名乗っても借りられない）。
- `uriBaseId` は無視するため、相対の基準を `originalUriBaseIds` で別ディレクトリに置く SARIF は、パスがコミットの木と一致せず `dropped_unknown_path` になる。
- 位置・内容の正しさは AEGIS では検証しない（ADR-020 の残リスク）。指摘の判定（確認・受容・誤検出）は既存の流れで人が行う。
- 0006 の downgrade は、trigger=import の run が残っていると CHECK 制約違反で失敗する（記録を黙って消さない）。

## 再現手順
1. `uv run aegis init` → `uv run aegis serve`。プロジェクトを登録し、`start_static_scan` を含むポリシーを設定する。
2. README の「外部の検出結果（SARIF 2.1.0）の取り込み」の手順で SARIF を送る。
3. 試験: `uv run pytest tests/unit/test_sarif_parser.py tests/integration/test_sarif_import_api.py tests/integration/test_db_migrations.py`
