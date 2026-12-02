# AL-065 外部の検出結果（SARIF）の出所の偽装防止の記録

- 実施日: 2026-12-02 / 起点: [脅威モデル改訂案 v2](../security/threat-model.md) §8 G5・TH26（AL-053）
- 要件: FR04, NFR01 / 試験: T04, T08
- 設計: ADR-020 §2（外部の指摘は「new」から始まり、確認済みにするには検証ループが要る）、ADR-021 §M（AI 仮説は `external:ai-audit`）
- 実装:
  - `packages/adapters/src/aegis_adapters/sarif.py`（予約名の定数・正規化・判定、外部の確度の上限、`namespace_for` の全体一致）
  - `apps/api/src/aegis_api/imports.py`（`record_import` の予約名拒否と確度の上限、判定の共通化 `import_gate`、内部専用の `import_internal_sarif`）
  - `apps/api/src/aegis_api/routes/imports.py`（形式検査より先の予約名拒否と監査、判定は `import_gate` を使用）

## 指摘（変更前の挙動）
基準コミット `039832e` で、記録済みの合成 SARIF（ルールの `precision: very-high`、結果の `level: error`）を
API（`POST /api/v1/projects/{id}/imports/sarif`）で取り込んだ結果（使い捨ての確認用試験で実測）:

| source_name | 応答 | 指摘（source_name, 確度, 重大度, 状態） |
|---|---|---|
| `active-test` | 201 | (`active-test`, high, high, new) |
| `Active-Test` | 201 | (`Active-Test`, high, high, new) |
| `ai-audit` | 201 | (`ai-audit`, high, high, new) |
| `ai.audit` | 201 | (`ai.audit`, high, high, new) |
| `aegis` | 201 | (`aegis`, high, high, new) |
| `ext-tool` | 201 | (`ext-tool`, high, high, new) |

- 利用者の取り込みが、能動検査の確認済み所見の名前空間（`external:active-test`）や AI 仮説の名前空間（`external:ai-audit`）を名乗れた。
  同じ名前空間・同じ位置の指摘は指紋が一致するため、内部の経路の指摘に統合され（重大度は高い方が残る）、出現履歴にも混ざりうる。
- 外部の文書が `precision` を high にすれば、確度 high（能動検査の確認済みと同じ値）として保存・表示された。
- 解析器の名前検査（`SOURCE_NAME.match`、`$`）は末尾の改行の前でも一致し、`"ext\n"` を通した（API は Pydantic の検査で先に拒否するため到達しない）。

## 内部の経路の調査（どこが SARIF を書き、どう取り込んでいたか）
| 経路 | 書き出し | 取り込み元の名前 | 取り込み方（変更前） |
|---|---|---|---|
| 能動検査の確認済み所見 | `active_sarif.active_findings_to_sarif`（`active_worker.run_unattended_active_audit` が `sarif` として返す） | `active-test`（`active_sarif.SOURCE_NAME`） | 製品の取り込み経路は無い（ライブラリのみ。試験は `parse_sarif` を直接呼ぶ） |
| AI 監査の仮説 | `audit_sarif.hypotheses_to_sarif`（`scripts/ai_audit_bench.py --emit-sarif`） | `ai-audit`（`audit_sarif.SOURCE_NAME`） | ファイルを書くだけ。ADR-021 §M・AL-051 は「既存の外部取り込み（公開 API）に `ai-audit` として入れる」想定 |

公開 API 以外に取り込みの経路は無く、内部の名前を使えるのも公開 API だけだった。そこで、内部専用の取り込み関数を設け、HTTP からは選べないようにした。

## 方法
### 1. 予約名（`sarif.py`）
- `INTERNAL_SOURCE_NAMES = {"active-test", "ai-audit"}`（内部の経路の名前。試験で `active_sarif.SOURCE_NAME`・`audit_sarif.SOURCE_NAME` がこの集合にあることを確認）。
- `RESERVED_SOURCE_NAMES = INTERNAL_SOURCE_NAMES ∪ {"aegis"}`。`aegis` は内蔵の検査の出どころ（`finding_source` が返す `"aegis"`）を名乗る名前で、内部専用の経路でも使えない。
- 正規化（骨格）: `source_name_skeleton(name)` = NFKC 正規化 → `casefold` → ASCII の英数字以外（`-` `_` `.`・空白・記号）をすべて除く。
- 判定: `reserved_source_match(name)` は、骨格が予約名の骨格で**始まる**とき、その予約名を返す（骨格が空なら予約名ではない）。
  これで大文字小文字・前後の空白・区切りの違い（`active_test`・`ai.audit`）・区切りの有無（`activetest`）・全角・版や接尾辞付き（`active-test.v2`）を同じ名前として扱う。
- 採らなかった案: (a) `_`/`.` を `-` に置き換えるだけの正規化は `activetest`・`active--test` を通すため採らない。
  (b) 部分一致（名前のどこかに含む）は `my-active-test` のような通常の名前まで拒否し、表示（「外部: my-active-test」）でも内部の名前とは読めないため採らない。
- ASCII 以外の文字は骨格から落とすため、キリル文字などの似た字形は予約名と判定しない。API の形式検査（ASCII の英数字と `._-` のみ）が別に拒否する（422）。

### 2. 外部の取り込み（HTTP API）での拒否
- 本文を JSON として復号した直後、形式検査（Pydantic）より**先に** `source_name` が文字列なら予約名の判定を行う。
  前後の空白・改行・全角を含む名前も、形式違反（監査なしの 422）ではなく予約名として拒否・監査するため。
- 拒否は他の取り込みの拒否と同じ形: 403 `not_allowed`（`import not permitted: reserved_source_name`）、監査 `run.import` / `project` / denied、
  `metadata = {"reasons": ["reserved_source_name"], "reserved_name": <該当した予約名>}`。送られた名前そのもの（任意の長さ・文字）は残さない。
- 予約名の判定はポリシー等の判定より先に行う（ポリシー切れでも理由は `reserved_source_name`）。run・指摘は作らない。
- 多重防御: `record_import` も既定（`internal=False`）では予約名を `ReservedSourceName` で拒否する。

### 3. 内部専用の取り込み経路
- `imports.import_internal_sarif(db, project_id, commit_sha, source_name, sarif, boundaries, actor, now)`。
  名前は `INTERNAL_SOURCE_NAMES` の**完全一致**のみ（`Active-Test`・`active_test`・`aegis`・通常の名前は `not_internal_source`）。
- 取り込みの判定は API と同じ関数 `import_gate`（START_STATIC_SCAN と同じ既定拒否の判定＋ポリシーの有無・プロジェクトが有効・登録パスのすり替え）。
  拒否は監査（denied、`internal: true`）を確定して `ImportRejected`。コミットの解決・木のパスの照合・重複の扱い・run の記録も API と同じ。
- HTTP からは選べない: 取り込み要求の本文 `SarifImportIn` の項目は `commit_sha`・`source_name`・`sarif` だけで未知の項目は 422（`internal`・`trusted` 等を送っても無効）、
  ルートは `record_import` に `internal` を渡さない。ルートは `import_internal_sarif` を呼ばない。
- 現時点で `import_internal_sarif` を呼ぶ製品の経路は無い（能動検査・AI 監査はどちらも製品の API・CLI に未配線。§8 G10・G11）。配線時はこの関数を使う。

### 4. 文書の `precision`・`level` の扱い（外部の取り込み）
製品内での使われ方を調べた:

| 値 | 使われる場所 | 判定・検証に効くか |
|---|---|---|
| 確度（`precision` 由来） | `Finding.confidence` に保存し、指摘一覧 API（`FindingOut.confidence`）で返すだけ。画面では未表示 | 効かない |
| 重大度（`level`・`security-severity` 由来） | 指摘の重大度のチップ、指摘一覧の絞り込み（`severity=`）、レポート・週刊まとめの表示と並び（文字列順）。同じ指紋の再観測では高い方を残す | 効かない。修正の検証（`verify_worker` の `SEVERE`）は AEGIS 自身の再検査の観測だけを使い、取り込んだ指摘の重大度は見ない |
| 状態 | 取り込みは常に `new`。`properties.aegis.confirmed_by` 等は読まない | 確認済みになるのは検証ループ（ADR-020）だけ |

決定（最小の変更で偽装の影響を除く）:
- **確度は medium 止まり**（`EXTERNAL_MAX_CONFIDENCE = medium`、`cap_external_confidence`）。確度は「AEGIS がどれだけ確かめたか」を表す値で、
  外部の文書は AEGIS の確認を経ていないため high を名乗れないようにする。high は内部の経路（能動検査の確認済み）だけが持てる。
  medium・low・unknown はそのまま。上限をかけた件数は監査の `confidence_capped` に残す（文書の値そのものは保存しない）。
- **重大度は文書の値のまま**。重大度は「当たっていた場合の影響」の申告で、判定・検証には効かない（上表）。
  上限をかけると、外部ツール（例: 記録済みの Semgrep SARIF の `error`）が報告した深刻な問題を低く見せることになり、利用者が後回しにする方向の誤りになる。
  出どころは常に「外部: 名前」と表示され（予約名は名乗れない）、状態は `new` から始まる。
- 解析器（`parse_sarif`）は文書の値をそのまま返す（内部の経路でも使うため）。上限は DB へ記録する `record_import` でだけかける。
  そのため既存の解析器の試験（`test_recorded_semgrep_sarif` の「precision very-high → 確度 high」）は変更していない。

### 5. 解析器の名前検査
- `namespace_for` を `SOURCE_NAME.fullmatch` にした（`"ext\n"`・`"ext\r\n"` を拒否）。狭める方向の変更のみ。

## 先に失敗する試験で指摘を確認
- 新しい試験 2 ファイルは、基準コミット `039832e` では新しい名前（`reserved_source_match`・`import_internal_sarif` 等）が無いため収集の時点で失敗（2 errors）。
- 挙動としての失敗は上の「指摘」の表（基準コミットでの実測。予約名 5 種がすべて 201 で確度 high）で確認した。

## 試験（すべて合成フィクスチャ・safety マーカー付き。外部ネットワーク・実キーなし）
| ファイル | 件数 | 内容 |
|---|---|---|
| tests/unit/test_sarif_source_reserve.py | 59 | 内部の経路の名前（`active_sarif`・`audit_sarif` の `SOURCE_NAME`）が予約名の集合にある。予約名と似た表記 29 種（大小・`_`・`.`・区切りなし・連続区切り・前後の区切り・前後の空白・タブ・改行・中の空白・版付き・全角・`aegis` 系）を判定し、該当する予約名を返す。通常の名前 16 種（`my-active-test`・`audit`・`test-active` 等）は予約名でない。骨格の規則。英数字の無い名前は予約名でない。`namespace_for` が末尾改行・空白・非 ASCII を拒否。外部の確度の上限（very-high/high/HIGH → medium、medium・low・不明はそのまま）、重大度・指紋・ルール・位置・要約は変わらない |
| tests/integration/test_sarif_source_reserve_api.py | 44 | API で予約名 19 種（`active-test`・`Active-Test`・`ACTIVE_TEST`・`active_test`・`active.test`・`activetest`・`active-test.v2`・前後の空白・末尾改行・全角混じり・`ai-audit` 系 6 種・`aegis`・`Aegis-Scan`）が 403 `not_allowed`、監査 denied に `reasons=["reserved_source_name"]` と該当予約名、run・指摘なし。ポリシー切れでも予約名で拒否。通常の名前 6 種は 201。`internal`・`trusted`・`allow_reserved`・`origin` を本文に足しても内部経路を選べない（予約名は 403、通常名は 422、run なし）。本文の型に内部指定の項目が無く未知の項目を拒否。外部の確度・重大度（very-high/error → medium/high、high/error → medium/high、medium/warning → medium/medium、low/note → low/low、状態 new、監査の `confidence_capped`）。low → very-high の再取り込みでも確度は medium まで。内部経路: AI 監査の仮説（`hypotheses_to_sarif`）が `ai-audit` として取り込まれ確度 low・重大度 medium 以下・状態 new。能動検査の確認済み（`active_findings_to_sarif`）が `active-test` として取り込まれ確度 high・重大度 high・状態 new（URL パス `/search` と同名のファイルを置いた合成リポジトリ）。内部経路は完全一致の内部の名前以外（`ext-tool`・`aegis`・`Active-Test`・`active_test`）を拒否。内部経路もポリシー切れ（監査 denied）・境界未確認で拒否。`record_import` は内部指定なしでは予約名 4 種を、内部指定ありでも内部の名前以外を拒否 |

### 既存試験
変更していない。関連する既存試験（`test_sarif_parser.py`・`test_active_sarif.py`・`test_audit_sarif.py`・`test_ai_send_redaction.py`・
`integration/test_sarif_import_api.py`・`test_external_finding_e2e.py`・`test_repair_views_api.py`・`test_ai_send_redaction_api.py`・
`test_active_worker_e2e.py`）は新しい試験と合わせて 294 件すべて合格。取り込み API の応答の件数（`counts`）の形は変えていない（上限をかけた件数は監査にだけ残す）。

### 検出力確認（ミューテーション。各変更後に新しい試験 2 ファイルを `-x` で実行し、元に戻した）
| 変更 | 結果 |
|---|---|
| M1 外部の確度の上限をかけない | 失敗を検出 |
| M2 ルートの先行判定（形式検査より前の予約名判定）を削除 | 失敗を検出（空白付きの名前が 422・監査なしになる） |
| M3 `record_import` の予約名判定を削除 | 失敗を検出 |
| M4 骨格で区切りを除かない（`strip` のみ） | 失敗を検出 |
| M5 前方一致を完全一致にする | 失敗を検出（`active-test.v2` 等） |
| M6 `import_internal_sarif` 冒頭の名前検査を削除 | 検出せず（等価: `record_import(internal=True)` が同じ名前を同じ理由で拒否し、run も作らない。多重防御の 2 層目） |
| M7 `fullmatch` を `match` に戻す | 失敗を検出 |

## 実行結果
- `uv run ruff check .`・`uv run ruff format --check .`・`uv run mypy`: 合格
- `scripts/check-python.sh -q -rs`（Docker 稼働）: **2086 passed, 16 skipped**、safety マーカーの試験のスキップなし。
  スキップは既知のもの（Bandit イメージ未構築 7、Opengrep イメージ未構築 8、Trivy の脆弱性 DB の取得失敗 1）
- 依存の追加・変更なし（fastapi 0.165.0、pydantic 2.14.4、SQLAlchemy 2.1.9、pytest 9.2.0 は既存のまま）。

再現手順: `uv run pytest -q tests/unit/test_sarif_source_reserve.py tests/integration/test_sarif_source_reserve_api.py`

## 既知の制限・残課題
- **能動検査の SARIF の位置**（G5 の 3 点目）は未対応。`active_findings_to_sarif` は URL のパス（`/search` → `search`）をファイルの位置に使うため、
  実際の取り込みではコミットの木に同名のファイルが無ければ「不明なパス」として捨てられる（`dropped_unknown_path`、run は partial）。
  試験では同名のファイルを置いた合成リポジトリで内部経路を確認した。位置の表し方（論理的な位置の導入など）は別の Issue で決める必要がある。
- `import_internal_sarif` を呼ぶ製品の経路は未配線（能動検査・AI 監査とも製品の API・CLI に無い。§8 G10・G11）。
  AI 監査の SARIF（`scripts/ai_audit_bench.py --emit-sarif`）は、従来の「画面・API から `ai-audit` として取り込む」ことができなくなった。
  評価目的で取り込む場合は別の名前（例 `ai-review`）で外部の指摘として入る（もともと精度 low のため確度は変わらない）。
- 画面（`apps/web/app/import/page.tsx`）の入力の説明は予約名に触れていない。予約名を入れると API の拒否（403）が既存のエラー表示で出る。
- 重大度は文書の値のまま（上の 4. の理由）。外部の文書が重大度を水増しすることは引き続き可能で、出どころ「外部: 名前」と状態 `new` で区別する。
- 予約名の判定は ASCII の英数字の骨格による。ASCII 以外の似た字形は判定しないが、API の形式検査（ASCII のみ）で拒否される。
- 予約名の前方一致により、`aegis` で始まる名前（例 `aegis-team`）は外部の取り込みで使えない（意図した制限）。
- 脅威モデル（`docs/security/threat-model.md` の TH26・§8 G5）と ISSUES.md の更新はこの変更に含めていない（担当外）。
