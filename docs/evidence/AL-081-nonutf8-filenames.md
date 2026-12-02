# AL-081 名前が UTF-8 でないファイルを検査範囲の欠けとして記録する 記録

- 実施日: 2026-12-02 / 要件: FR05 FR06 NFR01 / テスト: T05 T06 / 依存: AL-039
- 判断: 2026-12-02 利用者「推奨で進めて」（[AL-081](../issues/AL-081.md)）。
- ブランチ: `claude/al-081-nonutf8-filenames`（基点 `5e81092`）。自動コミット・PR 公開・push はしていない。
- 環境: Python 3.13.18、git 2.43.0、Semgrep 1.187.0（`semgrep/semgrep` のダイジェスト固定イメージ、Docker）。
  依存の追加・更新は無い（`uv sync --frozen`）。

## 1. 変更の要約
| 対象 | 変更 |
|---|---|
| `apps/api/src/aegis_api/snapshot.py` | `ls-tree -r -z` の名前をバイト列のまま厳密に UTF-8 で復号する。復号できない項目は書き出さず、`skipped` に理由 `unrepresentable_filename` で記録する（`BY_DESIGN_SKIPS` に入れないので `coverage_gaps` に出る）。記録するパスは `backslashreplace`（例 `app/bad\xff.py`）で、孤立サロゲートを含まない。理由ごとの件数 `SnapshotInfo.coverage_gap_counts()` を追加 |
| `apps/api/src/aegis_api/scan_worker.py` | 既存の仕組み（欠けがあれば completed にせず partial、`error_code=snapshot_incomplete`）はそのまま使う。終端の遷移の監査 `run.transition` に `coverage_gaps`（`"理由:件数"` の列。パスは残さない）を加えた。欠けが無い run の監査は従来と同じ |
| `apps/api/src/aegis_api/verify_worker.py` | 修正の確認の両側の run も、書き出せなかったファイルがあれば検査器が全て success でも completed にせず partial（`snapshot_incomplete`）にする。判定（verified にしない）は従来どおり `coverage_gaps` で決まる |
| `apps/api/src/aegis_api/reporting.py` | レポートの「まだ分からないこと・未検査」（`not_scanned`）に、書き出せなかったファイルの行を出す（理由と件数は上の監査から。監査に無い古い run でも `snapshot_incomplete` なら理由なしで出す） |
| `apps/api/src/aegis_api/codemap_diff.py` | `_parse_ls_tree` の戻り値の型の変更に追従。名前が UTF-8 でないファイルはスナップショットにも地図にも入らないので、変更行の対象にもしない |
| `tests/repo_support.py` | `commit_raw_paths()` を追加（Git の下位コマンドで名前をバイト列のまま木に載せる。既存の関数は変更していない） |
| 試験 | §3 |

### 書き出さない理由
- Semgrep 1.187.0 は書き出された `bad\xff.py` を黙って飛ばし、エラー 0 の success を返す（§2 で実測）。書き出しても検査されない。
- 書き出すと、検査器ごとに扱いが変わる（その名前を処理する検査器と飛ばす検査器が混ざる）。指摘を返す検査器があると、指摘のパスに孤立サロゲートが入り、
  指紋（`aegis_core.scanning.fingerprint`）の UTF-8 化で `UnicodeEncodeError` になり run が `worker_error` で failed になる（§2 の偽の検査器で実測）。
  固定テストのマニフェスト（`test_runner.test_manifest_digest`）・再現テストのダイジェスト（`host_repro.host_repro_digest`）も同じく例外になる。
- 書き出さず欠けとして記録すれば、どの検査器にも渡さないことが一貫し、run は partial、レポートに未検査として出る。その内容は「検査していない」と明示される。
- 逆に、名前を UTF-8 でなくするだけで、そのファイルの中身を検査から外せる（例: 秘密情報を Gitleaks から隠す）。これを「合格」にしないのが今回の要点で、
  run は completed にならず、修正の確認は verified にならない。

### 判定の順序
symlink → submodule → 検査器の設定ファイル（名前の最後の要素で判定。ディレクトリ名が UTF-8 でなくても `.semgrepignore` 等は従来どおり設計上の除外）
→ **名前が UTF-8 でない（欠け）** → 通常ファイル。symlink と検査器の設定ファイルは名前に関係なく書き出さない（設計上の除外のまま）。

## 2. 変更前後の実測
合成リポジトリ（実行時に一時ディレクトリへ作成）。`ok.py` と `bad\xff.py` に同じ内容
`import subprocess\nsubprocess.run(cmd, shell=True)\n`（`aegis.python.subprocess-shell-true` に当たる）を置いた。

### スナップショット + 実 Semgrep（Docker）
| 項目 | 変更前（`5e81092`） | 変更後 |
|---|---|---|
| `info.files` | `['bad\udcff.py', 'ok.py']` | `['ok.py']` |
| `info.coverage_gaps` | `[]` | `[('bad\\xff.py', 'unrepresentable_filename')]` |
| 書き出し先の名前（バイト列） | `[b'bad\xff.py', b'ok.py']` | `[b'ok.py']` |
| Semgrep の状態 | success（error_code なし） | success（error_code なし） |
| Semgrep の指摘 | `ok.py` の 1 件だけ（`bad\xff.py` は黙って飛ばされた） | `ok.py` の 1 件 |

### scan worker（`execute_run`）+ 実 Semgrep（Docker）
| 項目 | 変更前 | 変更後 |
|---|---|---|
| UTF-8 でない名前を含むコミット: run | **completed**（error_code なし） | **partial**（`snapshot_incomplete`） |
| 同: レポートの `not_scanned` | `[]` | `["対象のコミット: 一部のファイルを検査に含められませんでした（名前を UTF-8 として読めないファイル 1 件）。その分は未検査です。"]` |
| 対照（UTF-8 の名前 `app/日本語.py` だけ）: run | completed | completed |
| 同: `not_scanned` | `[]` | `[]` |

### 偽の検査器（試験と同じ `ContentScanner`。書き出されたファイルを読んで指摘する）
試験を先に書き、変更前のコードで実行した結果（5 件失敗、3 件成功）:
| 試験 | 変更前 |
|---|---|
| スナップショット（下位コマンド・FS の両方） | `coverage_gaps` が空（欠けとして記録されない） |
| scan worker（欠けの記録・検査器 partial との併発） | 指紋計算の `UnicodeEncodeError: surrogates not allowed` で例外（run は `worker_error` で failed） |
| 修正の確認 | **verified**（名前を読めないファイルがあるのに確認済み） |
| 対照 3 件（UTF-8 だけのリポジトリ・ディレクトリ名が UTF-8 でない `.semgrepignore`・scan worker の対照） | 成功（変更前後で同じ） |

変更後はすべて成功。

## 3. 試験
| 試験 | 内容 | マーカー |
|---|---|---|
| `tests/integration/test_snapshot_nonutf8.py::test_non_utf8_names_are_coverage_gaps_and_not_exported` | `app/bad\xff.py`・`pkg\xfe/mod.py`（ディレクトリ側）・`app/over\xc0\xaf.py`（過長符号化）を下位コマンドで木に載せる。3 件とも `unrepresentable_filename` の欠け、書き出したのは `app/ok.py` だけ、書き出し先の全エントリーの名前が UTF-8、記録したパスが UTF-8 に変換できる | safety |
| `…::test_scanner_control_file_under_non_utf8_dir_is_still_not_exported` | `cfg\xff/.semgrepignore` を書き出さない | safety |
| `…::test_utf8_only_repo_is_unchanged` | 対照。`app/日本語.py`・`docs/é.txt` を含む UTF-8 だけのリポジトリで `skipped == []`、全て書き出し、内容一致 | safety |
| `…::test_non_utf8_name_created_on_filesystem_is_a_gap` | 作業ツリーに実際に `app/bad\xff.py` を作って `git add`。FS が名前を拒否・書き換えすれば skip | なし（skip し得るため。同じ性質は上の safety 試験が skip なしで保証） |
| `…::test_codemap_diff_ignores_non_utf8_names_like_the_snapshot` | `codemap_diff.changed_python_lines` が名前を読めないファイルを変更行の対象にしない | safety |
| `tests/integration/test_scan_worker_nonutf8.py::test_non_utf8_filename_makes_run_partial_with_gap_recorded` | scan worker で run が partial・`snapshot_incomplete`、検査器に渡したのは UTF-8 の名前のファイルだけ、終端の監査に `coverage_gaps == ["unrepresentable_filename:1"]`、レポート（JSON・Markdown）と `GET /runs/{id}` で見える | safety |
| `…::test_utf8_only_repo_still_completes` | 対照。UTF-8 の名前だけなら completed、監査に `coverage_gaps` が無い、`not_scanned == []` | safety |
| `…::test_scanner_partial_and_gap_both_recorded` | 検査器 partial と欠けが併発しても欠けを監査とレポートに残す | safety |
| `…::test_verify_never_passes_and_side_runs_are_partial` | 修正の確認で verified にならず（`scan_incomplete`）、両側の run が partial・`snapshot_incomplete` | safety |

UTF-8 でない名前は `tests.repo_support.commit_raw_paths`（`hash-object -w` と `update-index -z --index-info`）で木に載せるので、
ファイルシステムに依らず safety 試験は skip しない。scan worker の試験は既存の試験（`test_scan_worker.py`）と同じく偽の検査器を使う
（通常の試験の構成。実 Semgrep での確認は §2 の手動の実測）。

### 結果
- `scripts/check-python.sh -q -rs`: **2779 passed, 16 skipped**（469 秒）、`safety tests: no skips`。skip は全て環境依存で safety マーカーなし:
  Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得失敗 1 件。今回追加した FS の試験はこの環境では skip せず実行された。
- `uv run ruff check .`・`uv run ruff format --check .`・`uv run mypy`: 問題なし
- 既存の試験は変更していない（`tests/repo_support.py` は関数の追加のみ）。

### 再現手順
```
uv sync --frozen
uv run pytest -q tests/integration/test_snapshot_nonutf8.py tests/integration/test_scan_worker_nonutf8.py
scripts/check-python.sh -q -rs
```
§2 の実 Semgrep の実測は Docker と固定イメージ（`semgrep/semgrep@sha256:0c8dfa7a…`）が必要。試験の補助（`commit_raw_paths`）でリポジトリを作り、
`export_snapshot` と `SemgrepScanner(DockerRunner())`、および `test_scan_worker._setup` の環境で `execute_run` を呼んで確かめた（使い捨てのスクリプト。リポジトリには入れていない）。

## 4. 他の経路の確認
| 経路 | 確認 | 結論 |
|---|---|---|
| 差分の適用（`aegis_core.applier`、AL-079 の担当で変更なし） | 承認済み差分は `load_patch_text` で厳密に UTF-8 復号するので、パスに孤立サロゲート（＝ fsencode で UTF-8 でない名前）を作れない。承認 API に `\udcff` を含む JSON を送ると本文の検証で 422（`validation_error`。対照の ASCII 名は検証を通り `add_delete_not_allowed`）。既存ファイルの変更しか許さず、名前を読めないファイルは書き出されないので、その変更は適用に失敗する | 修正不要。報告事項なし |
| 再現テストの発見（`host_repro._spec_entries`）・テスト実行器のファイル一覧（`test_runner._manifest_entries`・`_has_suite`） | どれもスナップショット（と上の適用結果）だけを見る。スナップショットは読み取り専用でコンテナに渡す。今回の変更で名前が UTF-8 でないファイルは入らない。仮に入っても、ダイジェストの UTF-8 化で例外になり合格にはならない（失敗で止まる） | 修正不要（AL-080 の担当のマウントの部分は触っていない） |
| Bandit・Opengrep の「処理したファイル」の突き合わせ（`os.walk`） | スナップショットに入らないので突き合わせの対象外。欠けは run 側で partial になる | 修正不要 |
| 修正の確認の両側の run | 変更前は、欠けがあっても検査器が success なら run の状態は completed（判定は verified にしない）。一覧で「全部確認した」ように見えるので partial にした | 修正済み（§1） |

## 5. 既知の制限
- 週のまとめ（`digest.build_weekly_digest`）の「まだ分からないこと」は検査器ごとの状態（ScannerRun）だけを数えるので、スナップショットの欠け
  （今回の名前の欠けも、既存の上限超過の欠けも）は出ない。run の状態（partial）とレポートには出る。従来からの制限で、今回は変えていない。
- 欠けたファイルのパスそのものは DB・監査に残さない（理由と件数だけ）。パスは対象側が決める文字列で、UTF-8 でない名前は表せないため。
  どのファイルが欠けたかは、対象リポジトリで `git ls-tree -r -z` を見れば分かる。
- 修正の確認の両側の run の監査には、理由と件数（`coverage_gaps`）を残していない（`runs.transition` を変えていないため。`error_code` は残る）。
- 修正の確認の両側で欠けがあり、検査器も partial の場合、その run の `error_code` は空のまま（従来どおり。判定は不合格）。scan worker でも、
  検査器 partial と欠けが併発したときの `error_code` は従来どおり `scan_incomplete`（欠けは監査とレポートに出る）。
- 名前が UTF-8 であっても、検査器が扱えない名前（制御文字・非常に長い名前など）があり得る。今回は対象にしていない（実測していない）。
- Gitleaks・Trivy・Bandit が名前の UTF-8 でないファイルをどう扱うかは実測していない（今回の変更で書き出さないので、どの検査器にも渡らない）。
- 作業ツリーに名前を作る試験は、名前を拒否・書き換えるファイルシステム（例: macOS の APFS、Windows）では skip する。
  同じ性質を下位コマンドで確かめる safety 試験は skip しない。
