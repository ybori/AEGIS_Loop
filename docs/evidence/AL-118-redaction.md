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

## 再レビュー（2026-12-03）の指摘への対応

- 再レビュー: R3（ADR-034 条件 4。判定 FAIL。R3-N1 high・R3-N2 medium・R3-N3〜N5 low）。修正の起点は ff235d2（統合ブランチ）。
- ブランチ: `claude/al-118-rereview-fixes`。依存の追加: なし（標準ライブラリの `unicodedata`・`functools` を使う。Python 3.13.18、
  所有的な量指定子 `*+`・`++` は Python 3.11 以降。試験で uvicorn 0.55.0・pytest 9.2.0。どちらも既存の依存）。

### 変えたこと

| 指摘 | 深刻度 | 変更 |
|---|---|---|
| R3-N1 | high | `packages/core/src/aegis_core/redaction.py`: 名前に付いた値の規則を書き直した（`_KEY`・`_value_spans`・`_quoted_spans`・`_block_spans`・`_assignment_mode`）。決まった書き方の規則 `_mask_structural`（mysql・sshpass の `-p`、`-u user:…`、`.netrc`、Dockerfile の `ENV`、SQL の `IDENTIFIED BY`、XML・HTML、`fromhex`）。URL の資格情報 `_mask_url`（最後の `@` まで）、JWT `_mask_jwt`（短い部分も）、短い `Bearer`。名前の正規化 `_normalize_name`（NFKC・書式文字・見分けにくい文字）。`connection_string` は名前に付いた値の規則の後に当てる |
| R3-N2 | medium | 同ファイル: 全規則を線形の時間に（否定の後読み・所有的な量指定子・上限つきの量指定子。PEM・JWT・URL は 1 回の走査の手続き）。`contains_secret` は 1,000,000 文字を超えると True。`apps/api/src/aegis_api/logging_redaction.py`: 1 行を 1 回だけマスク |
| R3-N3 | low | `redaction._truncate`: 切れ目の語を丸ごと落とす |
| R3-N4 | low | `packages/adapters/src/aegis_adapters/trivy.py`: `_misconfig_summary`（題名を伏せた形で残す。以前は検査器の結果全体が捨てられた） |
| R3-N5 | low | `logging_redaction.install_log_redaction`: `sys.excepthook`・`threading.excepthook`・`sys.unraisablehook` をマスクしてから書くものに差し替え |
| R3 の `probe_log.py` で見つけた残り | — | 行の途中の名前の後の YAML のブロック（`RuntimeError: cfg password: \|` の次の行。例外の traceback の最後に出る）も伏せる（`_value_spans`）。`format()` を上書きしたハンドラのために、`logging.Formatter.formatException`・`formatStack` も Handler.format の外ではマスクする |

既存の規則は緩めていない: PEM・JWT・`basic_auth_url` の正規表現を手続きに置き換えたが、伏せる範囲は従来の正規表現が伏せた範囲を含む
（JWT・URL は広い）。`connection_string` の正規表現は同じで、当てる順だけを後ろにした（その前に名前に付いた値が伏せられても、
`password=[REDACTED:…]` の形でこの規則が当たる）。名前の判定・例外の形（`_UNQUOTED_EXEMPT`・`_QUOTED_EXEMPT`）は同じで、
256 文字を超える引用符なしの値は例外の形でも伏せる（狭めた）。ADR-023（識別子の例外）は実装していない。

### R3 の調査の形式（漏れた数）

R3 の `probe_forms.py` の 76 形式（合成値は実行時に断片から組み立てる）を、マスクの規則だけで調べた（`redact_text` の出力に値が残るか、
各行の先頭に `-` を付けた差分を `contains_secret` が False にするか）。

| | ff235d2（修正前） | 修正後 |
|---|---|---|
| `redact_text` の出力に値が残る | 36 / 76 | 2 / 76 |
| 差分（`-` を付けた行）を `contains_secret` が見落とす | 31 / 76 | 2 / 76 |

残る 2 形式は `hex40_unnamed`（`commit <40 桁の 16 進>`）と `hex64_named_other`（`signing_digest = <64 桁の 16 進>`）。どちらも識別子として
残す既知の制限（既存の試験 `test_plain_shas_not_attached_to_secret_names_survive` が残すことを求める）。回帰試験では `test_by_design_identifiers_stay_unmasked_known_limitation` で現在の振る舞いとして固定する（当初は `xfail(strict=True)` だったが、safety の XFAIL は `scripts/check-python.sh` で不合格になるため CI で落ち、置き換えた）。

再現の命令（`al118b/forms.py` は R3 の `probe_forms.py` の `cases` だけを読み込んで数える補助。作業用のディレクトリに置いた）:
`uv run python <scratchpad>/al118b/forms.py <scratchpad>/p0rereview/R3/probe_forms.py`

### 時間（R3-N2）

規則ごとの最悪の形（同じ断片の繰り返し）を 200,000 文字にし、`contains_secret`（切り詰めなし）と `redact_text` の時間を、断片ごとに
別のプロセスで測った（`al118b/timing.py 200000 20`、打ち切り 20 秒。4 CPU の共用の機械で、他の試験が同時に動いている状態の実時間）。

| 断片（200,000 文字） | ff235d2 `contains_secret` | 修正後 `contains_secret` | ff235d2 `redact_text` | 修正後 `redact_text` |
|---|---|---|---|---|
| `x.` | 20 秒超（打ち切り） | 0.050 | 12.810 | 0.002 |
| `-p` | 20 秒超 | 0.058 | 11.249 | 0.002 |
| `eyJ-` | 20 秒超 | 0.092 | 5.827 | 0.002 |
| `eyJa.` | 20 秒超 | 0.130 | 4.631 | 0.002 |
| `a+` | 20 秒超 | 0.103 | 0.780 | 0.001 |
| `k: t[` | 20 秒超 | 0.177 | 0.379 | 0.016 |
| `a: b[` | 20 秒超 | 0.194 | 0.362 | 0.018 |
| `-----BEGIN x-----` | 16.791 | 0.056 | 0.175 | 0.009 |

（単位は秒。`redact_text` は従来どおり先頭 20,000 文字に切り詰めてから伏せるため、`contains_secret` より短い。
`contains_secret` は切り詰めずに 200,000 文字全体を調べる。長い入力のマスクを省いて速くしたのではない）

断片 86 種のうち最大: ff235d2 は `contains_secret` が 20 秒を超えるもの 7 種・16.8 秒 1 種、`redact_text` 最大 12.8 秒。
修正後は 86 種すべてで `contains_secret` 最大 0.194 秒（`a: b[`）、`redact_text` 最大 0.021 秒（`-u a:`）。
測定の記録: 修正前 `al118b/timing_before_200k.txt`、修正後 `al118b/timing_after_final.txt`（作業用のディレクトリ）。

- アクセスログ（R3 の `probe_log.py` と同じ、約 16 KB の `x.` のパス）: 1 行の整形とマスクが 0.01 秒（修正前の回帰試験の測定で CPU 11.8 秒）。`redact_text` の呼び出しは 1 行に 1 回（修正前 2 回）
- 実際の uvicorn（R3 の `probe_uvicorn_dos.py`。127.0.0.1、`install_log_redaction()` を入れた状態）: 約 16 KB のパスの要求 0.006 秒、その間の小さな要求 0.001 秒（イベントループは止まらない）。同じ `probe_log.py` の漏れの確認（例外のメッセージの `password: |` の次の行、format() を上書きしたハンドラの traceback、スレッドの例外）は 3 つとも漏れなし
- 回帰試験（`tests/unit/test_redaction_rereview.py::test_every_rule_is_linear_on_200k_adversarial_input`）は 69 種の断片で、
  `contains_secret`・`redact_text` それぞれ CPU 時間（`time.process_time`）1 秒未満を求める。長さを 4 倍にしたときに
  時間が 10 倍未満であること（2 乗なら 16 倍）も確かめる（`test_contains_secret_time_grows_linearly`）。

### 回帰試験（新規。すべて `pytest.mark.safety`）

| ファイル | 件数 | ff235d2（修正前）での結果 |
|---|---|---|
| `tests/unit/test_redaction_rereview.py` | 321（313 passed・8 xfailed） | 時間以外の 250 件: 172 failed・70 passed・8 xfailed。時間の 71 件は代表を実行（下） |
| `tests/integration/test_redaction_rereview_paths.py` | 17 | 時間以外の 15 件: 15 failed。時間の 2 件: アクセスログ failed（CPU 11.8 秒）、最大の大きさの差分 passed（2.2 秒） |

ff235d2 での結果は、新しい試験ファイルだけを ff235d2 の作業木に写して実行した。時間の試験は、旧コードでは 1 件に数分かかるため、
代表を 1 件 120 秒で打ち切って実行した: `['a+']` failed（CPU 74.7 秒）、`['k: t[']` failed（45.9 秒）、`['x.']` と `test_contains_secret_time_grows_linearly` は 120 秒で打ち切り、`test_long_access_log_line_is_masked_once_and_quickly` failed（11.8 秒）。`test_max_size_adversarial_diff_is_judged_quickly` は ff235d2 でも合格（2.2 秒。上限の 3 秒の内）
修正前に合格する試験は、誤マスクの防止（普通の文・コード・同梱の検査器の要約が変わらない）・伏せた出力の安定性・
旧コードでも伏せられていた形の確認で、変わらないことを確かめるためのもの。

### 既存の試験の変更

なし（既存の試験ファイルは 1 つも変えていない。期待値の変更・削除・skip の追加なし）。

### 確認した結果（2026-12-03、このブランチ）

- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 694 files already formatted /
  `uv run mypy`: Success: no issues found in 130 source files
- `uv run pytest tests -q -p no:cacheprovider -rs --ignore-glob='*_docker.py' -k "redact or secret or log or t06 or repair or model or report or digest"`:
  838 passed・8 xfailed・SKIP 0（4822 deselected）。xfailed 8 件は上の識別子の既知の制限（`strict=True`）
- Docker の試験（`tests/integration/test_codex_container_docker.py` と、マスク・検査器の取り込みに関係する
  `test_trivy_docker.py`・`test_semgrep_docker.py`・`test_bandit_docker.py`・`test_semgrep_skips_docker.py`・
  `test_wrapper_sinks_docker.py`・`test_codemap_docker.py`・`test_gitleaks_trivy_gaps_docker.py`）: 27 passed・8 skipped。
  SKIP の理由: trivy 1 件は脆弱性 DB のダウンロードの失敗（ネットワーク・回数制限）、bandit 7 件は検査器のイメージが未作成
  （`infra/scanners/bandit/build.sh`。この試験は環境依存のため safety ではなく、写像・不保存は `tests/contract/test_bandit_adapter.py` が保証する）。
  最後の修正（行の途中の YAML のブロック・`formatException`）の後に `test_codex_container_docker.py`・`test_wrapper_sinks_docker.py`・
  `test_gitleaks_trivy_gaps_docker.py` を再実行して 12 passed・SKIP 0。
  Docker の試験の全体は、同じ機械で別の作業が動いているため実行していない
- Docker を使わない試験の全体（`uv run pytest tests -q -p no:cacheprovider -rs --ignore-glob='*_docker.py'`）: 5658 passed・8 xfailed・SKIP 0
  （この実行の後に、時間の試験の断片を 2 種足した。その 2 件は上の `-k` の実行に含まれ合格）

## 再々レビュー（2026-12-03）の指摘への対応

- 再々レビュー: ADR-034 条件 4 の独立した再々レビュー（R3 の修正 8d15287 について。N1 high・N2 medium・N3〜N8 low・info）。
  修正の起点は 8d15287（`claude/al-118-rereview-fixes`、PR #69 の下書き）。DONE にはしない。
- 依存の追加: なし（標準ライブラリの `unicodedata`・`warnings`・`contextlib` を使う。Python 3.13、uvicorn 0.55.0、pytest 9.2.0。どれも既存）。
- 調査の命令は再々レビューの報告の「再現の命令」と同じ（`p0rrr/AL-118/` の `leaks.py`・`diffgate.py`・`dos.py`・`uvicorn_dos.py`・`gil.py`・
  `logprefix.py`・`logpaths.py`・`trunc.py`。作業用のディレクトリ）。差分の判定の数は、同じ 147 形式を `diff_contains_secret` で数える補助
  `al118c/gate147.py`（作業用のディレクトリ）。修正前の値は、8d15287 の作業木を `PYTHONPATH` で読み込んで同じ命令で測った。

### 変えたこと

| 指摘 | 深刻度 | 変更 |
|---|---|---|
| N1 | high | `redaction.py`: 差分の承認の保守的な判定 `diff_contains_secret`（`:1509`、行の判定 `_diff_lines_suspect` `:1478`）。`repairs.py:835`・`:854` で使う。`redact_text` に、名前と値の組・Terraform・heredoc・XML の本文・既定値・セッター・コマンドの引数（`docker login -p`・`mongo -p`・`htpasswd -b`・`set -x`）などの規則（`_structural_spans`・`_pair_spans` `:969`・`_call_spans` `:990`・`_fallback_spans` `:1007`・`_hcl_spans` `:1025`・`_pydantic_spans` `:1048`・`_heredoc_spans` `:529`・`_htpasswd_spans` `:832`） |
| N2 | medium | `_ATTR`（`:725`）・`_USER_FLAG`（`:694`）を線形に。時間の試験で見つけた既存の 2 乗 `_SPLIT_TOKEN`（`:167`）と `--user:` の値の終わりの探索（`_command_spans` `:800`）も線形に。`match` だけで使う規則（`_CONCAT` ほか）も連なりの途中から照合しない。`logging_redaction.py`: 8 KB（`_MAX_LOG_ARG` `:65`）を超える文字列の引数・本文を整形の前に切り詰めて伏せる（`_capped` `:148`、`redaction.redact_truncated` `:1224`） |
| N3 | low | `_LINE_PREFIX`（`:438`）: 行頭の規則（`.netrc`・`ENV`・properties・ブロック）はログの接頭辞（`…:` の並び）の後も行頭とみなす |
| N4 | low | `logging_redaction.py`: `Handler.handleError` を `_handle_error`（`:121`）に、`warnings.showwarning` を `_show_warning`（`:169`）に差し替え |
| N5 | low | `_redact_known`（`:1235`）: `truncate_text`（`:1211`）の印が末尾にある文字列も切り詰めとして扱い、切れ目で手がかりが落ちた値を伏せる（`_cut_tail_spans` `:1076`・`_mask_pem` `:77`・`_markup_spans` `:927`） |
| N6 | low | `_UNQUOTED_EXEMPT`（`:314`）を狭めた（呼び出し・添字の中身はコードの語だけ、`$` の参照は大文字だけか小文字だけ、記号だけの値は 2 文字まで） |
| N7 | low | `_normalize_name`（`:240`）: NFKD と結合文字の除去。`_SEP_FOLD`（`:254`）: Unicode の区切りを置き換えた写しにも規則を当てる（`_mask_named` `:1128`） |
| N8 | info | `redact_path`（`:1525`）: 区切りごとのマスクの後、全体に名前に付いた値・決まった書き方の規則を当てる |

既存の規則は緩めていない（`_UNQUOTED_EXEMPT` は狭めただけ。正規表現の書き換えは、所有的な量指定子・否定の後読みの追加で、一致する範囲は同じ）。

### 再々レビューの 147 形式（漏れた数）

| | 8d15287（修正前） | 修正後 |
|---|---|---|
| `redact_text` の出力に値が残る | 63 / 147 | 21 / 147 |
| 差分（`-` を付けた行）の判定をすり抜ける（修正前は `contains_secret`、修正後は `diff_contains_secret`） | 53 / 147 | 10 / 147 |
| 同（`+` を付けた行・空白を付けた前後の行） | 55 / 147 | 10 / 147 |
| `diffgate.py` の 6 つの完全な差分（`validate_patch` は受け付ける）のうち承認しないもの | 1 / 6 | 6 / 6 |
| R3 の 76 形式（`al118b/forms.py`）の `redact_text` の漏れ・差分のすり抜け | 2 / 76・2 / 76 | 2 / 76・2 / 76（識別子として残す既知の制限。変わらない） |

残る 21 形式と、差分の判定が拒否しない 10 形式は [既知の制限](../issues/AL-118.md#既知の制限)。試験で現在の振る舞いとして固定した
（`test_leaked_probe_forms_masked_or_pinned_known_limitation`・`test_diff_rule_limits_known_limitation`）。

### 時間（N2）

CPU 時間（`time.process_time`）。4 CPU の共用の機械で、他の作業が同時に動いている状態。

| 測定 | 8d15287（修正前） | 修正後 |
|---|---|---|
| `dos.py 200000 30`（組み立てた最悪の形 47 種、`contains_secret`） | 30 秒の打ち切り 5 種（`attr_run_eq`・`attr_dots_eq`・`user_flag_dot`・`user_flag_comma`・`user_flag_eq`）、`user_flag_long` 24.9 秒、`attr_many_tags` 2.0 秒 | 20 万文字で最大 0.273 秒（`exempt_parens`）。993,300 文字の `yaml_nested_blocks` は 0.461 秒 |
| `dos.py 19990 60 "" redact_text` | 最大 2.07 秒（`attr_run_eq`。再々レビューの報告の値） | 最大 0.031 秒 |
| `"gho_"` の後に空白（時間の試験で見つけた `_SPLIT_TOKEN`） | `contains_secret` 2 万文字 2.79 秒・4 万文字 11.35 秒、`redact_text` 19,990 文字 2.80 秒 | `contains_secret` 2 万文字 0.007 秒・20 万文字 0.078 秒 |
| `uvicorn_dos.py`（実際の `create_app` と uvicorn 0.55.0、約 16 KB の要求行、認証なし） | `attr` 1.296 秒・`attr_dots` 0.858 秒・`user_flag` 0.515 秒（その間の小さな要求も同じだけ待つ） | 3 種とも 0.003 秒以下、小さな要求 0.002 秒以下 |
| `gil.py`（上限の大きさの差分の判定の間の他のスレッドの止まり） | 12.90 秒（止まり 12.88 秒） | 0.02 秒（止まり 0.02 秒） |
| `tests/unit/test_redaction_timing.py`（全規則を列挙。正規表現 82 個・手続き 33 個の 20 万文字の入力、組み立てた最悪の形 62 種） | `_ATTR` 197.4 秒・`_USER_FLAG` 112.3 秒・`contains_secret`（`<x aaa…=>`）204.0 秒（代表を `-k` で実行） | 275 件すべて 2 秒未満。ファイル全体で 75 秒 |

修正後の正規表現の走査は、長さを 2,000 → 8,000 文字にしたときの時間の比で 2 乗のものが無いことも確かめた（`al118c/regex_ratio.py`。
修正前のコードの時点で 8 個が比 6 倍超: `_SPLIT_TOKEN`・`_SPLIT_TOKEN_TAIL`・`_EXT_COLON`・`_EXT_EQ`・`_D_PROSE`・`_D_BLOCK_KW`・`_D_PAIR_LINE`・
`_D_ENVNAME`。このうち `_SPLIT_TOKEN`・`_SPLIT_TOKEN_TAIL` は走査に使う規則で、実際に 2 乗だった。他は決まった位置の `match`・`fullmatch` だけで
使うが、試験の走査でも線形になるように直した）。

### ログ（N3・N4）と切り詰め（N5）

| 調査 | 8d15287（修正前） | 修正後 |
|---|---|---|
| `logprefix.py`（7 つのメッセージ × 基本・uvicorn の書式・traceback） | 6 つのメッセージで 3 つとも漏れ（`netrc_multiline` だけ漏れなし） | すべて漏れなし |
| `logpaths.py` の 1（`warnings.warn`）・2（`handleError`） | 漏れ・漏れ（`Arguments: ('/x?token=ghp_…',)`） | 漏れなし・漏れなし（`Arguments: [REDACTED:log_args]`） |
| `trunc.py`（切れ目の位置を変えて、値の全体が残る行。`zz` の埋め草と値がつながった行を除く） | 40 行 | 0 行 |

`logpaths.py` の 6（整形の後のレコードの `msg`・`args` は素のまま）・7（`Formatter.format` を直接呼ぶコードの `extra`）・9（`traceback.print_exc()`）は
修正前と同じ（logging の外の経路。既知の制限）。

### 回帰試験（新規。すべて `pytest.mark.safety`）

| ファイル | 件数 | 8d15287（修正前）での結果 |
|---|---|---|
| `tests/unit/test_redaction_rerereview.py` | 429 | 下と合わせて 468 件中 282 failed・186 passed |
| `tests/integration/test_redaction_rerereview_paths.py` | 39 | （上に含む） |
| `tests/unit/test_redaction_timing.py` | 275 | 代表を実行: `_ATTR`・`_USER_FLAG`・`test_quadratic_regressions_reported_by_the_review` が failed（上の表）、`test_every_procedure_has_fragments` も failed |

8d15287 での結果は、新しい試験ファイルを 8d15287 の作業木に写し、`PYTHONPATH` で修正前のコードを読み込んで実行した。修正前に合格する
186 件は、誤った拒否・誤マスクの防止（名前だけを含む普通のコードの差分・普通の文・コードの参照が変わらない）、伏せた出力の安定性、
既知の制限の固定（現在の振る舞いの確認）、修正前でも伏せられていた形の確認。

### 既存の試験の変更

なし（既存の試験ファイルは 1 つも変えていない。期待値の変更・削除・skip・xfail の追加なし）。修正の途中で既存の試験と食い違ったものと、その扱い:

- `tests/unit/test_redaction_forms.py::test_redact_path_keeps_plain_paths[blobs/<40 桁の 16 進>.bin]`: N8 で全体に `redact_text` を当てると
  高エントロピーの規則がパス全体を伏せて落ちた。全体には名前に付いた値と決まった書き方の規則だけを当てるようにした（試験は変えていない）。
- `tests/integration/test_redaction_rereview_paths.py::test_long_access_log_line_is_masked_once_and_quickly`: N2 の上限を整形済みの行に当てると、
  約 16 KB の要求行の後ろの状態コード `404` が落ちて失敗した。上限を文字列の引数ごとにした（試験は変えていない。`redact_text` の呼び出しは
  1 行に 1 回のまま。8 KB を超えた引数は `redact_truncated` で伏せてから整形する）。
- 承認を求めていた差分が拒否されるようになった既存の試験は無かった（下の全体の実行で確認）。

### 確認した結果（2026-12-03、このブランチ）

- `uv run ruff check .`: All checks passed（終了コード 0）/ `uv run ruff format --check .`: 697 files already formatted（0）/
  `uv run mypy`: Success: no issues found in 130 source files（0）
- `scripts/check-python.sh -q -rs -p no:cacheprovider tests/*/test_*redact*.py tests/unit/test_patch*.py tests/integration/*repair*.py
  tests/integration/test_publish_api.py tests/integration/test_log_redaction_paths.py tests/integration/test_t06_end_to_end.py
  tests/unit/test_container_timeout_kill.py tests/integration/test_codex_container_docker.py`: 2229 passed、`safety tests: no skips`（終了コード 0）
- Docker を使わない試験の全体（`uv run pytest tests -q -p no:cacheprovider -rs --ignore-glob='*_docker.py'`）: 6404 passed・SKIP 0（終了コード 0、12 分 6 秒）。
  その前の実行（6403 passed・1 failed）で、既存の試験 `tests/unit/test_regex_anchor_scan.py::test_no_match_or_search_with_dollar_anchored_pattern`
  が新しい規則 `_CALL_GETTER` の `$`（`match` で使う。末尾の改行の直前にも一致する）を見つけた。`\Z` に直し（`_D_SEPWORD` の `$` も同じく）、
  上の関門の実行と全体の実行をやり直した
- Docker の試験は `test_codex_container_docker.py` だけを上の関門の中で実行した（SKIP 0）。Docker の試験の全体は、同じ機械で別の作業が
  動いているため実行していない

## 既知の制限
[AL-118 の既知の制限](../issues/AL-118.md#既知の制限) を参照。
