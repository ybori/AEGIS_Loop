# AL-085 Semgrep が黙って飛ばしたファイルを検査範囲の欠けとして記録する 記録

- 実施日: 2026-12-02 / 要件: FR05 FR06 NFR01 / テスト: T05 T06 / 依存: AL-039 AL-082
- 判断: 2026-12-02 利用者「推奨で進めて」（[AL-085](../issues/AL-085.md)）。既定の除外を外すかは [ADR-030](../adr/ADR-030-semgrep-default-ignores.md)
  （提案・人の決定待ち）。今回は安全な最小限（欠けの記録）だけを入れ、Semgrep の引数は変えていない。
- ブランチ: `claude/al-085-semgrep-skips`（基点 `72d2379`）。自動コミットは指示によるもの。push・PR 公開はしていない。
- 環境: Python 3.13、Docker、Semgrep 1.187.0（`semgrep/semgrep@sha256:0c8dfa7a…`、ローカルにあったものを `--pull never` で使用）、
  Gitleaks 8.30.1・Trivy 0.76.2（同じく固定イメージ）。依存の追加・更新は無い（`uv sync --frozen`）。

## 1. 変更の要約
| 対象 | 変更 |
|---|---|
| `packages/core/src/aegis_core/scanning.py` | `ScannerResult.coverage_gaps: tuple[tuple[str, int], ...] = ()` を追加（検査器が黙って飛ばしたファイルの理由ごとの件数。パスは持たない）。既定値は空なので既存の生成箇所は変わらない |
| `packages/adapters/src/aegis_adapters/coverage.py`（新規） | 共通の補助。スナップショットの検査すべきファイルの列挙（リンクは辿らない。Opengrep・Bandit にあった `_expected_files` を一本化）、未検査の抽出、理由の分類（`excluded_by_default`・`too_large`・`other`）、注記の固定書式。Semgrep の既定の除外の名前と上限（§2 の実測値）をここに置く |
| `packages/adapters/src/aegis_adapters/semgrep.py` | 検査すべきファイル（`.py`・`.pyi`・テンプレート `.html` `.htm` `.jinja` `.jinja2` `.j2`）と `paths.scanned` を突き合わせる。欠けがあれば partial、注記 `N target files were not scanned by semgrep (excluded_by_default=a, too_large=b, other=c)`、`coverage_gaps` に件数。`paths.scanned` が無い・不正なら全件 `other` と注記 `semgrep output did not list scanned files`。**引数（`_SEMGREP_ARGS`）は変えていない** |
| `packages/adapters/src/aegis_adapters/opengrep.py` | 突き合わせを共通の補助に置き換え、`coverage_gaps` も返す（上限 1 MB 超は `too_large`、ほかは `other`）。注記の文言・状態の判定は従来どおり |
| `packages/adapters/src/aegis_adapters/bandit.py` | 同上（既定の除外は `-x` で無効、上限なし。欠けはすべて `other`）。注記の文言・状態の判定は従来どおり |
| `apps/api/src/aegis_api/scan_worker.py` | 終端の遷移の監査 `run.transition` に `scanner_coverage_gaps`（`"検査器:理由:件数"` の列。パスは残さない）を追加。欠けの無い run の監査は従来どおり。多重防御として、`coverage_gaps` のある結果は検査器が success と言っても run を completed にしない（`scan_incomplete`） |
| `apps/api/src/aegis_api/verify_worker.py` | 修正の確認の片側の検査も、`coverage_gaps` があれば完全な検査とみなさない（verified にしない。Semgrep は partial を返すので通常はこの経路の前に partial になる） |
| `apps/api/src/aegis_api/reporting.py` | レポートの「まだ分からないこと・未検査」に、検査器ごとの欠けの行（理由と件数）を加える。例 `semgrep: 検査できなかったファイルがあります（検査器の既定の除外（tests/・vendor/・build/ 等）に当たるファイル 4 件、大きすぎるため検査器が飛ばしたファイル 1 件）。その分は未検査です。` |
| `docs/adr/ADR-030-semgrep-default-ignores.md`・`docs/adr/README.md` | 既定の除外を外すかの提案（案 A〜D、推奨は案 C） |
| 試験 | §3 |

### 理由の語について
最初は `excluded_by_default_ignore` としたが、監査のメタデータは保存時に再マスクされ、`semgrep:excluded_by_default_ignore:2` が
高エントロピーの文字列として `semgrep:[REDACTED:high_entropy]:2` に置き換わった（scan worker の試験で検出）。`excluded_by_default` に
短くし、全ての検査器名と理由の組が再マスクで変わらないことを試験で固定した（`test_gap_items_survive_audit_redaction`）。ADR-023 と同じ種類の問題。

### 理由の判定
Semgrep は飛ばした理由を JSON に出さない（`--verbose` は `--quiet` と併用できない）。AEGIS 側で、ファイルのパスのディレクトリ部分に既定の除外の
名前があれば `excluded_by_default`、そうでなく 1,000,000 バイトを超えれば `too_large`、どちらでもなければ `other` と推定する。
件数の合計（＝欠けの有無）は推定ではなく突き合わせの結果である。

## 2. 実測（固定イメージ・合成ファイルのみ）

### Semgrep 1.187.0 の既定の除外と上限（`scratchpad` の使い捨てスクリプト。リポジトリには入れていない）
34 種類のディレクトリ名を、最上位と `a/` の下の 2 か所に置き、`.py` 1 つずつで検査した（AEGIS と同じ引数）。

| 検査されなかった（既定の除外） | `.env` `.git` `.hg` `.npm` `.svn` `.tox` `.venv` `.yarn` `build` `dist` `node_modules` `test` `tests` `vendor`（どの深さでも） |
|---|---|
| 検査された | `Tests` `TESTS` `testing` `spec` `fixtures` `venv` `env` `site-packages` `lib` `bin` `out` `target` `third_party` `_cypress` `__pycache__` `.semgrep` `.semgrep_logs` `.github` `.cache` `.hidden`、`test_x.py`・`tests.py`・`x.min.py`・`.dot.py` |
| 大きさ | 1,000,000 バイトちょうどは検査、1,000,001 バイトは検査されない |
| 拡張子 | `.py`・`.pyi`・`.html`・`.j2` は `paths.scanned` に出る。`.pyw`・`.txt`・`.js`・拡張子なしは出ない（ルールの対象外） |
| `--x-ignore-semgrepignore-files` | 1.187.0 で動く（既定の除外が無効になり、上の 14 種も検査された。`--x-` の警告を stderr に出す） |
| `--max-target-bytes=10000000` | 1.1 MB の `.py` も検査された |

### アダプター単体（`SemgrepScanner(DockerRunner())`、`export_snapshot` で書き出した合成リポジトリ）
`app/main.py`・`app/big.py`（1,100,000 バイト）と、`tests/` `test/` `vendor/` `build/` `dist/` `node_modules/x/` `.venv/` `sub/tests/` の下の
`m.py` に同じ穴（`subprocess.run(cmd, shell=True)`）を置いた。

| 項目 | 変更前（`72d2379`） | 変更後 |
|---|---|---|
| 状態 | **success** | **partial** |
| `coverage_gaps` | （項目なし） | `(('excluded_by_default', 8), ('too_large', 1))` |
| 注記 | `wrapper pre-pass skipped 1 files` | `9 target files were not scanned by semgrep (excluded_by_default=8, too_large=1)`、`wrapper pre-pass skipped 1 files` |
| 指摘 | `app/main.py` だけ | `app/main.py` だけ（検査範囲は変えていない） |
| 対照（`app/main.py`・`app/util.py` だけ） | success、注記なし | success、注記なし、`coverage_gaps` 空 |

### 製品の検査 run（`execute_run`、検査器は実 Semgrep だけ。`tests.integration.test_scan_worker._setup` の API）
`FILES`（`app/tasks.py`・`app/util.py`）に、`tests/x.py`・`vendor/y.py`・`build/g.py`・`sub/tests/n.py`・`app/big.py`（1,100,000 バイト）を足してコミット。
変更前は `72d2379` のソースを `git archive` で取り出して `PYTHONPATH` で優先させ、同じスクリプトで実行した。

| 項目 | 変更前 | 変更後 |
|---|---|---|
| run | **completed**（error_code なし） | **partial**（`scan_incomplete`） |
| 終端の監査 | `scanner_coverage_gaps` なし | `["semgrep:excluded_by_default:4", "semgrep:too_large:1"]` |
| レポートの `not_scanned` | `[]` | `["semgrep: 一部のみ（partial）", "semgrep: 検査できなかったファイルがあります（検査器の既定の除外（tests/・vendor/・build/ 等）に当たるファイル 4 件、大きすぎるため検査器が飛ばしたファイル 1 件）。その分は未検査です。"]` |
| 対照（`FILES` だけ）: run | completed | completed |
| 対照: `not_scanned` | `[]` | `[]` |

### 試験を先に書いた結果（変更前のコード）
- `tests/contract/test_semgrep_skips.py`: `aegis_adapters.coverage` が無く収集で失敗。
- `tests/integration/test_scan_worker_scanner_gaps.py`・`tests/integration/test_semgrep_skips_docker.py`: 6 件失敗・3 件成功。
  失敗の例: 実 Semgrep の scan run が `('completed', None)`、アダプターの注記が `('wrapper pre-pass skipped 1 files',)` だけ（success）。
  成功した 3 件は対照 2 件と、修正の確認の試験 1 件（変更前は `replace(…, coverage_gaps=…)` が例外になり、検査器の例外として不合格に
  なるため。変更後は欠けの判定で不合格になる）。
- 変更後はすべて成功（§3）。

## 3. 試験
| 試験 | 内容 | マーカー |
|---|---|---|
| `tests/contract/test_semgrep_skips.py`（37 件） | 固定の合成 JSON。`tests/x.py`・`vendor/y.py`・`sub/tests/n.py`・1,000,001 バイトの `.py` で partial と理由ごとの件数、`other`、対照（全て検査済み・`.pyi`・テンプレート・`Tests/`・ちょうど 1,000,000 バイト → success・注記なし）、検査対象の無いスナップショット、`paths.scanned` が無い・不正（6 形）、実測した 14 種それぞれ、除外の集合と上限の値、除外の下の大きなファイルは 1 回だけ数える、リンクは数えない、`errors` との併発、**引数が変わっていない**こと、分類・注記の補助、監査の再マスクで理由の語が消えないこと、Opengrep・Bandit の欠けの構造化と従来の注記・対照 | safety |
| `tests/integration/test_scan_worker_scanner_gaps.py`（5 件） | scan worker に実物の `SemgrepScanner` と、固定イメージの振る舞いを写した決定的なランナーを渡す。`tests/x.py`・`vendor/y.py`・1,100,000 バイトの `.py` で run が partial・`scan_incomplete`、監査に `["semgrep:excluded_by_default:2", "semgrep:too_large:1"]`（パスなし）、レポート（JSON・Markdown）と `GET /runs/{id}` で見える／対照（欠けなし → completed・監査に項目なし・`not_scanned` 空）／success と称して欠けを返す検査器でも completed にしない／スナップショットの欠け（AL-081）と併発／修正の確認で verified にしない | safety |
| `tests/integration/test_semgrep_skips_docker.py`（4 件） | 実 Semgrep（固定イメージ、取得しない）。アダプター単体で partial と `{"excluded_by_default": 4, "too_large": 1}`、対照（ちょうど 1,000,000 バイトを含む）で success、scan worker で partial と監査・レポート、対照で completed | なし（Docker・イメージが無ければ skip するため） |

この環境では Docker と固定イメージがあり、実 Semgrep の 4 件は skip せず実行・成功した。

### 結果
- 関連の試験（`tests/contract`、`test_scan_worker*.py`、`test_reporting.py`、`test_verify_worker.py`、`test_semgrep_docker.py`、
  `test_wrapper_sinks_docker.py`、`tests/security/test_redteam_inputs_docker.py`）: 239 passed（実装直後、新規の 3 ファイルを除いて実行）。
  新規の 3 ファイル: 46 passed（Docker の 4 件を含む）。
- `scripts/check-python.sh -q -rs`: **3248 passed, 16 skipped**（511 秒）、`safety tests: no skips`。skip は全て環境依存で safety マーカーなし:
  Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得失敗 1 件（AL-081 の記録と同じ内訳）。
- `uv run ruff check .`・`uv run ruff format --check .`・`uv run mypy`: 問題なし。
- 既存の試験は変更していない。

### 再現手順
```
uv sync --frozen
uv run pytest -q tests/contract/test_semgrep_skips.py tests/integration/test_scan_worker_scanner_gaps.py
uv run pytest -q tests/integration/test_semgrep_skips_docker.py   # Docker と固定イメージが必要（取得しない）
scripts/check-python.sh -q -rs
```

## 4. 他の検査器の確認（Gitleaks・Trivy・Bandit）
| 検査器 | 確認（固定イメージで実測。合成の秘密値・合成の依存ファイルのみ） | 結論 |
|---|---|---|
| Bandit 1.9.4 | 既に `-x /aegis-no-exclude` で既定の除外を無効化し、`metrics` とスナップショットの `.py`・`.pyw` を突き合わせて partial にしている。大きさの上限は無い。イメージがローカルに無いため今回は実行していない（コードと既存の契約試験で確認） | 欠けを `coverage_gaps`（`other`）として返すようにした（注記・判定は従来どおり）。追加の修正なし |
| Opengrep 2.1.0 | 既に `--x-ignore-semgrepignore-files` と突き合わせで partial。上限 1 MB | 同上。1 MB 超は `too_large` として数える |
| Gitleaks 8.30.1 | `tests/`・`vendor/`・`build/`・`.venv/`・1.2 MB・12 MB・NUL を含むファイルの秘密値は検出した（大きさの上限は無い）。**検出しなかったもの**: `node_modules/x/n.js`・`bower_components/b.js`・`package-lock.json`・`go.sum`・`app/jquery-3.1.min.js`・`app/pic.png`・`app/doc.pdf`。固定設定 `[extend] useDefault = true` が既定の許可リスト（パスの除外）も引き継ぐため。状態は success、注記なし | **後続（未修正）**。Gitleaks は検査したファイルの一覧を出さないため `paths.scanned` 型の突き合わせができない。直すには (a) 既定の許可リストを含まない固定設定を作る（ルールの全文を固定する必要がある）か、(b) 既定の許可リストのパス正規表現を写して欠けとして数える。どちらも単純な修正ではないので別 Issue を推奨 |
| Trivy 0.76.2 | 脆弱性 DB がこの環境に無いため、`--scanners license --list-all-pkgs`（DB 不要）で「どの依存ファイルを解析したか」を見た。`tests/`・`vendor/`・`build/`・`node_modules/`・`.venv/` 下の `requirements.txt` と 2.4 MB の `requirements.txt` は解析された（既定の除外・上限は見当たらない）。**解析されなかったもの**: `requirements-dev.txt`・`dev-requirements.txt`・`requirements/base.txt`（Trivy が認識する名前ではない）、壊れた `poetry.lock`・`Pipfile.lock`（エラーにならず終了コード 0） | **後続（未修正）**。認識しない名前は Trivy の対象範囲の問題で、壊れたロックファイルは「黙って飛ばす」経路。Trivy の JSON の `Results` と、スナップショットの既知の依存ファイル名を突き合わせる方法が考えられるが、脆弱性モードで結果の無い対象が `Results` に出るかを DB ありで実測してからにする。別 Issue を推奨 |

## 5. ADR-030 のための計測
合成の `app/main.py`・`tests/t.py`（同じ穴）と、先頭に同じ穴を置いた 10,000,002 バイトの `app/big.py`（小さな関数の繰り返し）。
AEGIS と同じ隔離条件（`--memory 2g --cpus 2`）で、引数だけを変えた（使い捨てのスクリプト。時間はこの環境の 1 回の実測で、目安）。

| 引数 | 時間 | `paths.scanned` | 指摘 | `errors` |
|---|---|---|---|---|
| 現状（案 A） | 3.5 秒 | `app/main.py` | `app/main.py` | 0 |
| `--x-ignore-semgrepignore-files --max-target-bytes=1000000`（案 C） | 3.2 秒 | `app/main.py`・`tests/t.py` | `app/main.py`・`tests/t.py` | 0 |
| `--x-ignore-semgrepignore-files --max-target-bytes=10485760`（案 B） | 10.6 秒 | 3 ファイルとも | `app/main.py`・`tests/t.py`（**`app/big.py` の穴は出ない**） | 3（`Timeout when running rules.aegis.python.… on /input/app/big.py` が 3 ルール） |

案 B では 10 MB の `.py` は「検査した」一覧に載るが、ルールの時間切れで穴を見落とし、`errors` で partial になる。上限を上げても
大きなファイルの検査は完全にはならず、時間だけが増えた。案 C の推奨の根拠の一つ（ADR-030）。

## 6. 既知の制限
- **`tests/`・`vendor/`・`build/` 等を含むリポジトリは、検査 run が常に partial、修正の確認は verified にならない**（Semgrep が既定で検査しないため）。
  これは正直な表示で、検査範囲を広げるかは ADR-030 の決定待ち（推奨は案 C）。
- 理由（`excluded_by_default`・`too_large`・`other`）は AEGIS 側の推定（§1）。Semgrep の版を上げて既定の除外が変われば、
  件数の合計は正しいまま理由の内訳がずれうる（`other` に寄る）。版を上げるときは §2 の実測をやり直す。
- 検査すべきファイルは拡張子で決める（`.py`・`.pyi`・テンプレート 5 種）。`.pyw` など Semgrep が Python と見なさないファイルは
  Semgrep の範囲外として数えない（Bandit は `.pyw` を検査する）。
- 欠けたファイルのパスは監査・DB に残さない（検査器・理由・件数だけ）。どのファイルかは対象の `tests/` 等を見れば分かる。
- 修正の確認（verify-run）の両側の run の監査には、`scanner_coverage_gaps` を残していない（AL-081 と同じ制限。状態は partial、判定は不合格）。
- 週のまとめ（`digest`）の「まだ分からないこと」は検査器の状態（partial）だけを数え、理由と件数は出さない（従来からの制限）。
- Gitleaks・Trivy の黙って飛ばす経路は §4 のとおり未修正（後続）。
