# AL-085 Semgrep が黙って飛ばしたファイルを検査範囲の欠けとして記録する 記録

- 実施日: 2026-12-02 / 要件: FR05 FR06 NFR01 / テスト: T05 T06 / 依存: AL-039 AL-082
- 判断: 2026-12-02 利用者「推奨で進めて」（[AL-085](../issues/AL-085.md)）。既定の除外を外すかは [ADR-030](../adr/ADR-030-semgrep-default-ignores.md)
  で提案し、2026-12-02 に利用者の「すべて推奨で検証を進めて」により案 C を採用した。
- コミットは 2 つ。1 つ目（`06526af`）は安全な最小限（欠けの記録。Semgrep の引数は不変）、2 つ目は ADR-030 案 C の実装
  （既定の除外を外し、上限 1 MB を明示。§6）。§1〜§5 は 1 つ目の時点の記録で、案 C で変わった点は §6 にまとめた。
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
| `docs/adr/ADR-030-semgrep-default-ignores.md`・`docs/adr/README.md` | 既定の除外を外すかの提案（案 A〜D、推奨は案 C）。2 つ目のコミットで採用に更新 |
| 試験 | §3 |
| **2 つ目のコミット（ADR-030 案 C）** | |
| `packages/adapters/src/aegis_adapters/semgrep.py` | `_SEMGREP_ARGS` に `--x-ignore-semgrepignore-files` と `--max-target-bytes=1000000` を追加（対象パス `/input` の前）。欠けの分類で既定の除外の名前を使わない（1 MB 超は `too_large`、ほかは `other`）。`IMAGE_PIN.required_flags` に `--x-ignore-semgrepignore-files` |
| `config/scanners.lock.json` | semgrep の `required_flags` に `--x-ignore-semgrepignore-files`・`--max-target-bytes=1000000` を記録（イメージ・版・ダイジェストは不変） |
| `packages/adapters/src/aegis_adapters/coverage.py` | 既定の除外の名前は「無効にしたものの実測記録」とする注記のみ（値は不変） |
| 試験 | AL-085 の 1 つ目のコミットで追加した 3 ファイルの期待値を案 C に合わせて更新・追加（§6）。AL-085 以前からの試験は変えていない |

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
| `tests/contract/test_semgrep_skips.py`（1 つ目 37 件。案 C で 38 件。内容の変化は §6） | 固定の合成 JSON。`tests/x.py`・`vendor/y.py`・`sub/tests/n.py`・1,000,001 バイトの `.py` で partial と理由ごとの件数、`other`、対照（全て検査済み・`.pyi`・テンプレート・`Tests/`・ちょうど 1,000,000 バイト → success・注記なし）、検査対象の無いスナップショット、`paths.scanned` が無い・不正（6 形）、実測した 14 種それぞれ、除外の集合と上限の値、除外の下の大きなファイルは 1 回だけ数える、リンクは数えない、`errors` との併発、**引数が変わっていない**こと、分類・注記の補助、監査の再マスクで理由の語が消えないこと、Opengrep・Bandit の欠けの構造化と従来の注記・対照 | safety |
| `tests/integration/test_scan_worker_scanner_gaps.py`（1 つ目 5 件。案 C で 6 件） | scan worker に実物の `SemgrepScanner` と、固定イメージの振る舞いを写した決定的なランナーを渡す。`tests/x.py`・`vendor/y.py`・1,100,000 バイトの `.py` で run が partial・`scan_incomplete`、監査に `["semgrep:excluded_by_default:2", "semgrep:too_large:1"]`（パスなし）、レポート（JSON・Markdown）と `GET /runs/{id}` で見える／対照（欠けなし → completed・監査に項目なし・`not_scanned` 空）／success と称して欠けを返す検査器でも completed にしない／スナップショットの欠け（AL-081）と併発／修正の確認で verified にしない | safety |
| `tests/integration/test_semgrep_skips_docker.py`（1 つ目 4 件。案 C で 8 件） | 実 Semgrep（固定イメージ、取得しない）。アダプター単体で partial と `{"excluded_by_default": 4, "too_large": 1}`、対照（ちょうど 1,000,000 バイトを含む）で success、scan worker で partial と監査・レポート、対照で completed | なし（Docker・イメージが無ければ skip するため） |

この環境では Docker と固定イメージがあり、実 Semgrep の 4 件は skip せず実行・成功した。

### 結果（1 つ目のコミット）
- 関連の試験（`tests/contract`、`test_scan_worker*.py`、`test_reporting.py`、`test_verify_worker.py`、`test_semgrep_docker.py`、
  `test_wrapper_sinks_docker.py`、`tests/security/test_redteam_inputs_docker.py`）: 239 passed（実装直後、新規の 3 ファイルを除いて実行）。
  新規の 3 ファイル: 46 passed（Docker の 4 件を含む）。
- `scripts/check-python.sh -q -rs`: **3248 passed, 16 skipped**（511 秒）、`safety tests: no skips`。skip は全て環境依存で safety マーカーなし:
  Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得失敗 1 件（AL-081 の記録と同じ内訳）。
- `uv run ruff check .`・`uv run ruff format --check .`・`uv run mypy`: 問題なし。
- 既存の試験は変更していない。
- 2 つ目のコミットの結果は §6。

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

## 6. ADR-030 案 C の実装（2 つ目のコミット）

### フラグの確認（固定イメージ 1.187.0、`--pull never`）
- §2 の 34 種のディレクトリ名の実測で、`--x-ignore-semgrepignore-files` を付けると既定の除外の 14 種も `paths.scanned` に出た
  （終了コード 0。stderr に `--x-` の警告）。`--max-target-bytes=1000000` は既定と同じ境界（1,000,000 バイトは検査、1,000,001 は検査しない）。
- 製品のアダプター（新しい引数）で、14 種（`.git` を除く 13 種と `sub/tests/`）の下に置いた穴が全て指摘された（`test_real_semgrep_scans_formerly_ignored_dirs`）。

### 対象の `.semgrepignore` で検査を外せないこと
- スナップショット: 対象リポジトリにコミットした `.semgrepignore`（`app/`・`tests/`・`*.py`）と `app/.semgrepignore`（`*`）は
  書き出されず、`skipped` に `scanner_control_file` として残る（AL-039 以降の仕組み。設計上の除外で欠けには数えない）。その run は
  completed、`tests/x.py` の指摘が取り込まれた（`test_repo_semgrepignore_is_not_exported_and_cannot_hide_files`）。
- 多重防御: スナップショットに直接 `.semgrepignore`（`app/`・`*.py`）と `app/.semgrepignore`（`*`）を置いても、新しい引数では
  `app/main.py`・`tests/x.py` とも検査・指摘された（`test_target_semgrepignore_in_snapshot_cannot_hide_files`）。
  1 つ目のコミットの引数では、この配置で **`app/main.py` が `.semgrepignore` で隠され、`tests/x.py` が既定の除外で飛ばされた**
  （`excluded_by_default=1, other=1` の partial。欠けの記録が正しく働いた例）。

### 変更前後（実 Semgrep、合成リポジトリ）
アダプター単体（§2 と同じスナップショット: `app/main.py`・1.1 MB の `app/big.py`・既定の除外 8 か所に同じ穴）:

| 項目 | `72d2379`（AL-085 前） | `06526af`（欠けの記録） | 案 C |
|---|---|---|---|
| 状態 | success | partial | partial |
| `coverage_gaps` | （項目なし） | `excluded_by_default=8, too_large=1` | `too_large=1` |
| 指摘のあったファイル | `app/main.py` | `app/main.py` | `app/main.py` と 8 か所すべて（`.venv/` `build/` `dist/` `node_modules/x/` `sub/tests/` `test/` `tests/` `vendor/`） |
| `duration_ms`（ラッパー推定 + 本検査の 2 コンテナ） | 3,459 | 3,224 | 3,156 |
| 対照（`app/main.py`・`app/util.py`）の状態 | success | success | success |

製品の検査 run（`execute_run`、検査器は実 Semgrep だけ。`FILES` に `tests/x.py`・`vendor/y.py`・`build/g.py`・`sub/tests/n.py` を足す。
「+big」はさらに 1.1 MB の `app/big.py`）:

| 構成 | `72d2379` | `06526af` | 案 C |
|---|---|---|---|
| +4 か所 +big | completed・指摘 0・`not_scanned` 空 | partial（`excluded_by_default:4`、`too_large:1`）・指摘 0 | **partial**（`too_large:1` のみ）・**指摘 4** |
| +4 か所（big なし） | completed・指摘 0 | partial（`excluded_by_default:4`）・指摘 0 | **completed**・**指摘 4**・`not_scanned` 空 |
| 対照（`FILES` のみ） | completed | completed | completed |

案 C のレポートの行: `semgrep: 検査できなかったファイルがあります（大きすぎるため検査器が飛ばしたファイル 1 件）。その分は未検査です。`

### 検査時間
同じ 1 台の共有ホストでの壁時計の実測（他の作業と同時に動いており、ばらつきが大きい。目安）。

| 対象 | 旧引数 | 案 C |
|---|---|---|
| 上のスナップショット（9 ファイル）の Semgrep 本検査のみ、3 回 | 3.1・2.9・3.0 秒（検査 1 ファイル） | 3.1・3.2・3.1 秒（検査 9 ファイル） |
| `execute_run` +4 か所 +big、3 回 | 3.3・3.9・3.4 秒（`72d2379`） | 4.0・5.7・3.4 秒 |
| `execute_run` +4 か所、3 回 | 3.3・3.4・3.8 秒（`72d2379`） | 7.2・6.0・3.5 秒 |
| `execute_run` 対照、3 回 | 3.5・3.6・4.1 秒（`72d2379`） | 11.9・4.1・3.5 秒 |

検査するファイルの集合が変わらない対照でも 3.5〜11.9 秒ばらついたので、`execute_run` の差はホストの負荷によるものと見ている。
Semgrep 本検査だけを繰り返した 1 行目では、検査するファイルが 1 → 9 に増えても約 0.1〜0.2 秒の増加だった。

### 既存の試験の期待値への影響
- 既存の実 Semgrep のフィクスチャ 4 つで、旧引数と新引数の `paths.scanned` と指摘（ルール・パス・行）が**完全に一致**した:
  `fixtures/semgrep-cases`（22 ファイル・89 件）、`fixtures/synthetic-app`（2・2）、`fixtures/interfile-cases`（8・16）、
  `fixtures/codemap-cases`（27・13）。どれも `errors` 0。フィクスチャに既定の除外の名前のディレクトリは無い。
- AL-085 以前からの試験は変えていない。期待値が変わった既存の試験は無い。
- 変えたのは AL-085 の 1 つ目のコミットで追加した試験だけ（ADR-030 に予告したとおり）:
  - `test_semgrep_argv_is_unchanged` → `test_semgrep_argv_disables_default_ignores_with_explicit_size_limit`（2 つのフラグがあること）。
  - 契約試験の分類の期待値: `paths.scanned` に無い `tests/` 等は `excluded_by_default` ではなく `other`（既定の除外は無効にしたため）。
    既定の除外 14 種それぞれの試験は「それでも報告されなければ `other` の欠け」に、除外の下の 1 MB 超は `too_large` に。
  - scan worker の試験の決定的なランナーは渡された引数に従う（`--x-ignore-semgrepignore-files` で既定の除外を使わない・
    `--max-target-bytes` を読む）。期待値は `["semgrep:too_large:1"]`、`tests/`・`vendor/` だけなら completed（追加）。
  - 実 Semgrep の試験: 既定の除外の下の指摘が出て success／1 MB 超は partial（`too_large`）／対象の `.semgrepignore` で外せない
    （スナップショット直置き・リポジトリのコミットの 2 件）／scan run の partial・completed（追加）。

### 試験を先に書いた結果（`06526af` のコード）
新しい期待値で 27 件失敗・25 件成功（3 ファイル合計 52 件）。失敗の例: 実 Semgrep で `14 target files were not scanned by semgrep
(excluded_by_default=14)` の partial、直置きの `.semgrepignore` で `excluded_by_default=1, other=1`、scan run が partial
（期待は completed）、引数にフラグが無い。実装後は 52 件すべて成功。

### 結果（2 つ目のコミット）
- 関連の試験（`tests/contract`・`tests/unit`・`tests/security`・`test_semgrep_docker.py`・`test_wrapper_sinks_docker.py`・
  `test_scan_worker.py`・`test_verify_worker.py`・`test_opengrep_docker.py`）: 2601 passed, 8 skipped（Opengrep のイメージ未作成）。
- `scripts/check-python.sh -q -rs`: **3254 passed, 16 skipped**（548 秒）、`safety tests: no skips`。skip の内訳は 1 つ目と同じ（Bandit 7・Opengrep 8・Trivy 1。いずれも環境依存で safety マーカーなし）。新規・更新の 3 ファイル 52 件（実 Semgrep の 8 件を含む）は skip せず成功。
- `uv run ruff check .`・`uv run ruff format --check .`・`uv run mypy`: 問題なし。

## 7. 既知の制限
- 1 MB を超える検査対象のファイル（`.py`・`.pyi`・テンプレート）があるリポジトリは、検査 run が partial、修正の確認は verified にならない
  （`too_large` の欠け。ADR-030 Q3 の決定どおり上限は上げない。10 MB では時間切れで穴を見落とすことを §5 で実測）。
- `tests/`・`vendor/`・`node_modules/` 等の指摘もレポートに出る（ADR-030 Q2 の決定）。第三者のコード・試験のコードの指摘が増えうる。
  ルールの一部は `paths.exclude: tests/` を持つので、その分は増えない。
- `--x-ignore-semgrepignore-files` は Semgrep の非公開フラグ（`--x-`）。Semgrep の版を上げるときは、フラグが残っているか・既定の除外が
  無効になるかを実イメージの試験（`test_semgrep_skips_docker.py`）で確かめる。フラグが無くなれば引数エラー（終了コード 2・JSON なし）で
  error になり、合格にはならない。
- 理由の内訳は AEGIS 側の推定（1 MB 超は `too_large`、ほかは `other`）。件数の合計（欠けの有無）は突き合わせの結果。
- 検査すべきファイルは拡張子で決める（`.py`・`.pyi`・テンプレート 5 種）。`.pyw` など Semgrep が Python と見なさないファイルは
  Semgrep の範囲外として数えない（Bandit は `.pyw` を検査する）。
- 欠けたファイルのパスは監査・DB に残さない（検査器・理由・件数だけ）。
- 修正の確認（verify-run）の両側の run の監査には、`scanner_coverage_gaps` を残していない（AL-081 と同じ制限。状態は partial、判定は不合格）。
- 週のまとめ（`digest`）の「まだ分からないこと」は検査器の状態（partial）だけを数え、理由と件数は出さない（従来からの制限）。
- Gitleaks・Trivy の黙って飛ばす経路は §4 のとおり未修正（後続）。
- 検査時間の実測は共有ホストでの少数回で、ばらつきが大きい（上の表）。
