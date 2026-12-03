# AL-121 検査器の欠けの残り（設定ファイル名の除外・空の出力・ロックファイルのない依存） 記録

対象の指摘: AL-101 の AI レビュー G6-F1・G6-F2・G6-F3（medium）、G6-F6・G6-F9・G7-F7（low）。
要件: FR04 FR05 FR06 NFR12 / テスト: T05 T06 T16。

固定イメージ（`config/scanners.lock.json` のとおり。取得しない `--pull never`）:

| 検査器 | 版 | イメージ |
|---|---|---|
| Gitleaks | 8.30.1 | `zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` |
| Trivy | 0.76.2 | `ghcr.io/aquasecurity/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb` |
| Semgrep | 1.187.0 | `semgrep/semgrep@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062` |

依存の追加なし（使ったのは Python 標準の `tomllib`・`configparser`）。ライセンスの変更なし。

## 1. 変更の要約

| 指摘 | 以前 | 以後 |
|---|---|---|
| G6-F1 | `deploy/trivy.yaml` 等の制御ファイルの名前のファイルは、どの階層でも書き出されず、欠けにもならない。run は completed | 書き出さない（変えない）。Gitleaks が `withheld_control_file` の欠けに数え、run は partial・未検査に出る |
| G7-F7 | `.gitleaksignore `（末尾の空白）等、正規化の後の名前だけが制御ファイルの名前のものも同じ | 同上 |
| G6-F2 | Gitleaks の標準出力が空・空白・`null` で rc 0 なら success。読んだ量は見ない | 配列でなければ `parse_error`。「`scanned ~N bytes`」の記録が無ければ `no_scan_stats`、N が下限未満なら `incomplete_read` |
| G6-F3 | ロックファイルの無い `pyproject.toml`・`package.json` 等は欠けにならない | `no_lockfile` の欠け |
| G6-F6 | Semgrep の終了コードは、JSON が読めれば無視 | 0・1 以外は `nonzero_exit:<rc>` の error |
| G6-F9 | 中身の無い DB でも metadata が新しければ success | 運用の構成では `db/trivy.db` が 1 MiB 未満・無ければ partial（注記） |

変更したファイル: `apps/api/src/aegis_api/{snapshot,scan_worker,verify_worker,reporting}.py`、
`packages/adapters/src/aegis_adapters/{base,coverage,gitleaks,gitleaks_skips,semgrep,trivy}.py`。

## 2. G6-F1・G7-F7: 制御ファイルの名前のファイル

### 2.1 各検査器が対象側の設定を探す場所（固定イメージの調査）

| 検査器 | 作業ディレクトリ（`docker image inspect`） | 対象（`/input`）から読む設定 |
|---|---|---|
| Gitleaks | `/` | 最上位の `.gitleaksignore`（`--gitleaks-ignore-path` に依らない。AL-092 で実測）。`.gitleaks.toml` は環境変数の固定設定が優先 |
| Trivy | `/` | `trivy.yaml`・`.trivyignore` は作業ディレクトリから探すので、`/input` の中のものは読まない |
| Semgrep | `/src` | `.semgrepignore` をどの階層でも読む（`--x-ignore-semgrepignore-files` で止めている。ADR-030） |

### 2.2 判断

下の階層のものを書き出して検査させる案は採らない。スナップショットは全検査器（Opengrep・Bandit を含む）と試験の実行で共有し、
版が変われば設定の探し方も変わりうる。既存の固定試験（`test_redteam_inputs.py`・`test_snapshot_collisions.py`・
`test_snapshot_nonutf8.py`・`test_semgrep_skips_docker.py`）もどの階層でも書き出さないことを求める。書き出さない多重防御を保ち、
その中身を秘密情報の検査器が見ていないことを欠けとして示す。

欠けはスナップショットの欠け（`coverage_gaps`）ではなく、Gitleaks の欠けにした。理由: 中身を見ていないのは秘密情報の検査であり
（Semgrep・Trivy の検査対象の名前ではない）、`scanner_control_file` を設計上の除外に保つ既存の固定試験
（`test_snapshot.py::test_coverage_gaps_exclude_only_by_design_skips`、Semgrep だけの run が completed になる
`test_semgrep_skips_docker.py::test_repo_semgrepignore_is_not_exported_and_cannot_hide_files`）と両立する。製品の検査
（`scanners_for_profile`）と修正の確認（`routes/repairs.py`）はどちらも Gitleaks を含む。

### 2.3 確認（Docker なし）

`deploy/trivy.yaml`・`.gitleaks.toml`・`config/.gitleaksignore `・`app/.semgrepignore` に合成の秘密値を置いたリポジトリ:
以前は completed・`scanner_coverage_gaps` なし（G6 の probe2、G7 の `snap_ctl.py`）。以後は partial・`scan_incomplete`・
`["gitleaks:withheld_control_file:4"]`、レポートの未検査に「検査器の設定・除外ファイルの名前のため、検査に渡さなかったファイル … 4 件」。
修正の確認では元・候補の両方の検査器に `("deploy/trivy.yaml",)` が渡り、verified にならない。

## 3. G6-F2: Gitleaks の検査の証拠

### 3.1 実測（固定イメージ、`GitleaksDockerRunner` と固定引数、2026-12-03）

| 入力（マウント元） | rc | 標準出力 | 標準エラーの記録（色のエスケープを除く） |
|---|---|---|---|
| 6 バイトの `app/a.py` だけ | 0 | `[]` | `INF scanned ~6 bytes (6 bytes) in 4.57ms` |
| 空のディレクトリ | 0 | `[]` | `INF scanned ~0 bytes (0) in 2.46ms` |
| 0700 のディレクトリ（uid 65534 から読めない） | 0 | `[]` | `WRN skipping directory error="permission denied" path=/input`、`INF scanned ~0 bytes (0)` |
| 存在しないパス（docker が空のディレクトリを作る） | 0 | `[]` | `INF scanned ~0 bytes (0)` |

G6-F2 の筋書き（マウントを読めない）は、実際に rc 0・`[]` で起こる。以前のアダプターは success・指摘 0 にしていた。

読んだバイト数の内訳（`app/a.py` 11（CRLF）・`app/nonl.txt` 3・`app/long.txt` 400,000・`app/u16.txt` 62（UTF-16）・
`app/b.bin` 12（zip の先頭）・`app/c.zip` 3・空のファイル・`sub/.gitleaks.toml` 2）:

| 最上位に置いたもの | 記録 |
|---|---|
| なし | 400,078 = 11 + 3 + 2 + 400,000 + 62 |
| `.gitleaks.toml`（6） | 400,084 |
| `.gitleaksignore`（6）と別名のファイル（6） | 400,090 |

圧縮ファイル（名前）と binary（先頭）のファイルは数えられず、それ以外はファイルの大きさがそのまま足される。
`expected_scanned_bytes` はこれを下限として写す（理由の無いファイルと、読み込みはする `long_line`・`wide_encoding`。圧縮ファイル・
binary・最上位の制御ファイルは数えない）。記録は `記録 >= 下限` で照合する（binary を途中まで読むと記録の方が多くなりうるため）。

### 3.2 記録の読み方

色のエスケープを除いた行全体が `<時刻> INF scanned ~<整数> bytes (<表示>) in <時間>` に一致するものを数え、ちょうど 1 行のときだけ
使う。対象由来の値（パス）は WRN 等の行の引用符付きの項目に出るので数えない。

### 3.3 旧設定でも働くこと

AL-092 より前の固定設定（既定の許可リストのパス）で実 Gitleaks を動かすと、許可リストのパスのファイルは読まれず、記録が下限に届かない。
今のアダプターに通すと `incomplete_read` の error になる（`test_gitleaks_trivy_gaps_docker.py::test_real_gitleaks_scans_formerly_allowlisted_paths`）。
設定による黙った飛ばしも、読んだ量の照合で検出できる。

## 4. G6-F3: ロックファイルの無い依存の定義

実測（固定イメージ、`tests/trivy_fake_db.py` の中身の無い DB、`DockerTrivyRunner`）。依存を定義した次のファイルを、それぞれ別の
ディレクトリに 1 つずつ置いた: `pyproject.toml`（PEP 621）・`pyproject.toml`（Poetry）・`setup.py`・`setup.cfg`・`Pipfile`・
`package.json`・`Cargo.toml`・`Gemfile`・`composer.json`・`requirements.in`・`pom.xml`・`build.gradle`。
rc 0、Results の Target は `java/pom.xml` だけ。他はどれも読まれなかった。

判定（`trivy._manifest_gaps`）: 名前が上の 9 種（`pom.xml` は Trivy が読むので除く。`build.gradle` は対象外）で、中身が依存を定義していて、
同じディレクトリに同じ生態系のロックファイル（`_dependency_files` が数えるもの）が無ければ `no_lockfile`。依存の定義の判定は構文解析
だけ（実行しない）で、解析できないものは定義しているとみなす。`node_modules` の中の `package.json`・`vendor` の中の `composer.json` は
数えない（ロックファイルと同じ扱い）。

再レビュー（2026-12-03）R4-N2 で、ロックファイルの**名前**だけでなく中の依存の名前で照合するように改めた（§9）。

## 5. G6-F6: Semgrep の終了コード

Semgrep の文書の定義: 0 = 正常（`--error` なしでは指摘があっても 0）、1 = `--error` 指定時の指摘あり、2 以上 = 失敗等。
実測（固定イメージ、固定引数）: 指摘 1 件・構文エラー 1 件（`errors[]` に 1 件）のスナップショットで rc 0。
既存の契約試験の差し替えランナーは指摘ありを rc 1 として返すので、0・1 を正常とした。JSON が読めないときは従来どおり
`unparseable_output`（終了コードの検査はその後）。

## 6. G6-F9: 脆弱性 DB の本体

metadata.json には件数等の中身の手がかりが無い。`db/trivy.db` の大きさで、空・切り詰めた DB を退ける。空の bbolt ファイルは
16,384 バイト（`tests/trivy_fake_db.py`。実 Trivy が開ける）。下限 `TRIVY_DB_MIN_BYTES` = 1 MiB は控えめな値で、**実際の DB の大きさは
実測していない**（この環境ではプロキシ越しに DB を取得できない。AL-092 §3.3 と同じ）。DB を初めて取得したときに大きさを実測し、下限を
見直す。既定の `min_db_bytes=0` は判定しない（既存の契約試験・Docker の試験は metadata だけ・空の DB で success を求める）。運用の構成
`scanners_for_profile` だけが下限を渡す。

## 7. 試験

新しい試験（safety。Docker なし）:
- `tests/contract/test_al121_scanner_gaps.py`（84 件。記録の書式は 3.1 の実測の文字列そのまま）
- `tests/integration/test_al121_withheld_control_files.py`（7 件。スナップショット・scan worker・verify worker）

新しい試験（Docker。固定イメージと空の DB だけを使いネットワークに出ない。safety（PR #60 の e6a0a29 で
`pytestmark = pytest.mark.safety` を付けた。固定イメージが無いときの skip は safety の SKIP として関門で不合格）:
- `tests/integration/test_al121_gaps_docker.py`（当初 3 件。実 Gitleaks の読めないマウント・記録と下限、実 Trivy の定義だけ。
  再レビュー対応で 5 件を足した（§9））

先に書いた試験は変更前のコード（`git stash` で `apps`・`packages` を戻した状態）では収集の段階で失敗した（`scanned_bytes`・
`TRIVY_DB_MIN_BYTES`・`SCANNER_CONTROL_FILE` が無い）。振る舞いの失敗は G6 の probe1・probe2、G7 の `snap_ctl.py` が示している。

既存の試験の変更は `docs/issues/AL-121.md` の「既存の試験の変更」のとおり（どれも厳しくする向き）。

### 結果（2026-12-03、この worktree）

- `uv run ruff check .`: All checks passed
- `uv run ruff format --check .`: 623 files already formatted
- `uv run mypy`: Success: no issues found in 126 source files
- 新しい試験 2 ファイル（Docker なし）: 91 passed
- Docker の試験（`test_al121_gaps_docker.py`・`test_al099_gaps_docker.py`・`test_gitleaks_trivy_gaps_docker.py`・`test_gitleaks_docker.py`・
  `tests/security/test_redteam_inputs_docker.py`）: 31 passed（skip 0）
- Semgrep の Docker の試験（`test_semgrep_skips_docker.py`・`test_semgrep_docker.py`）: 14 passed（skip 0）
- 変更したモジュールを読み込む試験（Docker 以外、77 ファイル。新しい試験を含む）: 2218 passed（skip 0）

### 再現手順

```
uv run pytest -q tests/contract/test_al121_scanner_gaps.py tests/integration/test_al121_withheld_control_files.py
uv run pytest -q -rs tests/integration/test_al121_gaps_docker.py tests/integration/test_al099_gaps_docker.py \
  tests/integration/test_gitleaks_trivy_gaps_docker.py
```

## 8. 既知の制限

`docs/issues/AL-121.md` の「既知の制限」のとおり。要点: 書き出さなかった制御ファイルの中身は今も検査しない（欠けとして示すだけ）。
読んだ量の照合は合計だけ。`no_lockfile` は同じディレクトリだけで照合する（workspace のメンバーは数えすぎる）。DB の下限は実測していない。
依存の照合は名前と形の静的な判定で、Trivy が実際に照合したパッケージの一覧とは突き合わせていない（§9.4・AL-121.md）。
conda の環境・推移的な依存・他の生態系の扱いは §10 と AL-121.md の「再々レビューの対応の制限」。

## 9. 再レビュー（2026-12-03、R4）の指摘への対応

対象: ADR-034 条件 4 の独立した再レビュー（R4。AI のレビュー用エージェント、人間のレビューではない。報告はリポジトリの外）の R4-N2（medium）・
R4-N5（info）・R4-N6（info）。ブランチ `claude/al-121-rereview-fixes`
（基点 `8bf62f8`）。依存の追加なし（Python 標準の `ast`・`tomllib`・`json`・`configparser`・`re` だけ）。ライセンスの変更なし。

### 9.1 R4-N2: 照合されない依存が欠けにならない（以前の挙動）

`8bf62f8` のアダプター（`trivy.py` の `_manifest_gaps`）は、同じディレクトリに同じ生態系のロックファイルの**名前**があれば
定義を照合済みとし、`requirements.txt` は Results に出れば中身を見なかった。次はどれも success・欠けなし（run は completed・
「未検査」は空）だった（下の 9.5 の「変更前」）:

- (a) `requirements.txt` に `django>=4.2` と `gunicorn==21.2.0`。実 Trivy は `gunicorn==21.2.0` だけを照合する（9.2）。
- (b) 依存（`django`）を定義した `pyproject.toml` の隣に、`pytest==8.0` だけの `requirements.txt`。実 Trivy は `pytest` だけ。
- 同じ種類: 中身が別物のロックファイル（`poetry.lock`・`package-lock.json` 等。8bf62f8 の固定試験の入力 `x==1` を含む）、
  `setup(**json.load(...))` のように依存の語の無い setup.py、ロックファイルにあっても Trivy が照合しない開発用等の依存（9.3）。

### 9.2 実測: requirements.txt のどの行を Trivy が照合するか

固定イメージ（Trivy 0.76.2、`--pull never`・`--network none`）・`tests/trivy_fake_db.py` の中身の無い DB で、固定の引数に
`--list-all-pkgs` だけを足して（`test_al099_gaps_docker._trivy_packages`）、各形を別のディレクトリの `requirements.txt` に
照合される行（`gunicorn==21.2.0`）と一緒に置いた（2026-12-03）。

| 照合した（Packages に出た） | 照合しなかった |
|---|---|
| `django==4.2.0`・`django==4.2`・`django == 4.2.0`・`django  ==  4.2.0`・先頭の空白・末尾の空白・CRLF | `django>=4.2`・`>=4.2,<5`・`~=4.2.0`・`!=`・`<=`・`django`（版なし）・`===4.2.0`・`==4.2.*`・`==`・`==abc`・`==4.2.`・`==4_2_0`・`==4.2.0+` |
| extras（`[argon2]`・`[argon2,bcrypt]`・`[argon2, bcrypt]`・`[]`）・`django [argon2]==4.2.0` | URL（`django @ https://…`・`.whl`）・VCS（`git+https://…#egg=`）・`-e …`・パス（`./vendor/django`） |
| 環境マーカー（`; python_version >= "3.8"`・空白なし・`;` だけ）・`--hash=…`（同じ行・2 つ・マーカーの後・`\` で続く次の行） | タブ（`django\t==\t4.2.0`・行頭のタブ）・`\` で名前と版を分けた行・`--hash=… django==4.2.0`（オプションが先） |
| `  # コメント`・`\t# コメント`・`==4.2.0#c`（空白なしの `#`） | `django>=4.2; python_version == '3.8'`（`==` がマーカーの中だけ）・`\x0b`・NUL・行の途中の BOM |
| 版: `a1`・`b1`・`rc1`・`RC1`・`-rc1`・`.post1`・`post1`・`.dev3`・`1!4.2.0`・`+local.1`・`+ubuntu-1`・`v4.2.0`・`04.2.0`・`10.20.30.40` | |
| 名前: `Django`・`zope_interface`・`zope.interface`・`3to2`（`-django`・`django.` も照合された） | |

判定（`trivy_deps.analyze_requirements`）は**実ツールより狭く**取る: 1 つの物理行（Go と同じく `\n` だけで区切り、行末の
`\r` を 1 つ除く）が `名前[extras]==版` の厳密な形（版は PEP 440 の正規形に近い形だけ。空白は `==` の前後と行頭・行末、
マーカー・`--hash`・空白の後のコメント）に当たり、`\` で続く行が `--hash` だけのときに照合済みとする。それ以外の依存の
指定（`-r`・`-c` と依存を足さない全体のオプション（`--index-url` 等）を除く。知らないオプションは数える）を
`unpinned_dependency` に数える。実ツールが照合したのに数える形（数えすぎ）は `v4.2.0`・`RC1`・`-rc1`・`django [argon2]`・
`+ubuntu-1`・`==4.2.0#c`・`\` の次の行がマーカーのもの。逆（アダプターが照合済みとみなすのに実ツールが照合しない）は無い
ことを、実ツールの試験 `test_real_trivy_matches_only_pinned_lines_and_adapter_never_undercounts` が全ての形で確かめる。

付随の観察: スナップショットの最上位の `dev/`（`proc/`・`sys/` も同じと推定。未実測）の中のファイルを Trivy は読まない
（`a/dev/` は読む）。そこの依存ファイルは既存の `not_parsed` で欠けになる（新しい穴ではない）。

### 9.3 実測: ロックファイルにあっても Trivy が照合しない依存

同じ条件（固定の引数。`--include-dev-deps` なし）で、開発用等の依存をロックファイルにも書いた正しい形の合成の定義:

| 生態系 | 照合しない（Packages に出ない） | 照合する |
|---|---|---|
| npm・yarn・pnpm・bun | `devDependencies` | `dependencies`・`optionalDependencies`・`peerDependencies`（npm） |
| Composer | `require-dev`（`packages-dev`） | `require` |
| Pipenv | `dev-packages`（`develop`）・独自の表（`docs` 等） | `packages`（`default`） |
| Poetry | `dev-dependencies`・全てのグループ（`dev`・`docs`）。lock 1.x の `category = "dev"` | `dependencies`（extras を含む） |
| uv | `[dependency-groups]`（`dev`・`docs`）・`[tool.uv] dev-dependencies` | `dependencies`・`optional-dependencies` |
| Cargo | `dev-dependencies`・`build-dependencies` | `dependencies`・`[target.*.dependencies]` |
| Bundler | （なし。グループ `:test`・`:development` も照合する） | 全て |

参考（採らなかった）: 固定の引数に `--include-dev-deps` を足すと npm・yarn・pnpm・Composer・Poetry・uv の開発用の依存は
照合された（Pipenv の `develop`・Cargo の dev/build は照合されないまま）。固定の引数（ADR-007 §3）を変えるので、この Issue では
変えず、欠けとして示す（9.4）。足すなら ADR を書いて別 Issue とする。

また、Poetry は `pyproject.toml` から辿れないパッケージだけの `poetry.lock` を Results に出さない（実測。既存の `not_parsed`）。

### 9.4 変更（`packages/adapters/src/aegis_adapters/trivy_deps.py`（新規）・`trivy.py`・`coverage.py`・`apps/api/src/aegis_api/reporting.py`）

| 場合 | 8bf62f8 | 以後 |
|---|---|---|
| Trivy が読んだ requirements.txt の、照合されない依存の指定 | 数えない | `unpinned_dependency`（指定の数） |
| 定義の依存の名前が、同じ場所の同じ生態系のロックファイルの中に無い | ロックファイルの名前があれば照合済み | `no_lockfile` |
| 実行時の依存なのに、ロックファイルでは開発用の印（`dev: true`・`develop`・`packages-dev`・`main` 以外のグループ） | 照合済み | `no_lockfile` |
| 名前を取り出せない定義（動的な依存・`setup(**kw)`・変数・`open()`・`gemspec`・`eval_gemfile`・`file:` 等） | 語があれば欠け、ロックファイルの名前があれば照合済み | ロックファイルがあっても `no_lockfile` |
| 読めない・項目の無いロックファイル（Trivy が Results に出したもの） | 照合済み | `no_lockfile` |
| 開発用等の依存（9.3）が、全ての行を照合する requirements.txt に無い | 照合済み | `dev_dependency`（定義の数） |
| `[tool.uv] dev-dependencies`・`[tool.pdm.dev-dependencies]`・hatch の環境・`requirements-*.in`・`requirements/*.in` | 数えない | 依存の定義として数える |

- 名前の取り出しは構文解析だけ（`tomllib`・`json`・`configparser`・`ast.parse` と `ast.literal_eval`。setup.py は実行しない。
  試験 `test_analysis_does_not_execute_or_import`）。名前は生態系ごとに正規化する（Python は PEP 503、Cargo は `-`/`_`、
  Ruby・Composer は小文字）。pnpm・yarn・bun のロックファイルは YAML の解析器を足さず、行の形で読む（読めなければ欠け）。
- 同じ場所のロックファイルを Trivy が読まなかった（`not_parsed`）定義は、重ねて数えない（既存の振る舞い）。
- 1 つの定義は多くとも 1 回（`no_lockfile` を先に判定）。名前のある未固定の行は `unpinned_dependency` だけに数え、定義の側では
  照合済みとする（重ねない）。
- `dynamic = ["dependencies"]` で依存が同じ場所の `requirements.txt` から来る（`[tool.setuptools.dynamic]` の `file`）ときは、
  その行で照合する（`requirements.txt` 以外のファイルなら名前を取り出せない扱い）。
- `[build-system] requires` は従来どおり数えない（ビルドの道具。既知の制限）。
- 注記の書式 `N target files were not scanned by trivy (…)` は既存のまま（`unpinned_dependency` は行の数を足す）。

### 9.5 試験を先に書いた結果（`8bf62f8` に新しい・変えた試験を写して実行。Docker を含む）

| 試験 | 8bf62f8 | 以後 |
|---|---|---|
| `tests/contract/test_al121_dependency_pins.py`（新規、safety） | 116 failed / 57 passed | 173 passed |
| `tests/contract/test_al121_gitleaks_rereview.py`（新規、safety） | 8 failed / 3 passed | 11 passed |
| `tests/integration/test_al121_dependency_pins_run.py`（新規、safety） | 2 failed / 1 passed | 3 passed |
| `tests/integration/test_al121_gaps_docker.py`（5 件を追加、safety） | 4 failed / 4 passed | 8 passed（skip 0） |
| `tests/contract/test_gitleaks_trivy_gaps.py`（既存の 1 件を厳しく） | 2 failed / 136 passed | 138 passed |
| `tests/contract/test_al121_scanner_gaps.py`（既存の 1 件の入力を正しい形に） | 84 passed | 84 passed |

変更前の失敗の例（そのままの出力）:

```
test_al121_dependency_pins_run.py::test_partially_pinned_requirements_make_run_partial
E       AssertionError: assert ('completed', None) == ('partial', 'scan_incomplete')
test_al121_dependency_pins_run.py::test_pyproject_next_to_unrelated_requirements_makes_run_partial
E       AssertionError: assert ('completed', None) == ('partial', 'scan_incomplete')
test_al121_gaps_docker.py::test_real_trivy_partially_pinned_requirements_is_gap（実 Trivy）
E       AssertionError: assert (<ScannerRunS...success'>, ()) == (<ScannerRunS...ndency', 1),))
test_al121_gaps_docker.py::test_real_trivy_does_not_read_pyproject_next_to_unrelated_lockfiles（実 Trivy）
E         At index 1 diff: (('not_parsed', 1),) != (('not_parsed', 1), ('no_lockfile', 2))
test_al121_gaps_docker.py::test_real_trivy_ignores_dev_dependencies_and_adapter_records_gap（実 Trivy）
E       AssertionError: assert <ScannerRunStatus.SUCCESS: 'success'> is <ScannerRunStatus.PARTIAL: 'partial'>
```

変更前に通った新しい試験は、従来どおりを求める対照（照合される形・正しいロックファイル・`[]` 等）。

### 9.6 R4-N5（info）: Gitleaks のアダプターの細部

- 配列の中の dict でない要素: 黙って捨てていた（`[1,"x",null]` → success・指摘 0）。**`parse_error` の error にした**
  （`gitleaks.py` の `_parse_leaks`。Gitleaks が出さない形なので、正しい出力の扱いは変わらない）。
- 読んだバイト数の記録の数: `\d+` で、4,300 桁を超えると `int()` の例外がアダプターの外に出ていた（worker が
  `scanner_exception` の error にしていたので合格にはならなかった）。ASCII の数字・19 桁まで（int64）に限り、それ以外の行は
  記録として数えない（`no_scan_stats` の error）。`\d` は ASCII 以外の数字（`١٢`）にも当たっていた。
- 読んだバイト数が足りないとき（`incomplete_read`）に同じ実行の指摘を捨てること: **変えない**（既知の制限）。理由:
  (1) 記録が無いとき（`no_scan_stats`）に指摘を捨てることは既存の固定試験
  `test_al121_scanner_gaps.py::test_gitleaks_without_scan_stats_is_error`（`r.observations == ()`）が求めており、片方だけ残すと
  扱いが割れる。(2) error の結果の観測は、scan worker（`ingest_result`）・verify worker（`_side_fingerprint`）で状態を問わず
  取り込まれるので、残すと「読み切れなかった実行」の一部の指摘が指摘の履歴・修正の確認の指紋に入る。合格の側には働かない
  （run は partial、確認は不合格）が、取り込みの意味を変えるので設計の判断（ADR-034 の範囲外）が要る。(3) run は partial・
  Gitleaks は error として「未検査」に出るので、見つかった秘密値が「無い」とは表示されない。読めるマウントで再検査すれば出る。
  注記（`notes`）に件数を残す案は、注記が API・レポートのどこにも出ない（`grep`）ので効果が無く採らなかった。

### 9.7 R4-N6（info）: 証跡の古い記述

§7 の「safety マーカーなし」を直した（統合後は `pytestmark = pytest.mark.safety`。PR #60 の e6a0a29）。

### 9.8 結果（2026-12-03、この worktree）

- `uv run ruff check .`: All checks passed
- `uv run ruff format --check .`: 690 files already formatted
- `uv run mypy`: Success: no issues found in 131 source files
- `uv run pytest tests -q -p no:cacheprovider -rs -k "trivy or gitleaks or gap or scanner"`（他の Docker の試験が並行して動きうる
  ため、この変更に関係しない `test_container_timeout_kill_docker.py`・`test_pull_never_docker.py` を `--ignore`）:
  **543 passed, 1 skipped**。skip は `test_trivy_docker.py`（safety なし）の本物の脆弱性 DB の取得の失敗（この環境のネットワーク。
  AL-092 §5 と同じ）。
- 関係する試験（`tests/contract`・`tests/unit`・`tests/security`（Docker 以外）・scan worker・verify worker・レポート・
  新しい試験）: 4647 passed（skip 0）
- Docker（`test_al121_gaps_docker.py`・`test_gitleaks_trivy_gaps_docker.py`・`test_al099_gaps_docker.py`・`test_gitleaks_docker.py`）:
  28 passed（skip 0）

### 9.9 再現手順

```
uv run pytest -q tests/contract/test_al121_dependency_pins.py tests/contract/test_al121_gitleaks_rereview.py \
  tests/integration/test_al121_dependency_pins_run.py
uv run pytest -q -rs tests/integration/test_al121_gaps_docker.py   # Docker と固定イメージが必要（取得しない）
```


## 10. 再々レビュー（2026-12-03、ADR-034 条件 4）の指摘への対応

対象: 独立した再々レビュー（AI のレビュー用エージェント、人間のレビューではない。報告はリポジトリの外）の N1（medium）・
N2・N3・N4・N6・N7（low）・N5・N8・N9（info）。判定は FAIL（N1 が未解決）だった。ブランチ `claude/al-121-rereview-fixes`
（基点 `501210f`）。依存の追加なし（Python 標準の `tokenize`・`unicodedata`・`io` を足しただけ）。ライセンスの変更なし。
固定の引数（ADR-007 §3）は変えていない。

### 10.1 実測（固定イメージ Trivy 0.76.2、`--pull never`・`--network none`・中身の無い DB、2026-12-03）

製品の引数に `--list-all-pkgs` だけを足した Packages（版の無いものは `==None`）と、`--quiet` だけを外した記録（標準エラー）を見た。
試験 `tests/integration/test_al121_trivy_rereview_docker.py` がこれらを毎回確かめる。

| 対象 | 実測 |
|---|---|
| conda の `environment.yml`（版を固定した `numpy=1.21.0`・`pip:` の下の `flask==1.0`） | Packages には版つきで出るが、記録に `[conda-environment] Scanning packages for vulnerabilities` の直後に `WARN Conda package is supported for SBOM, not for vulnerability scanning`。**版があっても脆弱性と照合しない**（同じ実行の requirements.txt の `flask==1.0` は `[pip] Scanning packages` で照合の対象） |
| conda の形 | `=`・`==`・空白区切り・build 文字列・`v`・`rc`・大文字は版つき、`>=`・`<`・`*`・`.post1`・`[version=…]` は版なし、`conda-forge::numpy` は名前に channel が残る。どれも照合しないので、アダプターは形を見ない |
| conda の依存の無いファイル | `name:` だけ・`channels:` だけ・`dependencies: []`・別用途の YAML は Results に出ない。壊れた YAML・重複したキー・`pip:` の値が空のもの（他の依存があっても）も出ない |
| requirements.txt の CR・VT・FF・NEL・LS・PS・FS・GS・RS・utf-7 と latin-1・cp1252 と未知の符号化の宣言 | どれも `gunicorn==21.2.0` だけを照合（pip 24.0 は再々レビューの `pip_parse.py` のとおり `django==1.11.0` も入れる）。CR の後に CRLF（`\r\r\n`）の形は django も照合した（アダプターは数えすぎる） |
| `pom.xml` | `${lib.version}` は `com.example:lib==None`、版の無い依存は `a:b==None`、scope が test・provided の依存は出ない、壊れたものは Results に出ない。依存の無い POM も自身（`x:x==1`）で Results に出る |
| `packages.config` | 正しいものは `Newtonsoft.Json==12.0.1`。壊れたもの・中身の空のものは Results に出ない |
| `go.mod` | `replace … => ./third_party/text` の依存は照合されない。`replace … => example.com/fork/text v0.3.5` は置き換え先が版つきで出る。壊れたものは Results に出ない |
| `build.gradle`・`build.gradle.kts`・`*.csproj`・`*.fsproj`・`*.vbproj`・`*.gemspec` だけ | Results に出ない |
| uv.lock | root（`source` が `virtual = "."` か `editable = "."`）が無い・2 つあるものは Results に出ない。root の `dependencies` と `optional-dependencies` から辿れるものだけが出る。`dev-dependencies` だけの辺・名前の大文字小文字の違う辺（`Django` → `django`）は辿らない |

### 10.2 変更

| 指摘 | 以前（`501210f`） | 以後 | 場所 |
|---|---|---|---|
| N1 | `environment.y*ml` は数えない（success） | 依存を定義していないと言い切れなければ `sbom_only`（新しい理由。読んだと報告されても・壊れていても） | `trivy.py` の `_conda_gaps`、`trivy_deps.conda_env_declares_nothing` |
| N2 | `\n` だけで行を分けて数える | pip とずれうるファイルは `unverified_manifest`（新しい理由。ファイルの数。行は従来どおり `unpinned_dependency` にも数える）。ロックファイルとして使わない | `trivy_deps.requirements_unverifiable`、`trivy.py` の `_unverified_gaps` |
| N3 | `pom.xml`・`packages.config` は数えない。`go.mod` は読まれれば照合済み。`build.gradle` 等は数えない | 壊れた `pom.xml`・`packages.config` は `not_parsed`。確かめられない `pom.xml`・ローカルの `replace` の `go.mod` は `unverified_manifest`。`build.gradle`・`*.csproj` 等・`*.gemspec` は `no_lockfile` | `TRIVY_LOCKFILE_NAMES`、`trivy_deps.pom_unverifiable`・`go_mod_unverifiable`、`trivy.py` の `_manifest_spec` |
| N5 | 入れ子の深い package-lock.json（v1）で `RecursionError` がアダプターの外に出る | 読めないロックファイル（`no_lockfile`） | `trivy_deps.lock_names`、`trivy.py` の `_manifest_gaps` |
| N6 | `setup` の呼び出しが 1 つでもあり、バイト列 `requires` が無ければ「依存なし」 | 単純な setup.py（AL-121.md の条件）以外は名前を取り出せない（`no_lockfile`）。語は NFKC の後で探す | `trivy_deps._setup_source`・`_simple_setup_call`・`setup_py_names` |
| N7 | uv.lock は名前があるかだけ | root から辿れる名前だけを照合済み。root が 1 つに決まらない・形の分からない辺は読めない | `trivy_deps._uv_lock` |
| 表示 | — | `sbom_only`・`unverified_manifest` の表示を足し、`no_lockfile` の表示に `build.gradle`・`*.csproj`・`*.gemspec` を足した | `apps/api/src/aegis_api/reporting.py` の `_SCANNER_GAP_LABELS` |

N4・N8・N9 は既知の制限に記録した（AL-121.md）。

### 10.3 試験を先に書いた結果（`501210f` の `packages/`・`apps/` に、新しい・変えた試験を当てて実行。Docker を含む）

| 試験 | 501210f | 以後 |
|---|---|---|
| `tests/contract/test_al121_trivy_rereview.py`（新規、safety） | 123 failed / 26 passed | 149 passed |
| `tests/integration/test_al121_trivy_rereview_docker.py`（新規、safety、実 Trivy） | 6 failed / 2 passed | 8 passed（skip 0） |
| `tests/contract/test_al121_dependency_pins.py`（既存の 2 件を厳しく、uv の入力を正しい形に） | 2 failed / 171 passed | 173 passed |
| `tests/integration/test_al121_gaps_docker.py`（既存の 1 件を厳しく） | 1 failed / 7 passed | 8 passed（skip 0） |
| `tests/contract/test_al121_scanner_gaps.py`（uv の入力を正しい形に。期待は同じ） | 84 passed | 84 passed |

変更前に通った新しい試験は、従来どおりを求める対照（照合される `pom.xml`・遠くの `replace`・root から辿れる uv.lock・
単純な setup.py・依存の無い conda のファイル・読める `packages.config` 等）。

### 10.4 製品のアダプターでの前後（実 Trivy、`DockerTrivyRunner`・固定の引数。N5 だけは差し替えランナー）

再々レビューの探り（`harness.py`・`p2_parsers.py`。パスだけをこの worktree に替えた）と、同じフィクスチャの比較の探り
（リポジトリの外）で、`501210f` の `packages/`・`apps/` と以後を比べた。

| フィクスチャ | 501210f | 以後 |
|---|---|---|
| N1: `environment.yml` の版なし・混在・**版を固定**・`environment.yaml`・`envs/dev/`・壊れた YAML（6 つ） | success・欠けなし | partial・`sbom_only` 1 |
| N2: CR（コメント・マーカー）・VT・FF・NEL・LS・utf-7 の宣言（7 つ） | success・欠けなし | partial・`unverified_manifest` 1 |
| N3: `pom.xml` の `${…}`・版なし・test の scope | success・欠けなし | partial・`unverified_manifest` 1 |
| N3: 壊れた `pom.xml`・壊れた `packages.config` | success・欠けなし | partial・`not_parsed` 1 |
| N3: ローカルの `replace` の `go.mod` | success・欠けなし | partial・`unverified_manifest` 1 |
| N3: `build.gradle`・`app.csproj`・`x.gemspec` だけ | success・欠けなし | partial・`no_lockfile` 1 |
| N6: おとりの setup と全角の別名・`__dict__` の呼び出し | success・欠けなし | partial・`no_lockfile` 1 |
| N7: root から辿れない django の uv.lock | success・欠けなし | partial・`no_lockfile` 1 |
| N5: 3,000 段の package-lock.json（v1） | `RecursionError` がアダプターの外に出る | partial・`no_lockfile` 1 |
| 対照: 改行が `\n` の requirements.txt・照合される `pom.xml`・遠くの `replace`・root から辿れる uv.lock・依存の無い conda のファイル | success | success（変わらない） |

再々レビューの `harness.py` の以後: success のまま残ったのは `gem_git_section`・`npm_devoptional`・`npm_nested_only`・
`packages_config`・`poetry2_project_only`（どれも実 Trivy が定義の依存を版つきで照合した）、`go_116_no_sum`（N4。既知の制限）、
`poetry2_mixed`（N8。既知の制限）。`req_utf8_bom` は従来どおり `unpinned_dependency` 1（数えすぎ）。`p2_parsers.py` の以後: 深い入れ子・
10 MiB の入力はどれも欠けで 1.1 秒以内、`setup_py_not_executed` は success のまま（印のファイルは作られない）、
`setup_py_decoy_*` は `no_lockfile`。

### 10.5 結果（2026-12-03、この worktree）

- `uv run ruff check .`: All checks passed（終了コード 0）
- `uv run ruff format --check .`: 698 files already formatted（終了コード 0）
- `uv run mypy`: Success: no issues found in 131 source files（終了コード 0）
- `scripts/check-python.sh -q -rs` に AL-121・AL-099・Trivy・Gitleaks の試験 18 ファイル（Docker の試験を含む。下の再現手順）:
  **688 passed, 1 skipped**、`safety tests: no skips`（終了コード 0）。skip は `test_trivy_docker.py`（safety なし）の本物の脆弱性 DB の
  取得の失敗（この環境のネットワーク。§9.8 と同じ）。変更前の同じ 16 ファイル（新しい 2 ファイルを除く）は 531 passed, 1 skipped。
- `tests/unit`・`tests/contract`・`tests/security`: 4811 passed（skip 0）
- `scripts/check-python.sh` の全体（ADR-034 条件 3）は実行していない。

### 10.6 再現手順

```
uv run pytest -q tests/contract/test_al121_trivy_rereview.py
scripts/check-python.sh -q -rs tests/integration/test_al121_trivy_rereview_docker.py   # Docker と固定イメージが必要（取得しない）
FILES="$(ls tests/*/*.py | grep -iE 'al121|trivy|gitleaks|al099' | tr '\n' ' ') tests/unit/test_al072_false_reject.py"
scripts/check-python.sh -q -rs $FILES
```
