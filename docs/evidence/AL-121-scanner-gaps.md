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

新しい試験（Docker。固定イメージが無ければ skip。safety マーカーなし）:
- `tests/integration/test_al121_gaps_docker.py`（3 件。実 Gitleaks の読めないマウント・記録と下限、実 Trivy の定義だけ）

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
