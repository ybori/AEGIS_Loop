# AL-092 Gitleaks・Trivy が黙って飛ばした対象を検査範囲の欠けとして記録する 記録

- 実施日: 2026-12-02 / 要件: FR05 FR06 NFR01 / テスト: T05 T06 / 依存: AL-085
- 判断: 2026-12-02 利用者「すべて推奨で検証を進めて」（[AL-092](../issues/AL-092.md)）。
- ブランチ: `claude/al-092-gitleaks-trivy-gaps`（基点 `a110acc`）。コミットは指示によるもの。push・PR 公開はしていない。
- 環境: Python 3.13、Docker、Gitleaks 8.30.1（`zricethezav/gitleaks@sha256:c00b6bd0…`）・Trivy 0.76.2
  （`ghcr.io/aquasecurity/trivy@sha256:8f6bb947…`）。どちらもローカルにあった固定イメージを `--pull never` で使った（取得していない）。
  Python の依存の追加・更新は無い（`uv sync --frozen`）。
- 読んだソース（版は固定イメージと同じ。Go モジュールの proxy から取得し、`sum.golang.org` の h1 と一致を確認）:
  gitleaks v8.30.1（h1:PmEvCfVI7ti9dV3s5aMZUY7sS2GxRvG3yzih7E+cS3w=）、その依存 h2non/filetype v1.1.3・mholt/archives v0.1.2、
  trivy v0.76.2。リポジトリには入れていない（下の設定ファイル 1 つを除く）。

## 1. 変更の要約
| 対象 | 変更 |
|---|---|
| `packages/adapters/src/aegis_adapters/rules/gitleaks-aegis-v1.toml`（新規） | Gitleaks の固定設定。上流 v8.30.1 の `config/gitleaks.toml`（イメージに埋め込まれた既定設定。sha256 `e163e53b…`）から、global `[allowlist]` の `paths = [...]`（27 行）**だけ**を除いたもの。222 ルール、ルールごとの許可リスト、内容の許可リスト（`regexes`・`stopwords`）は上流のまま。先頭に出所と MIT の許諾表示 |
| `packages/adapters/src/aegis_adapters/gitleaks.py` | `GITLEAKS_FIXED_CONFIG` を `[extend] useDefault = true` から上のファイルの全文に変更（渡し方は従来どおり `-e GITLEAKS_CONFIG_TOML=…`。docker の引数の形・隔離条件・Gitleaks の引数は不変）。検査後に `gitleaks_skips` で欠けを数え、あれば partial・注記・`coverage_gaps` |
| `packages/adapters/src/aegis_adapters/gitleaks_skips.py`（新規） | 固定版の Gitleaks がなお検査しないファイルの判定を写したもの（§2.2）。理由は `archive`・`binary`・`control_file` |
| `packages/adapters/src/aegis_adapters/trivy.py` | Trivy の JSON の `Results[].Target` と、スナップショットの依存定義ファイルを突き合わせる（§3.2）。理由は `unsupported_name`・`not_parsed`。DB の鮮度の注記と併記。**Trivy の引数は不変**（名前を変えて読ませることはしない） |
| `packages/adapters/src/aegis_adapters/coverage.py` | 理由の固定の語 5 つを `REASONS` に追加、全ファイルの列挙 `snapshot_files` |
| `apps/api/src/aegis_api/reporting.py` | 新しい理由の平易な言い換え（「まだ分からないこと・未検査」の行） |
| `config/scanners.lock.json` | gitleaks・trivy の `notes` に固定設定の出所と突き合わせを記録（イメージ・版・ダイジェスト・`required_flags` は不変） |
| scan worker・verify worker | 変更なし。AL-085 の仕組み（`coverage_gaps` があれば completed／verified にしない、監査の `scanner_coverage_gaps`）がそのまま効く |
| 試験 | §5 |

## 2. Gitleaks

### 2.1 既定の許可リスト
`[extend] useDefault = true` は、extend 先（既定設定）の allowlist を**必ず**追加する（`config/config.go` の `extend()`:
`c.Allowlists = append(c.Allowlists, extensionConfig.Allowlists...)`）。外す設定項目は無い。そのため、`[extend]` を使わず、既定設定の全文から
global allowlist の `paths` だけを除いたファイルを同梱した。作り方（再現）: 上流の `config/gitleaks.toml` の `[allowlist]` の直後の
`description` 行に続く `paths = [` から対応する `]` までを削り、先頭に出所の注記を付ける（本体の sha256 は契約試験で固定:
`9e66540b…`）。設定は従来どおり環境変数で渡す（98,281 バイト。docker の 1 引数の上限 131,072 バイトに収まることを試験で確認）。

対象側の設定で外せないこと:
- `.gitleaks.toml`・`.gitleaksignore` はスナップショットの書き出しで除外される（`snapshot.py` の `SCANNER_CONTROL_FILES`、どの深さでも）。
- 環境変数の設定は `<対象>/.gitleaks.toml` より優先される（`cmd/root.go`）。
- **実測で判明**: `<対象>/.gitleaksignore`（最上位）は `--gitleaks-ignore-path` の指定に依らず必ず読まれる（`cmd/root.go` 317 行）。
  指紋 `/input/app/cfg.py:github-pat:1` を書くと指摘が消えた。既存の赤チーム試験（`test_real_gitleaks_ignores_target_side_suppression[ignore_file]`）は
  指紋の形が違う（`app/cfg.py:…`）ため、この経路を確かめていなかった（試験は変えていない）。製品の経路では書き出しで除外されるので起きないが、
  多重防御として、スナップショットの最上位にあれば `control_file` の欠け（partial）にした。
- `--config` を使わないとき、Gitleaks は `<対象>/.gitleaks.toml` を設定の場所とみなし、その中身を検査しない（`detect.go` 296 行）。同じく `control_file`。

### 2.2 なお検査されないもの（欠けとして数える）
| 理由 | Gitleaks 8.30.1 の振る舞い（ソースと実測） |
|---|---|
| `archive` | `sources/file.go` は最初に `archives.Identify(ctx, path, nil)` を**名前だけで**呼び、当たれば `--max-archive-depth`（既定 0）を超えるとして中身を読まない（ログは trace のみ）。mholt/archives 0.1.2 は小文字のファイル名に `.7z` `.br` `.bz2` `.gz` `.lz4` `.rar` `.s2` `.sz` `.tar` `.xz` `.zip` `.zst` `.zz` を**部分文字列として含む**か、拡張子がちょうど `.lz`・`.mz` かで判定する。そのため `app.browser.js`・`.browserslistrc`・`deploy.target.yml`・`a.gz.txt`・`conf.s2.yaml` も読まれない（実測）。`--max-archive-depth` を上げても、名前だけ当たる普通のファイルは展開に失敗して読まれない（ソース）ので、上げていない（展開の攻撃面も増やさない） |
| `binary` | 読み込みのたびに、まだ改行を 1 つも読んでいなければ `filetype.Match`（h2non/filetype 1.1.3）にかけ、MIME の型が `application` なら残りを飛ばす（debug ログのみ）。PDF・PostScript・RTF・SQLite・ELF・PE・Mach-O（Java の class も同じ先頭）・zip 系（docx 等）・gzip 等・フォント（ttf・otf・woff）・wasm・dex 等。PNG・JPEG・GIF・NUL を含むテキストは検査される（実測）。最初の読み込みは最大 100,000 バイト、改行が無ければ先読み最大 25,000 バイト（bufio 4,096 バイト単位）の後、bufio に残った分の先頭で再び判定する（実測: 125,000 バイト目に `%PDF` があるとそれ以降の秘密値は指摘されず、125,001 バイト目なら指摘された） |
| `control_file` | §2.1 の最上位の `.gitleaksignore`・`.gitleaks.toml` |

AEGIS 側の判定（`gitleaks_skips.py`）はこれをそのまま写した。違いは 1 点: filetype は画像・動画・音声の判定が先に当たると application にならないが、
その優先は写していない（両方に当たるファイルを欠けとして**数えすぎる**側）。空のファイル（Gitleaks も読まない、中身が無い）は数えない。
大きさの上限は無い（`--max-target-megabytes` 既定 0。AL-085 で 12 MB まで実測）。

### 2.3 実測（固定イメージ、合成の秘密値のみ）
同じスナップショット・同じ引数・同じ隔離条件で、旧設定と新設定を比べた（`X` は指摘あり）。

| ファイル | 旧設定 | 新設定 | 新しいアダプターの欠け |
|---|---|---|---|
| `app/plain.py` | X | X | |
| `node_modules/x/n.js`・`bower_components/b.js`・`package-lock.json`・`yarn.lock`・`go.sum`・`go.mod`・`poetry.lock`・`Pipfile.lock`・`app/jquery-3.1.min.js`・`vendor/modules.txt`・`gradlew`・`venv/lib/python3.12/site-packages/s.py`・`app/gitleaks.toml` | - | X | |
| `app/pic.png`（PNG の tEXt に秘密値）・`app/textdoc.pdf`（中身はテキスト） | - | X | |
| `app/real.pdf`（`%PDF` で始まる）・`%!`・`{\rtf`・`MZ`・`SQLite format 3`・ELF（53 バイト以上）・ttf 等 37 種の先頭 | - | - | `binary` |
| `x.zip`・`app.browser.js`・`.browserslistrc`・`deploy.target.yml`・`a.gz.txt`・`conf.s2.yaml`・`notes.lz`・`notes.mz` 等 18 種 | - | - | `archive` |
| `notes.lzx`・NUL・`\xff\xfe` で始まるテキスト・150 KB の 1 行目の後の秘密値 | X | X | |
| 最上位の `.gitleaks.toml` | - | - | `control_file` |

試験 `test_real_gitleaks_skips_match_the_recorded_table` で、契約試験の表（`archive` 18 種、`binary` 40 種、検査される 10 種、
読み込みの区切り 5 種）が実ツールの振る舞いと**一致**することを確かめた（一致しなければ失敗する）。

### 2.4 既存のフィクスチャの指摘
`fixtures/` の 5 ディレクトリ（`codemap-cases` 28 ファイル・`expected` 4・`interfile-cases` 8・`semgrep-cases` 22・`synthetic-app` 3）で、
旧設定と新設定の指摘（ルール・パス・行）が**完全に一致**し（指摘は `expected` 1 件・`semgrep-cases` 1 件、他は 0 件）、欠けは 0、状態は success
（`test_real_gitleaks_existing_fixture_findings_are_unchanged`）。既存の試験の期待値の変化は無い。

## 3. Trivy

### 3.1 Trivy 0.76.2 の振る舞い（ソースと実測）
- 依存ファイルは解析器ごとの `Required()` が**名前の完全一致**で選ぶ（pip は `requirements.txt` だけ）。
- 解析に失敗したファイル、パッケージが 0 件のファイル（`language.toApplication` が nil を返す）は `Results` に出ない。終了コードは 0。
- パッケージが 1 件以上あれば、脆弱性が 0 件でも `Results` に出る（`pkg/scan/langpkg/scan.go`）。
- npm・yarn・pnpm のロックファイルは `node_modules` の中では読まない、`composer.lock` は `vendor` の中では読まない（設計上。入った後の
  パッケージは別の解析器が読む）。pip は `node_modules` の中の `requirements.txt` も読む（実測）。

### 3.2 突き合わせ
| 区分 | 対象（空のファイルは数えない、リンクは辿らない） | 欠けの理由 |
|---|---|---|
| Trivy が読む名前（実測した 13 種） | `requirements.txt`・`Pipfile.lock`・`poetry.lock`・`uv.lock`・`pylock.toml`・`pylock.<name>.toml`・`package-lock.json`・`yarn.lock`・`pnpm-lock.yaml`・`bun.lock`・`go.mod`・`Cargo.lock`・`Gemfile.lock`・`composer.lock`（上の node_modules・vendor の例外を除く） | `Results[].Target` に無ければ `not_parsed` |
| Trivy が読まない名前の pip の依存一覧 | 名前（大文字小文字を区別しない）が `requirements` を `-` `_` `.` で区切って含む `.txt`（`requirements-dev.txt`・`dev-requirements.txt`・`requirements.dev.txt`・`Requirements.txt` 等）、`requirements/` ディレクトリの下の `.txt` | 常に `unsupported_name` |

名前を変えて Trivy に読ませる方法は採らなかった（スナップショットを書き換えるか、別の名前で複製してマウントする必要があり、指摘のパスが
元のファイルと対応しなくなる。安全に行える Trivy の機能は見当たらなかった）。

### 3.3 実測（固定イメージ、合成の依存ファイル、**中身の無い合成 DB**）
この環境では脆弱性 DB の取得がプロキシ越しに失敗する（AL-081・AL-085 と同じ）。脆弱性モード（製品の引数そのまま）を動かすため、
中身の無い bbolt ファイルと `metadata.json`（Version 2）を作った（`tests/trivy_fake_db.py`）。この空の DB は go.etcd.io/bbolt v1.5.0
（Trivy 0.76.2 の go.mod の版）の `bolt.Open` が新規に作るファイルと**バイト単位で一致**する（使い捨ての Go プログラムで作って比較。
sha256 `f80ea184…` を試験で固定）。

**確かめたこと**: 製品の `DockerTrivyRunner`（引数・隔離条件は製品のまま）で、どのファイルが `Results[].Target` に出るか。
**確かめていないこと**: 脆弱性の検出（DB が空なので 0 件）。本物の DB で、脆弱性モードの `Results` の出方が同じかは未確認（§3.1 のソースでは
DB の中身に依らない）。本物の DB での既存の試験 `test_real_trivy_offline_scan` は従来どおり DB の取得失敗で skip した。

| ファイル | `Results` に出たか |
|---|---|
| 正しい 14 個（`requirements.txt`・`poetry.lock`・`Pipfile.lock`・`uv.lock`・`pylock.toml`・`pylock.dev.toml`・`package-lock.json`・`yarn.lock`・`pnpm-lock.yaml`・`bun.lock`・`go.mod`・`Cargo.lock`・`Gemfile.lock`・`composer.lock`） | すべて出た |
| 壊れた `poetry.lock`・`Pipfile.lock`・`uv.lock`・`pylock.toml`・`package-lock.json`・`pnpm-lock.yaml`・`bun.lock`・`go.mod`・`Cargo.lock`・`composer.lock` | 出ない（終了コード 0） |
| コメントだけ・版の固定が無い（`requests`・`requests>=2.0`）`requirements.txt` | 出ない |
| `requests==2.19.0` と `flask` の `requirements.txt` | 出た（`flask` は検査されない。§6） |
| `requirements-dev.txt`・`dev-requirements.txt`・`requirements/base.txt`・`constraints.txt`・`Requirements.txt` | 出ない |
| `pyproject.toml` だけ・`node_modules/y/package-lock.json`・`vendor/z/composer.lock` | 出ない（数えない） |

## 4. 変更前後（実ツール、合成リポジトリ）

### アダプター単体（`a110acc` のソースを `git archive` で取り出し `PYTHONPATH` で優先させ、同じスクリプトで実行）
スナップショット: `app/plain.py`、旧設定で飛ばされていた 8 か所、`app/real.pdf`（`%PDF`）、`app/backup.zip`・`app/app.browser.js`、
`requirements.txt`・`requirements-dev.txt`・`requirements/base.txt`・壊れた `poetry.lock`・`Pipfile.lock`（`package-lock.json` も JSON ではない）。

| 検査器 | 項目 | 変更前（`a110acc`） | 変更後 |
|---|---|---|---|
| Gitleaks | 状態 | **success** | **partial** |
| | `coverage_gaps` | （なし） | `archive=2, binary=1` |
| | 指摘のあったファイル | `app/plain.py` だけ | `app/plain.py` と 7 か所（`node_modules/`・`bower_components/`・`package-lock.json`・`go.sum`・`jquery-3.1.min.js`・`pic.png`・`textdoc.pdf`） |
| Trivy | 状態 | **success** | **partial** |
| | `coverage_gaps` | （なし） | `unsupported_name=2, not_parsed=3` |
| 対照（`app/plain.py`・`app/util.py`・`requirements.txt`） | 両方 | success・注記なし | success・注記なし・`coverage_gaps` 空 |

### 製品の検査 run（`execute_run`、検査器は実 Gitleaks と実 Trivy（空の合成 DB））
`FILES` に、`app/secret.py`（秘密値）・`requirements.txt`・`app/backup.zip`・`app/app.browser.js`・`docs/manual.pdf`（`%PDF`）・
`requirements-dev.txt`・壊れた `poetry.lock` を足してコミット（一時的な試験ファイルで計測し、計測後に削除した）。

| 項目 | 変更前 | 変更後 |
|---|---|---|
| run | **completed**（error_code なし） | **partial**（`scan_incomplete`） |
| 終端の監査 `scanner_coverage_gaps` | なし | `["gitleaks:archive:2", "gitleaks:binary:1", "trivy:not_parsed:1", "trivy:unsupported_name:1"]`（パスなし） |
| レポートの `not_scanned` | `[]` | `gitleaks: 一部のみ（partial）`・`trivy: 一部のみ（partial）（DB 鮮度: …）`・下の 2 行 |
| 指摘 | 1 件 | 1 件 |
| 対照（`FILES` のみ） | completed | completed・`not_scanned` 空 |

レポートの行（変更後）:
- `gitleaks: 検査できなかったファイルがあります（名前から圧縮ファイルと見なされ検査器が開かなかったファイル（名前に .zip・.gz・.br・.tar 等を含む） 2 件、先頭の内容から文書・実行形式等のバイナリと見なされ検査器が飛ばしたファイル 1 件）。その分は未検査です。`
- `trivy: 検査できなかったファイルがあります（検査器が依存として読んだと報告しなかった依存定義ファイル（解析できない・版の固定が無い等） 1 件、検査器が読まない名前の依存定義ファイル（requirements-dev.txt 等） 1 件）。その分は未検査です。`

## 5. 試験

| 試験 | 内容 | マーカー |
|---|---|---|
| `tests/contract/test_gitleaks_trivy_gaps.py`（新規） | 固定設定（同梱ファイルと一致・222 ルール・global の `paths` が無い・`[extend]` を使わない・本体の sha256・docker の 1 引数に収まる）、Gitleaks の引数（対象側の抑制の無効化を保つ・`--max-archive-depth`・`--config` なし）。`archive` 18 種・非該当 8 種、`binary` 40 種・非該当 10 種、読み込みの区切り 5 種、スナップショットの分類（`control_file` は最上位だけ・名前の判定が先・空は数えない・リンクを辿らない）。アダプター: 固定 JSON で partial・件数・注記（パスなし）・指摘は残る／対照（PNG・node_modules・go.sum・空）で success・注記なし／空のスナップショット／error は error のまま。Trivy: 固定 JSON で partial・`unsupported_name`・`not_parsed`、`/input/` 付きの Target、対照（`pyproject.toml`・`package.json`・空・node_modules・vendor・`requirements.md`）で success・注記なし、読む名前 15 例・読まない名前 11 例・数えない 9 例、`Results` が無い、DB の鮮度と併記、error は error のまま（欠けを付けない）、リンク、**Trivy の引数が不変**。監査の再マスクで理由の語が消えない | safety |
| `tests/integration/test_scan_worker_gitleaks_trivy_gaps.py`（新規） | scan worker に実物の `GitleaksScanner`・`TrivyScanner` と固定 JSON のランナー。run が partial・`scan_incomplete`、監査の `scanner_coverage_gaps`（パスなし）、レポート（JSON・Markdown）、`GET /runs/{id}`、指摘は取り込まれる／対照 2 件（飛ばされる対象なし・既存の `FILES`）で completed・欠けの記録なし | safety |
| `tests/integration/test_gitleaks_trivy_gaps_docker.py`（新規） | 実 Gitleaks: 旧設定で飛ばされた 15 か所が指摘される（旧設定では `app/plain.py` だけ）、契約試験の表と実ツールの一致、最上位の `.gitleaksignore` が指摘を消すが partial になる、既存フィクスチャの指摘が旧設定と同じ。実 Trivy（空の合成 DB）: 正しい 14 個は欠けなし（success）、壊れた 11 個・読まない名前 4 個で partial と件数、`fixtures/synthetic-app` は success。空の DB が bbolt の参照と同じ。固定設定を環境変数で渡しても起動できる | なし（Docker・イメージが無ければ skip） |
| `tests/trivy_fake_db.py`（新規） | 試験用の空の DB を作る補助 | － |

### 試験を先に書いた結果（`a110acc` のコード）
- `tests/contract/test_gitleaks_trivy_gaps.py`・`tests/integration/test_gitleaks_trivy_gaps_docker.py`: `aegis_adapters.gitleaks_skips` が無く収集で失敗。
- `tests/integration/test_scan_worker_gitleaks_trivy_gaps.py`: 1 件失敗・2 件成功（失敗: run が `completed`、期待は `partial`。成功は対照 2 件）。
- 変更後はすべて成功（3 ファイル 150 件。うち Docker の 9 件は skip せず実行）。

### 結果
- 関連の試験（`tests/contract`・`tests/unit`・`tests/security`・`test_gitleaks_docker.py`・`test_trivy_docker.py`・`test_scan_worker*.py`・
  `test_gitleaks_trivy_gaps_docker.py`・`test_reporting.py`・`test_verify_worker.py`・`test_pull_never_docker.py`）: 3527 passed, 1 skipped
  （Trivy の DB 取得失敗）。
- `scripts/check-python.sh -q -rs`: **4204 passed, 16 skipped**（536 秒）、`safety tests: no skips`。skip は全て環境依存で safety マーカーなし:
  Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得失敗 1 件（AL-085 の記録と同じ内訳）。新規の 3 ファイル
  （実ツールの 9 件を含む）は skip せず成功。
- `uv run ruff check .`・`uv run ruff format --check .`・`uv run mypy`: 問題なし。
- 既存の試験は変更していない。

### 再現手順
```
uv sync --frozen
uv run pytest -q tests/contract/test_gitleaks_trivy_gaps.py tests/integration/test_scan_worker_gitleaks_trivy_gaps.py
uv run pytest -q tests/integration/test_gitleaks_trivy_gaps_docker.py   # Docker と固定イメージが必要（取得しない）
scripts/check-python.sh -q -rs
```

## 6. 既知の制限
- Gitleaks の欠けの判定は、固定版（8.30.1・filetype 1.1.3・archives 0.1.2）のソースを写したもの。版を上げるときは、
  `test_gitleaks_trivy_gaps_docker.py`（表と実ツールの一致）で再確認する。画像・動画・音声と application の両方に当たるファイルは数えすぎる（partial 側）。
- 名前に `.br`・`.tar`・`.gz` 等を含むだけの普通のファイル（`*.browser.js`・`.browserslistrc`・`*.target.yml` 等）や、Java の `.class`・PDF・
  docx 等があるリポジトリは、Gitleaks の結果が partial になり、検査 run は completed にならない。中身を検査する手段は今回は入れていない
  （圧縮ファイルの展開は攻撃面を増やし、名前だけ当たるファイルは展開しても読まれない）。
- 固定設定はルールごとの許可リストを上流のまま残す。パスに基づくものは 2 つ: `github-pat`・`github-app-token` 等が
  `@octokit/auth-token/README.md` を除外、`.bb`・`.bbappend`・`.bbclass`・`.inc` で特定の行（`LICENSE`・`SRC` 等の代入）を除外。
  ファイル全体を飛ばすものではない（他のルールは検査する）ので欠けには数えていない。global の内容の許可リスト（`regexes`・`stopwords`）も残す。
- Trivy で数える依存定義ファイルは §3.2 の 13 種と pip の依存一覧の名前だけ。Java（`pom.xml`・`gradle.lockfile`・jar）・.NET・Dart・
  Elixir・Swift・Conan・Julia・conda 等のファイルは数えていない（実測していないため）。（後に AL-121 の再々レビューの対応で
  conda の `environment.yml`・`pom.xml`・`packages.config`・`build.gradle`・`*.csproj`・`*.gemspec` 等を実測し、扱いを変えた。
  `docs/evidence/AL-121-scanner-gaps.md` §10）`pyproject.toml`・`package.json`・`Pipfile`・
  `setup.py`・`requirements.in`・`constraints.txt` 等の入力側の定義も数えない。
- `requirements.txt` の中の版の固定が無い行（`flask`・`requests>=2.0`）は、他の行に固定があれば Results に出るので欠けにならない
  （その行の依存は検査されない）。全行が固定なしまたはコメントだけの `requirements.txt` は `not_parsed` として partial になる（数えすぎる側）。
- 本物の脆弱性 DB での実測はしていない（§3.3）。
- 同梱した設定ファイル自体を Gitleaks で検査すると、ルールの正規表現の文字列に 1 件当たる
  （`aws-amazon-bedrock-api-key-short-lived`、ファイルの 239 行目のそのルール自身の `regex`。実測）。上流は `gitleaks\.toml` のパスを既定の許可リストで
  外していたが、その `paths` ごと外したため。AEGIS 自身のリポジトリを検査対象にしたときだけ出る誤検知。
- レポートの「一部のみ（partial）」の行には、従来どおり DB の更新日時が付く（partial の理由が DB の鮮度でなくても付く。AL-013 以来の表示）。
- 欠けたファイルのパスは監査・DB に残さない（検査器・理由・件数だけ）。修正の確認（verify-run）の両側の run の監査には
  `scanner_coverage_gaps` を残していない（AL-085 と同じ制限。状態は partial、判定は不合格）。
