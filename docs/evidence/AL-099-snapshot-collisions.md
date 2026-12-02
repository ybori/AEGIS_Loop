# AL-099 スナップショットのパスの衝突と、検査器の飛ばしの残り（AL-094 F2〜F4・I5・I6） 記録

- 実施日: 2026-12-02 / 要件: FR05 FR06 NFR01 / テスト: T05 T06 / 依存: AL-081 AL-092 AL-094
- 判断: 2026-12-02 利用者「推奨で進めて」（[AL-099](../issues/AL-099.md)）。
- ブランチ: `claude/al-099-snapshot-collisions`（基点 `bdd73ae`）。コミットは指示によるもの。push・PR 公開はしていない。
- 環境: Python 3.13.18、Docker 29.9.3。固定イメージ Semgrep 1.187.0（`semgrep/semgrep@sha256:0c8dfa7a…`）・Gitleaks 8.30.1
  （`zricethezav/gitleaks@sha256:c00b6bd0…`）・Trivy 0.76.2（`ghcr.io/aquasecurity/trivy@sha256:8f6bb947…`）は、ローカルにあったものを
  `--pull never` で使った（取得していない）。Trivy の脆弱性 DB は既存の合成の空 DB（`tests/trivy_fake_db.py`）。
  Python の依存の追加・更新は無い（`uv sync --frozen`）。
- 読んだソース: Gitleaks v8.30.1 `sources/file.go`（`fileFragments`）・`sources/common.go`（`readUntilSafeBoundary`、`maxPeekSize`）。
  AL-094 で取得したもの（AL-092 と同じ版）を読んだ。リポジトリには入れていない。

## 1. 結論

| 指摘 | 状態 | 理由の語 |
|---|---|---|
| F2 名前の衝突（medium） | **修正**。run は partial、欠けとして記録・表示 | `path_collision`・`non_canonical_path`（書き出しの欠け） |
| F3 読み込みの区切りをまたぐ秘密値（low） | **修正**（最初は既存の試験の期待値が変わるため止めて報告し、承認を受けて配線した。§F3） | `long_line` |
| F4 Trivy の `-r`・`-c` の先（low） | **修正** | `include_not_followed` |
| I5 UTF-16・UTF-32 のテキスト（info） | **修正** | `wide_encoding` |
| I6 Python と見なされない名前（info） | **修正**（Semgrep が自分で読むものは数えない。足して読ませる方法は安全境界に反するので採らない） | `nonstandard_python_name` |

安全境界は緩めていない: 検査器の引数・隔離条件・イメージは不変。対象のファイル名を docker の引数に足していない。欠けは増えるだけで、
減る（合格になる）変更は無い。

## 2. 変更

| 対象 | 変更 |
|---|---|
| `apps/api/src/aegis_api/snapshot.py` | 書き出しの前に `_plan_paths` で、正規化の後に同じパスになる項目（2 つ以上）をどれも書き出さず `path_collision`、書き出す 2 項目の一方が他方の親ディレクトリになる（壊れた木の blob と tree の同名）ものも `path_collision`、それ以外で `normalize_path(path) != path` のものを `non_canonical_path` にする。書き出しは `O_CREAT|O_EXCL|O_NOFOLLOW`（上書きしない）。ファイルシステムが別の名前を同じ場所にした（大文字小文字を区別しない等）ら、先に書いた方も消して両方を `path_collision` にする（inode で特定）。制御ファイルの判定（`_is_control_file`）は正規化の前と後の両方の名前で行う。`info.files` に同じパスが 2 回入ることは無くなった。AL-098 の符号化の判定とは別の関数・別の位置（合流しやすくするため、パスの扱いだけを変えた） |
| `apps/api/src/aegis_api/reporting.py` | 新しい理由 6 つの平易な言い換え |
| `packages/adapters/src/aegis_adapters/coverage.py` | 理由の固定の語 4 つ（`long_line`・`wide_encoding`・`include_not_followed`・`nonstandard_python_name`）を `REASONS` に追加 |
| `packages/adapters/src/aegis_adapters/gitleaks_skips.py` | `wide_encoding`（I5）・`long_line`（F3）を `classify` に追加。`read_boundaries`・`splits_a_line`（F3 の写し）を追加 |
| `packages/adapters/src/aegis_adapters/trivy.py` | `_include_gaps`（F4）。`_dependency_gaps` に `include_not_followed` を追加。**Trivy の引数は不変** |
| `packages/adapters/src/aegis_adapters/semgrep.py` | `_nonstandard_python_files`（I6）。`paths.scanned` に無ければ `nonstandard_python_name`。**Semgrep の引数は不変** |
| scan worker・verify worker | 変更なし。スナップショットの `coverage_gaps`（AL-081）・検査器の `coverage_gaps`（AL-085）がそのまま効く（completed・verified にしない） |

## 3. 各指摘

### F2 名前の衝突

- 判定: `normalize_path` は `\` を `/` にし、`str.strip()` で前後の空白（`\x1c`〜`\x1f`・`\x85`・U+2028・U+3000 等も）を落とし、`posixpath.normpath` で
  畳む。正規化で値が変わる名前は、書き出すと Git の木の名前（Python が読み込む名前）と別の名前で検査されるので、衝突しなくても書き出さない。
- 衝突したときは、正規化で値が変わらない側（本物の可能性が高い）も書き出さない（指示どおり。どれが本物かを推測しない。run は partial）。
- 試験で見つけた追加の形（`git mktree` で作れる壊れた木）: 同じ名前の blob が 2 つ（以前は後の方が上書き、`skipped` は空）、同じ名前の blob と tree
  （以前は `NotADirectoryError` で書き出しが失敗し run は `failed`/`snapshot_failed`）。どちらも `path_collision`。
- 大文字小文字の衝突: 検査は Linux 上のスナップショット（大文字小文字を区別する）とコンテナで行うので、`App/x.py` と `app/x.py` は別のファイルとして
  両方検査される（検査器には関係しない）。ただしホストのファイルシステムが区別しない場合（macOS の既定等）は上書きが起きうるので、書き出しの
  `O_EXCL` で検出して両方を欠けにする（名前を小文字にする書き出し先で模した試験。実際の区別しないファイルシステムでは試していない）。

**実ツールでの前後**（`probe_snapshot_collision.py`・`test_probe_scan_collision.py`・`probe_control_trailing_space.py`。AL-094 の再現をそのまま実行）:

| 再現 | 前（`bdd73ae`） | 後 |
|---|---|---|
| 書き出し（`app/x.py`＋`app/x.py `、`app/y.py`＋`app\y.py`） | `files: [... 'app/x.py', 'app/x.py', 'app/y.py', 'app/y.py']`、`skipped: []`、中身は囮 | `files: ['app/__init__.py']`、4 件とも `path_collision` |
| 製品の検査 run（実 Semgrep＋実 Gitleaks、本物＋末尾に空白の囮） | `completed`・error_code なし・指摘 0・`not_scanned: []` | **`partial`・`snapshot_incomplete`**・`not_scanned`: 「書き出すと別のファイルと同じ場所になってしまうファイル（名前の重複） 2 件」 |
| 対照（囮なし） | `completed`・high 1 件 | `completed`・high 1 件（不変） |
| `.gitleaksignore `・`.semgrepignore `（末尾に空白） | 最上位に `.gitleaksignore`・`.semgrepignore` として書き出され、Gitleaks は `control_file` で partial | 書き出されない（`scanner_control_file`。設計上の除外）。Gitleaks・Semgrep とも success、指摘は従来どおり |

### F3 読み込みの区切り

- 写した読み方（`read_boundaries`）: 読み込みは bufio に残りがあればそれだけ、空なら 100,000 バイトを直接読む。末尾が改行 2 つを含む空白の並びなら
  そこで区切る。でなければ 1 バイトずつ先読みし（bufio は 4,096 バイトずつ埋める）、**改行 2 つ**（間は空白・タブ・CR だけ）で終わるか、
  先読みが 25,000 バイトに達するか、ファイルの終わりで区切る。AL-094 の「約 125,000 バイト」は最初の区切りで、2 番目以降は bufio の残りの分だけ
  短い（例: 125,000・153,672・182,344・211,016）。
- 実測（`probe_straddle_sim.py`、試験 `test_real_gitleaks_misses_secrets_straddling_the_copied_boundaries`）: 3 種の 400,000 バイトのファイル
  （改行の無い 1 行・空行の無い短い行・空行の多いコード）で、写しの区切りの最初の 4 つについて、またぐ位置（区切りの 10 バイト前）・前（200 バイト前）・
  後（5 バイト後）に秘密値を置いた 36 ファイル。**写しが「またぐ」とした 8 件だけが未検出、他の 28 件は検出**（36/36 一致）。
  **空行の無い短い行のファイル（大きなロックファイル・CSV 等）でも区切りは行の途中に来て、またぐ値は検出されない**（AL-094 は長い行だけを挙げていた）。
  空行の多いコードでは区切りは空行の後に来る（行の途中にならない）。
- 判定（`splits_a_line`）: 区切りの直前が改行でなければ「行の途中」。改行の直後の区切りは、1 行に収まる秘密値をまたがない。
- **最初の段階で配線しなかった理由（止めて報告）**: `classify` に `long_line` を入れると、既存の試験
  `tests/integration/test_gitleaks_trivy_gaps_docker.py::test_real_gitleaks_skips_match_the_recorded_table` の期待値
  `(("archive", 18), ("binary", 41))` が `(("archive", 18), ("binary", 41), ("long_line", 4))` に変わる（実際に配線して実行し、この 1 件だけが
  失敗することを確かめてから戻した。Gitleaks・scan worker 関係の他の 270 件は不変）。原因は表の `LATE_CHUNKS` の 4 ファイル
  （`late_shifted`・`late_after_newline`・`newline_in_peek`・`no_newline_text`）で、どれも 125,000 バイト目の区切りが行の途中に来る
  ＝まさに F3 の状態。「行の長さが 100,000 バイトを超える」という AL-094 の案でも 2 件以上が当たり、期待値は変わる。指示
  （既存のフィクスチャの結果が変わるなら試験を直さずに止めて報告）に従った。
- **判断（2026-12-02）**: 調整役から「配線する」。利用者の常設の指示「推奨で進めて」の範囲とされた。既存の試験の変更は、新たに検出した
  実際の欠け `("long_line", 4)` を期待値に足すだけ（より厳しくなる。緩めない）なので許される、との判断。
- 配線: `gitleaks_skips.classify` の `wide_encoding` の後に
  `elif size > HEAD_BYTES and splits_a_line((root / rel).read_bytes()): out[rel] = coverage.REASON_LONG_LINE`。
  既存の試験 `test_real_gitleaks_skips_match_the_recorded_table` は、`coverage_gaps` の期待値に `("long_line", 4)` を足し、同じ欠けを文で表した
  注記の期待値（件数の合計と内訳）を合わせた。他の行は変えていない。
- **副作用**: 空行の無い 125,000 バイト超のファイル（大きな `package-lock.json` 等のロックファイル・縮小された JS・CSV 等）を含むリポジトリでは、
  Gitleaks が partial になり、run は completed にならない。正直な欠けである（実際に、区切りをまたぐ秘密値は検出されない）。
- 実ツールでの前後（`probe_gitleaks_straddle.py`。AL-094 の再現。開始位置 50,000・124,980・124,990・125,000・200,000 の 5 ファイル）:
  前は `success`・欠けなし（124,980・124,990 は未検出）。後は **`partial`・`(("long_line", 5),)`**（検出の有無は前後で同じ）。

### F4 Trivy の `-r`・`-c` の先

- 判定: `requirements.txt`（Trivy が読む名前）と、読まない名前の依存一覧（`unsupported_name`）の各行から `-r`・`-c`・`--requirement`・
  `--constraint`（`-rfile`・`--requirement=file` の形、行末の `\` の継続、`#` のコメントを含む）の参照を数え（中身は解釈しない）、読み込む側の
  ファイルからの相対で解決する。Trivy が自分で読む（Results にある）ファイル・既に `unsupported_name`/`not_parsed` で数えたファイル・中身の無い
  ファイルは数えない。先のファイルの参照も辿る（循環は止まる）。存在しない・URL・絶対パス・スナップショットの外・値の無い参照も 1 件と数える。
- 実ツールでの前後（`probe_trivy_include.py`）: 前は `success`・欠けなし（Results は `requirements.txt` の `requests==2.19.0` だけ）。
  後は **`partial`・`(("include_not_followed", 2),)`**（`base.txt`・`constraints.txt`）。`--list-all-pkgs` で Trivy が先のパッケージ
  （`flask==0.12`）を読まないことを試験でも確かめた。対照（`-r` の無い `requirements.txt`）は `success` のまま。

### I5 UTF-16・UTF-32

- 判定（`wide_encoding`、先頭 100,000 バイト）: NUL が 8 個未満なら当たらない（ASCII の秘密値を UTF-16/32 で書けば 1 文字ごとに NUL を含む。
  Gitleaks の規則が当たる最短の値より少ない）。BOM があればその符号化で、無ければ UTF-32 として厳密に復号できるか・NUL が偶奇の一方に 9 割以上
  偏るか（UTF-16）で候補を決め、復号した文字の 95% 以上が表示できる文字・空白なら当たり。binary の判定の後に行う。
- 実ツールでの前後（`probe_wide_encoding.py`）: UTF-16 LE/BE（BOM 有無）・UTF-32 LE（BOM 有無）/BE・日本語を含む UTF-16 の 8 ファイルは、
  前後とも実 Gitleaks で**未検出**。前は `success`・欠けなし、後は **`partial`・`(("wide_encoding", 8),)`**。UTF-8（BOM 有無）・PNG（tEXt に値）は
  前後とも検出され、欠けにしない。`FF FE` の後が ASCII のファイル（AL-092 の表の `latin1`。実 Gitleaks は検出する）・NUL を 2 つ含むテキスト・
  OLE の先頭と NUL の続くファイルも欠けにしない（既存の表は不変）。

### I6 Python と見なされない名前

- 実 Semgrep 1.187.0 の振る舞い（`probe_semgrep_names.py`）:

| ファイル | 権限 | 検査されたか |
|---|---|---|
| `app/main.py` | 0644 | はい |
| `bin/tool_exec`（`#!/usr/bin/env python3`） | 0755 | はい |
| `bin/tool_py`（`#!/usr/bin/python`） | 0755 | はい |
| `bin/tool.sh`（`#!/usr/bin/env python3`） | 0755 | はい |
| `bin/tool_noexec`（`#!/usr/bin/env python3`） | 0644 | いいえ |
| `bin/tool_py311`（`#!/usr/local/bin/python3.11 -u`） | 0755 | いいえ |
| `app/gui.pyw`・`app/legacy.py3`・`app/Upper.PY`・`app/Mixed.Py`・`app/stub.PYI` | 0644 | いいえ |

- 対応: 検査対象に加えるには対象のファイル名を Semgrep の引数に足す必要があり、固定の引数テンプレート（対象由来の文字列を docker の引数に使わない）に
  反するので採らない。Semgrep が自分で読むもの（実行権限のある `python`・`python3` のシバン。スナップショットは 100755 を 0755 で書き出す）は
  `paths.scanned` に出るので欠けにしない。それ以外の `.pyw`・`.py3`・大文字小文字だけが違う `.py`/`.pyi`・先頭の行が `#!` で `python` を含む
  ファイルが `paths.scanned` に無ければ `nonstandard_python_name`。
- 実ツールでの前後（`probe_semgrep_targets.py`）: 前は `success`・欠けなし。後は **`partial`・`(("nonstandard_python_name", 4),)`**
  （AL-094 の probe は `bin/tool` を 0644 で置いていたので 4 件）。対照（`.py`・シェルのシバン・README）は `success` のまま。

## 4. 試験

| ファイル | 内容 | マーカー |
|---|---|---|
| `tests/integration/test_snapshot_collisions.py`（新規、28 件） | F2: 7 種の名前（末尾・先頭の空白、`\`、タブ、`\x1c`、U+3000、NEL）の衝突でどちらも書き出さない・3 者の衝突・単独の正規化で変わる名前（5 種）・途中の空白と ASCII 以外の名前は不変（対照）・制御ファイルの正規化後の名前（6 種）・`git mktree` の同名 2 blob・blob と tree の同名・`app ` と `app/` の中の本物・ファイルシステムの同一視（模した書き出し先）。検査 run（決定的な検査器）: 衝突・正規化で変わる名前で partial・監査・レポート、対照は completed | safety |
| `tests/contract/test_al099_scanner_gaps.py`（新規、48 件） | F3: 実測した区切りの位置（3 種）・`splits_a_line` の 9 例・安全な区切り・`classify`（縮小された JS・空行の無い CSV は `long_line`、空行の多いコード・100,000 バイト以下は数えない）・アダプター。I5: 当たる 8 種・当たらない 10 種・`classify`・アダプター（partial・注記・パスなし）・binary が先。F4: 6 件の数え方・解決と重複の除外（14 行）・循環・not_parsed との併記・対照。I6: 6 件・一覧なし・対照。理由の語が `REASONS` とレポートの言い換えにあり、監査の再マスクで消えない | safety |
| `tests/integration/test_al099_gaps_docker.py`（新規、10 件） | 実ツール: F2 の検査 run（2 種の囮で partial、対照 completed、末尾に空白の制御ファイル）・F3 の写しと実 Gitleaks の一致（36 ファイル）・I5・F4（`--list-all-pkgs` を含む）・I6（11 ファイル）・対照 | なし（Docker が無ければ skip。判定は上の safety の試験が保証） |

- 失敗する試験を先に書いた: F2 の試験は実装の前に 26 件失敗することを確かめた。検査器の契約試験は、検査器・レポートの実装を元に戻した状態で
  46 件中 40 件が失敗することを確かめた（通った 6 件は対照。F3 の `classify` の 2 件は配線の判断の後に足した）。
- 既存の試験は、F3 の判断に従って `test_real_gitleaks_skips_match_the_recorded_table` の期待値（欠けの組と注記）だけを変えた。他は変えていない。
- 全体の結果は §6。

## 5. 再現手順

```bash
uv sync --frozen
uv run pytest -q tests/integration/test_snapshot_collisions.py tests/contract/test_al099_scanner_gaps.py
uv run pytest -q -rs tests/integration/test_al099_gaps_docker.py   # Docker と固定イメージ（取得しない）
scripts/check-python.sh -q -rs
```

F2 の最小の再現（AL-094 と同じ。後は `[]` ではなく 2 件の `path_collision`）:

```python
sha = commit_raw_paths(repo, {b"app/x.py": b"REAL\n", b"app/x.py ": b"DECOY\n"})
info = export_snapshot(repo, sha, snap)
print(info.files)  # []
print(info.skipped)  # [('app/x.py', 'path_collision'), ('app/x.py ', 'path_collision')]
```

## 6. 全体の試験

`scripts/check-python.sh -q -rs`: F3 の配線の前は **4594 passed, 16 skipped**（10 分 13 秒）、配線の後は **4596 passed, 16 skipped**（10 分 29 秒。増えた 2 件は F3 の契約試験）。どちらも `safety tests: no skips`、終了コード 0。
skip の内訳はすべて環境によるもので、この変更とは関係しない: Bandit のイメージが未ビルド 7 件・Opengrep のイメージが未ビルド 8 件・
`test_trivy_docker.py` の脆弱性 DB の取得の失敗 1 件（ネットワーク）。AL-099 の実ツールの試験 10 件は skip せずに通った。
`ruff check`・`ruff format --check`・`mypy`（125 ファイル）はすべて問題なし。

## 7. 既知の制限

- F3 により、空行の無い大きなファイル（ロックファイル・縮小された JS・CSV）を含むリポジトリは Gitleaks が partial になる（§F3 の副作用）。
- F3 の判定は 1 行に収まる秘密値だけを扱う。改行の直後の区切りで、複数行にまたがる値（PEM の秘密鍵等）が分かれる場合は数えない（Gitleaks の設計）。
- I5: 先頭 100,000 バイトだけで判定する（途中から UTF-16 になるファイルは数えない）。NUL が 8 個未満の UTF-16 のテキスト（ASCII を含まない）は
  数えない（ASCII の秘密値を含みえないため）。UTF-16 の Python のコード等、他の検査器での扱いは対象外（F1 は AL-098）。
- I6: Bandit・Opengrep の突き合わせには `nonstandard_python_name` を入れていない（Semgrep は既定で必ず動くので run は partial になる）。
  `.pyx` 等の Python 以外の言語の拡張子は対象外。シバンは先頭 256 バイトの最初の行だけを見る。
- F4: `-e`（editable）・ローカルのパス・`--find-links` 等、`-r`・`-c` 以外で依存を足す書き方は数えない。`${VAR}` を含む参照は解決できない参照として
  数える。`pyproject.toml`・`setup.py`・`requirements.in` を数えない点は AL-092 の既知の制限のまま。
- F2: 大文字小文字を区別しないファイルシステムの上での書き出しは、名前を小文字にする書き出し先で模して試験した（実際の macOS 等では試していない）。
  Unicode の正規化（NFD 等）で同一視するファイルシステムでも同じ `O_EXCL` の検出が働くはずだが、試していない。
- 理由の判定は推定である（検査器は飛ばした理由を出力しない）。版を上げるときは §3 を再実測する。
