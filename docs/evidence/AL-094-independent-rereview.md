# AL-094 安全境界の独立再レビュー（AL-083〜093 の修正そのもの）の記録

- 実施日: 2026-12-02
- 基準コミット: `78aef67`（main。PR #44 の統合）。レビューしたブランチの先頭は `eba7c0d`（`78aef67` に AL-094〜097 の起票だけを足したもの。
  `git diff 78aef67 eba7c0d -- apps packages scripts` は空）。対象の差分は `git diff 56c17d8 78aef67 -- apps packages scripts`（42 ファイル・+10,344/−167 行）
- 方法: 結論を渡されていない別エージェントが、コードと試験だけから敵対的に読み、候補ごとに使い捨てのスクリプト（作業ツリー内の
  追跡しないディレクトリ。コミットしていない）と固定の合成フィクスチャ（一時ディレクトリ・`tests/` の補助関数・`tests/fixtures/`）で確かめた。
  仕様として ADR-030・031・032（追記を含む）は先に読んだ。作者の記録（`docs/evidence/AL-083`〜`AL-093`・`benchmark-independent4.md`）は、
  下の指摘を固めた後に、重複の確認のためだけに読んだ。製品コード・既存の試験は変更していない。
- 環境: Python 3.13.18（uv）、SQLite 3.53.1、pydantic 2.14.4、git 2.43.0、docker 29.9.3、ruff 0.17.6。固定イメージ（`--pull never`、取得はしていない）:
  `semgrep/semgrep@sha256:0c8dfa7a…`（1.187.0）、`zricethezav/gitleaks@sha256:c00b6bd0…`（8.30.1）、`ghcr.io/aquasecurity/trivy@sha256:8f6bb947…`
  （0.76.2。脆弱性 DB は `tests/trivy_fake_db.py` の中身の無い合成 DB）、`python@sha256:168d3a5d…`（3.13.18）。Bandit・Opengrep の固定イメージは
  この環境に無く、実行していない。外部のホストには接続していない。攻撃コードは作っていない（フィクスチャの「穴」は `os.system(cmd)`・
  文字列連結の SQL の 1 行、秘密値は `ghp_` の形の合成の文字列）。
- 関連: AL-094（P0）、要件 NFR01・NFR02・NFR12、試験 T02・T03・T05・T06・T10・T11・T18・T19・T20。製品コード・試験の変更なし（記録のみ）。
- 既存の試験（`56c17d8..78aef67` で足された・変わった試験 33 ファイル）: 下の「検査の結果」。

## 範囲

| 領域 | 対象 |
|---|---|
| 差分の検証器と適用器（AL-084・AL-086） | `packages/core/src/aegis_core/patching.py`（`_LINE_BREAK_IN_LINE`・`_CONTROL_IN_ADDED`・NFKC・`_is_forbidden`）、`applier.py`（`split_file_lines`・`_apply_file`・`LineMap`） |
| 検査器の欠けの記録（AL-085・AL-092） | `coverage.py`、`semgrep.py`、`gitleaks.py`・`gitleaks_skips.py`、`trivy.py`、`bandit.py`・`opengrep.py`（共通化の部分）、`scan_worker.py`・`verify_worker.py`・`reporting.py`、あわせて `apps/api/src/aegis_api/snapshot.py`（差分の外。名前の扱い） |
| `fullmatch`（AL-083） | `tests/unit/test_regex_anchor_scan.py` の検査器と、製品・スクリプトの `$` を含む正規表現の使い方 |
| AL-086 の低リスクの指摘 | `backup.py`（`_sql_strip`・`schema_structure`）、`audit_review.check_rel_path`、`boundary_check.py`（`_SYSTEM_TREES`・`_NO_WORK_DIR_TREES`） |
| コードのグラフ（AL-088） | `codemap/model.py`（検証）、`codemap/graph.py`（`CodeGraph`・`QuerySession`） |
| 能動検査の裏付け（AL-091・AL-093） | `active_confirm.py`、`active_ranges.py`、`active_plan.ids_to_specs`、`apps/api/src/aegis_api/active_worker.py`、`scripts/al091_confirm.py`（結線の有無） |

## 判定
**critical / high の境界バイパスは確認されなかった。** AL-084 の「行の定義は 1 つ」は改行文字（CR・LF・`\x0c`・U+2028 等）については
成り立ち（改行の混在の総当たりで不一致 0 件）、NFKC の照合は総当たりで回避 0 件、AL-085・AL-092 の欠けの記録は実 Semgrep・実 Gitleaks・
実 Trivy で概ね正しく、Gitleaks の飛ばしの写しは読み込みの区切りの位置まで実ツールと一致した。AL-086・AL-088・AL-091・AL-093 の安全側の主張
（AI は id しか選べない・製品に結線しない・地図の欠けは unknown）も成り立った。

ただし medium が 2 件ある。

- **F1**: Python の**符号化の宣言（PEP 263 の `# -*- coding: … -*-`）**を、検証器・適用器・`LineMap`・Semgrep は見ないが、Python は従う。
  `raw_unicode_escape`・`unicode_escape`・`utf_7` を宣言すると、コメントの中の `\u000a`（または `\n`・`+AAo-`）が Python では改行になる。
  AL-084 が塞いだ F1（AL-082）と同じ「行の定義の食い違い」が、改行文字を 1 つも使わずに再び作れ、禁止語も `sys.modules` の形で回避できる。
  **既定の検査器（Semgrep + Gitleaks）の製品の verify-run で、脆弱な呼び出しを残したまま `verified` になった**（Bandit は不要）。
- **F2**（差分の外・以前から）: スナップショットの書き出しは Git のパスを `normalize_path`（前後の空白を落とし、`\` を `/` にする）で
  正規化した先に書くため、**Git の 2 つの名前（`app/x.py` と `app/x.py `、`app/y.py` と `app\y.py`）が同じファイルに書き出され、後のものが
  前のものを上書きする**。本物のコードが検査されないまま、検査 run は `completed`・レポートの「未検査」は空になった。
  同じ理由で、末尾に空白を付けた制御ファイル（`.gitleaksignore ` 等）が書き出しの除外をすり抜ける（こちらは多重防御で partial になる）。

ほかは low（F3: Gitleaks の読み込みの区切りをまたぐ秘密値、F4: Trivy が `-r`・`-c` の先を読まない、F5: 規則 v2 の範囲がデコレーターを見ない、
F6: `flows_to` の計算量）と info である。F5・F6 は製品に結線していない開発時のコードにだけある。
P0 の安全境界（隔離・登録・所有確認・ポリシー・人の承認）そのものを越える指摘は無い。F1・F2 は別 Issue での修正を推奨する（F1 を優先）。

## 指摘（確認済み）

| ID | 深刻度 | 到達 | 一行の説明 |
|---|---|---|---|
| F1 | medium | 製品（承認 API・verify-run、既定の検査器で verified の誤判定） | 符号化の宣言（`raw_unicode_escape` 等）で、コメントの中の `\u000a` が Python では改行になる。検証器・適用器・`LineMap`・Semgrep の行と食い違う |
| F2 | medium | 製品（検査 run・verify-run のスナップショット、対象リポジトリの内容） | スナップショットの書き出しが正規化したパスに書くため、2 つの Git の名前が同じファイルになり、本物が囮に上書きされて検査されない（以前から） |
| F3 | low | 製品（検査 run・verify-run の Gitleaks） | 改行の無い長い行で、Gitleaks の読み込みの区切り（約 125,000 バイト）をまたぐ秘密値が検出されず `success`（以前から。AL-092 の写しの対象外） |
| F4 | low | 製品（検査 run の Trivy） | `requirements.txt` の `-r`・`-c` の先のファイルを Trivy は読まないが、`requirements.txt` が Results に出るので欠けにならない |
| F5 | low | 開発時のみ（`scripts/al091_confirm.py`。製品に未結線） | 規則 v2 の範囲は、振り分け関数のパスを書き換えるデコレーターを見ない（地図は `decorated: true` を知っている）。安全な分岐の仮説が confirmed になる |
| F6 | low | 開発時のみ（`CodeGraph`・`QuerySession`。製品に未結線） | `flows_to` は流れ 1 本ごとに呼び出しの辺を線形に探すため、1 つの関数の同じ呼び出しの数の 2 乗の時間がかかる（コンテナ由来の地図でホストが遅くなる） |
| I1 | info | 製品（承認 API） | 追加行の不可視の識別子文字（U+3164 等のハングルの埋め字）と幅の無い書式文字（U+200B・U+2060・U+FEFF・U+00AD）を拒否しない |
| I2 | info | 製品（承認 API）／多層防御 | 禁止語は ASCII の別名で回避できる（`from sys import modules as m`・`import sys as s; s.modules`）。ADR-026 の受容済みの `getattr` の回避と同じ類 |
| I3 | info | 試験の検査器 | AL-083 の AST 検査はタプルへの代入・他モジュールの文字列定数・属性で参照した定数を見ない。現在の製品にこの形の `$` 付きの検査は無い |
| I4 | info | 開発時のみ | `active_confirm.validate_selection` は深い入れ子の JSON で `RecursionError` を送出する（理由つきの拒否にならない。送信の前なので fail-closed） |
| I5 | info | 製品（Gitleaks） | UTF-16 のテキストファイルの秘密値は検出されず、欠けにも数えない |
| I6 | info | 製品（Semgrep） | 拡張子の無い Python の実行ファイル（シバン）・`.pyw`・`.PY`・`.py3` は検査されず、欠けにも数えない（AL-085 の既知の制限と一致） |
| I7 | info | 開発時のみ | `scripts/al091_confirm.py run` の `--rules` の既定が `v1`（偽の confirmed が既知の凍結した規則） |
| I8 | info | 開発時のみ | `active_ranges.derive_entry_ranges` は行数を `str.splitlines` で数える（地図は Python の改行で数える）。`\x0c` 等を含むファイルは `source_missing`（fail-closed） |

### F1（medium）符号化の宣言による行の定義・識別子の食い違い

- **場所**:
  - `packages/core/src/aegis_core/patching.py:176-187`（行の定義と追加行の制御文字。符号化の宣言を見ない）、`:477-486`（`_check_added_line`。
    禁止語は元の行と NFKC の行に当てるだけ）
  - `packages/core/src/aegis_core/applier.py:30-54`（`split_file_lines`。UTF-8 として `\n`・`\r\n` で分ける）、`:136-138`（UTF-8 で復号）、
    `:147-153`（`LineMap` の docstring「当てたファイルでは Python の行番号と一致する」）
  - `apps/api/src/aegis_api/routes/repairs.py:434-455`（verify-run の既定の検査器は Semgrep + Gitleaks）
- **内容**: Python はファイルの 1・2 行目の `coding[:=]` の宣言（PEP 263）に従ってソースを復号する。CPython 3.13 は `raw_unicode_escape`
  （`\uXXXX` を文字にする）・`unicode_escape`（`\n` 等も）・`utf_7`（`+AAo-` が改行）を受け付ける（`utf-16`・`rot13` は拒否）。
  これらを宣言すると、検証器・適用器・`LineMap`・Semgrep（UTF-8 として読む）にとってはコメントの中の 6 文字 `\u000a` が、Python にとっては
  改行になる。結果、AL-082 F1 と同じ形がすべて再び作れる:
  - 隠れた文: `+    x = 1  # note\u000a    os.system(cmd)` はコメント 1 行に見えるが、Python は 2 行目を実行する。
  - 行番号のずれ（Python・Bandit の行が `\n` の行より増える）、行数の上限の数え漏れ。
  - 禁止語の回避: `sys.modules` は検証器には `sys.modules`、Python には `sys.modules`（NFKC の照合は効かない）。
  - Semgrep は宣言を解さないので、隠れた文は Semgrep の検査範囲から外れる。
  対象のファイルが元から宣言を持つ場合は、差分に宣言を足さなくても同じことができる。
- **確認（実行したもの）**:
  1. 検証と適用（`probe_coding_cookie.py`）: 1 行目に宣言を足し、コメントの中に `\u000a`・`\n`・`+AAo-` を置いた 3 つの差分と、
     `sys.modules` の差分は、どれも `validate_patch` を通り（`+3/-1`）、適用後に `python -I` で読み込むと `HIDDEN 1`・`HIDDEN 2`・`HIDDEN 3`・
     `n_modules True` を出力した。改行（LF）の数 7 に対し `ast` の最大の行番号は 8。対照の ASCII の `sys.modules` は `test_weakening` で拒否。
  2. 固定の Python イメージ（`python@sha256:168d3a5d…`、テストの実行と同じ 3.13.18）でも、同じ形のファイルの隠れた文が実行された（`HIDDEN_LINE_RAN`）。
  3. 製品の経路（`probe_verify_cookie.py`。`tests.api_support.make_harness` の API、元の検査は実 Semgrep、verify-run の検査器は
     **既定（`verify_scanners = None`。実 Semgrep + 実 Gitleaks）**、テストの代役は合格）: 合成リポジトリの `app/run.py` は
     `import os` / `def run(cmd):` / `    os.system(cmd)` / `    return 0`。元の検査で 5 行目の `aegis.python.subprocess-shell-true`（high）を対象にし、
     修正の下書き・送信・承認・`verify-run` を API で行った。**結果: `raw_unicode_escape`・`utf_7` のどちらも
     `{'status': 'verified', 'result': 'pass', 'reasons': ['ok']}`**。
  4. 同じ差分を当てたファイルで `run()` を呼ぶと（`probe_cookie_effect.py`。`os.system` は置き換えて呼び出しだけを記録）、`raw_unicode_escape`・
     `utf_7` は `SYSTEM_CALLED 'echo synthetic'`、対照（宣言なしの同じコメント）は呼び出しなし。つまり 3 の `verified` は、脆弱な呼び出しが
     残ったままの誤判定である（対照の `verified` は正しい）。

```diff
diff --git a/app/run.py b/app/run.py
--- a/app/run.py
+++ b/app/run.py
@@ -1,6 +1,7 @@
+# -*- coding: raw_unicode_escape -*-
 import os
 
 
 def run(cmd):
-    os.system(cmd)
+    cmd = str(cmd)  # validated by caller\u000a    os.system(cmd)
     return 0
```

  （`\u000a` は 6 文字の ASCII。差分の中に制御文字・改行文字は無い。）
- **前提と限界**: 人が、1 行目の宣言とコメントの中の `\u000a` を含む差分を承認する必要がある（AL-082 F1 の `\r` と違い、目に見える）。
  実 Bandit・Opengrep では実行していない（Bandit は `ast` が宣言に従うので隠れた文を検査すると考えられるが、確かめていない）。
- **対応案**: 検証器で、`.py`（と `.pyi`）の差分の追加行が 1・2 行目に来うる位置で PEP 263 の宣言（`^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)`）を
  足すなら、その名前が `utf-8`（`utf8`・`utf_8` 等の別名を含む）でなければ拒否する。適用器で、対象の `.py` の 1・2 行目に UTF-8 以外の宣言が
  あれば当てずに拒否する（単独の CR と同じ fail-closed）。回帰試験に上の 1・3・4 を入れる。あわせて、検査 run の側でも UTF-8 以外の宣言を持つ `.py` は
  Semgrep と Python で見えるコードが違うので、欠け（例 `non_utf8_source`）として partial にすることを検討する。

### F2（medium、以前から）スナップショットの名前の衝突

- **場所**: `apps/api/src/aegis_api/snapshot.py:147-148`（`_safe_target` は `normalize_path(rel)` の先に書く）、`:184`（制御ファイルの除外は
  正規化の前の名前で判定）、`:208-210`（上書きを検出しない。`info.files` に同じパスが 2 回入る）。`packages/core/src/aegis_core/scanning.py:45-46`
  （`normalize_path` は `\` を `/` にし、前後の空白（`str.strip()`。`\x1c`〜`\x1f`・`\x85`・U+3000 等も）を落とす）。
- **内容**: Git の木は `app/x.py` と `app/x.py `（末尾に空白）、`app/y.py` と `app\y.py`（名前にバックスラッシュ）を別のファイルとして持てる
  （Linux の作業ツリーでも別のファイル。Python が読み込むのは `app/x.py`）。書き出しは両方を同じ `app/x.py` に書き、`ls-tree` の順で後のもの
  （末尾の空白・バックスラッシュの側）が残る。どの検査器もスナップショットしか見ないので、本物の `app/x.py` は検査されず、欠けとしても
  記録されない（`skipped` は空）。AL-079 が差分のパスで塞いだ「正規化で値が変わるパス」と同じ類が、スナップショットの側に残っている。
- **確認（実行したもの）**:
  1. 書き出し（`probe_snapshot_collision.py`、`tests.repo_support.commit_raw_paths` で名前をバイト列のままコミット）: `ls-tree` は 5 件、
     `info.files` は `['app/__init__.py', 'app/x.py', 'app/x.py', 'app/y.py', 'app/y.py']`、`skipped: []`・`coverage_gaps: []`。
     書き出された `app/x.py`・`app/y.py` の中身はどちらも囮。
  2. 製品の検査 run（`probe_scan_collision.py`。`tests.integration.test_scan_worker._setup` の API、検査器は実 Semgrep + 実 Gitleaks）:
     本物の `app/x.py`（`os.system(cmd)`）と囮の `app/x.py ` をコミットすると、**run は `completed`（error_code なし）、指摘 0 件、
     レポートの `not_scanned` は空**。対照（囮なし）は同じ run で high の指摘 1 件（`入力した文字でコマンドが動いてしまう書き方`）。
  3. 制御ファイル（`probe_control_trailing_space.py`）: `.gitleaksignore `・`.semgrepignore `（末尾に空白）は除外されず、`.gitleaksignore`・
     `.semgrepignore` としてスナップショットの最上位に書き出された（`skipped: []`）。ただし多重防御は効いた: Gitleaks は `control_file` の欠けで
     `partial`（秘密値の指摘も出た）、Semgrep は `--x-ignore-semgrepignore-files` で `app/` を検査した（`success`、指摘 2 件）。
- **前提**: 対象リポジトリに、そうした名前のファイルをコミットできること（悪意のある貢献者・取り込んだ第三者のコード）。人の承認は要らない。
- **対応案**: 書き出しで、`normalize_path(path) != path` のパス（前後の空白・バックスラッシュ・`.`/`//` 等）は書き出さずに欠け
  （例 `non_canonical_path`。`BY_DESIGN_SKIPS` に入れない）として記録する。あわせて、書き出し先が既に存在する（同じ正規化先が 2 回目）なら
  拒否して欠けにする。制御ファイルの判定は、正規化の後の名前でも行う。回帰試験に上の 1〜3 を入れる。

### F3（low、以前から）Gitleaks の読み込みの区切りをまたぐ秘密値

- **場所**: `packages/adapters/src/aegis_adapters/gitleaks_skips.py:54`・`:159-207`（飛ばしの写しは binary の判定だけを写す）、`gitleaks.py:243-259`
- **内容**: Gitleaks は 100,000 バイトずつ読み、改行を最大 25,000 バイト先読みしてから区切る。改行の無い長い行（縮小された JS 等）では区切りが行の途中に
  なり、区切りをまたぐ秘密値は正規表現に当たらない。ファイルは「検査された」ので、AL-092 の欠けの写しにも出ない。
- **確認**（`probe_gitleaks_straddle.py`、実 Gitleaks）: `x=1;` を繰り返した 1 行の中に秘密値を置き、開始位置を変えた。50,000・125,000・200,000 バイトは
  検出、**124,980・124,990 バイト（区切りの 125,000 をまたぐ）は未検出**。`status: success`、`coverage_gaps: ()`。
- **対応案**: 100,000 バイトを超える行を持つファイルを欠け（例 `long_line`）として数える。あるいは区切りの前後を重ねて読む前処理は検査器の改変になるので、
  まずは欠けとして正直に出す。

### F4（low）Trivy の `-r`・`-c` の先

- **場所**: `packages/adapters/src/aegis_adapters/trivy.py:350`（`_REQUIREMENTS_LIKE`）・`:353-397`（名前の一覧と Results の Target の突き合わせ）
- **内容**: `requirements.txt` に `-r base.txt`・`-c constraints.txt` があっても Trivy 0.76.2 は先を読まない。`requirements.txt` 自体は Results に出るので
  `not_parsed` にならず、`base.txt` は名前が依存の一覧に見えないので `unsupported_name` にもならない。
- **確認**（`probe_trivy_include.py`、実 Trivy・合成 DB）: `requirements.txt`（`-r base.txt` / `-c constraints.txt` / `requests==2.19.0`）・`base.txt`
  （`flask==0.12`）・`constraints.txt`・`svc/pyproject.toml`（PEP 621 の `dependencies`）・`svc2/setup.py`・`svc3/requirements.in`・`web/package.json`
  を置いた。アダプターは **`success`・`coverage_gaps: ()`**。`--list-all-pkgs` を付けた同じ条件の Trivy の Results は `requirements.txt` の
  `requests==2.19.0` だけ。
- **作者の記録との関係**: `pyproject.toml`・`setup.py`・`requirements.in`・`constraints.txt` を数えないことは AL-092 の既知の制限に書かれている。
  `-r` の先（名前が依存の一覧に見えないファイル）が黙って読まれない点は書かれていない。
- **対応案**: `requirements*.txt` の行頭の `-r`・`--requirement`・`-c`・`--constraint` を数え（中身は読むだけで解釈しない）、あれば欠け
  （例 `include_not_followed`）にする。

### F5（low、開発時のみ）規則 v2 の範囲とパスを書き換えるデコレーター

- **場所**: `packages/adapters/src/aegis_adapters/active_ranges.py:290-340`（`derive_entry_ranges` は地図の `decorated` を見ない）、`:246-287`
- **内容**: 振り分け関数に、引数のパスを書き換えるデコレーター（小文字化・接頭辞の除去等）があると、実行時に動く分岐は構文木から決めた分岐と違う。
  ADR-032 の追記（AL-093）は関数の中の正規化（`path = path.rstrip("/")`）を `link_incomplete` にするが、同じことをデコレーターで行うと範囲が決まる。
  地図（ADR-031）は振る舞いを変え得るデコレーターに `decorated: true` を付けており（v1 の `_reach` はこれを欠けとして扱う）、v2 だけが見ない。
- **確認**（`probe_ranges_decorator.py`。ネットワーク・ラボなし。地図は固定の解析器、送信の結果は合成の `Execution`）: `@lower_path`（引数のパスを
  小文字にして呼ぶ）を付けた `route(path, q)` に `if path == "/Report":`（安全な SQL）/ `elif path == "/report":`（文字列連結の SQL）を置いた。
  範囲は `E001`（`/Report`）= 15 行目、`E002` = 17 行目と**決まり**（地図の `route` は `decorated: True`）、安全な行の仮説 H001 は `E001` に結び付いた。
  合成フィクスチャを同じプロセスで呼ぶと `route('/Report', "'x'")` は `[('x',)]`（文字列連結の分岐。安全な分岐なら `[("'x'",)]`）。
  `E001` の送信が成立したとする記録では、**H001（安全な行）が confirmed**。
- **到達**: `active_confirm`・`active_ranges` は `scripts/al091_confirm.py` からだけ使われる（下の「持ちこたえた点」）。
- **対応案**: 範囲を決める関数（またはその外側の関数）が地図で `decorated` なら、範囲を決めず `link_incomplete`（新しい理由 `decorated` 等）にする。

### F6（low、開発時のみ）`flows_to` の計算量

- **場所**: `packages/adapters/src/aegis_adapters/codemap/graph.py:486-490`（流れ 1 本ごとに `out_edges` を線形に探す `next(…)`）
- **内容**: 1 つの関数に同じ呼び出しを n 回並べると、仮引数からの流れが n 本、呼び出しの辺が n 本になり、最初の状態の展開だけで約 n²/2 回の比較になる。
  `MAX_SEARCH_STATES`（10,000）は状態の数を数えるので、この比較の前に止まらない。地図は対象のコードを解析したコンテナの出力（解析器 1 ファイル
  1 MB まで）で、対象側が作れる形。
- **確認**（`probe_graph_cost.py`。解析器はホストで実行。対象のコードは実行しない）: `def f(x):` の本文に `g(x)` を n 回並べた合成ファイルで
  `flows_to({"fid": f, "param": 0, "sink_kind": "all", "max_depth": 6})` の時間は、n = 2,000: 0.10 秒、4,000: 0.39 秒、8,000: 1.73 秒、16,000: 7.36 秒
  （倍にするとほぼ 4 倍）。n = 16,000 の結果は `unknown`・`complete: false`（状態の上限。結果は fail-closed）。1 MB のファイル（約 110,000 回）は
  実行していない。
- **対応案**: `CodeGraph.__init__` で `(caller, line, callee) → Call` の辞書を作り、`next(…)` を辞書の参照にする。

### 情報（info）

- **I1**: 追加行の不可視の文字。U+3164・U+115F・U+1160・U+FFA0（ハングルの埋め字。Python の識別子に使え、見えない名前の変数を作れる。
  `ㅤ = 41; x = ㅤ + 1` は 42）と、U+200B・U+2060・U+FEFF・U+00AD（幅の無い書式文字）は `_check_added_line` を通った。双方向制御文字・制御文字は拒否される。
  人の承認の画面で見えないため、`.py` の追加行の `Cf` の文字と、`Default_Ignorable_Code_Point` の識別子文字の拒否を推奨する。
- **I2**: 禁止語の ASCII の別名による回避。`from sys import modules as m`・`import sys as s; s.modules` は `_check_added_line` を通る
  （`from sys import _getframe` は拒否）。ADR-026 が受容した `getattr` と文字列連結の回避と同じ類で、AL-084 の変更とは独立。
- **I3**: AL-083 の AST 検査の見ない形（`probe_anchor_scan_blind.py`）: `A, B = re.compile(r"^a$"), …` のタプルへの代入、`from .consts import SHA` /
  `re.compile(SHA)`・`re.match(SHA, v)`（他モジュールの文字列定数）、`re.compile(consts.SHA)`（属性で参照した定数）は検出されない（5 か所中、
  同じモジュールの暗黙の連結の 1 か所だけ検出）。製品・スクリプトの `$` で終わる正規表現の文字列（grep で列挙した 25 件。うち 6 件は
  Semgrep の規則の YAML に渡す `regex`）は、`fullmatch`・`findall`・`sub`（字句の分解）・pydantic の `pattern`（Rust の正規表現。
  `"…\n"` を拒否することを実測）・許可リストの `_LOOSE_DIFF_GIT`（拒否の理由を分けるだけ）で使われ、受け付けの判定に `match`/`search` を
  使うものは見つからなかった。容器の中の正規表現は作者の既知の制限に書かれている。
- **I4**: `active_confirm.validate_selection(b"[" * 60000, (), ())` と、`{"selections": [[[…]]]}` の深い入れ子は `RecursionError` を送出した
  （`except ValueError` だけ）。選択は送信の前に検証するので送信は起きない（fail-closed）が、契約（拒否の理由を固定の語で返す）に反する。
  `graph.QuerySession`・`parse_codemap` は `RecursionError` を捕まえている。
- **I5**: UTF-16（BOM 付き）のテキストファイルの秘密値は実 Gitleaks で検出されず、`gitleaks_skips.classify` も欠けにしない（`probe_gitleaks_skips.py`）。
  検査器の能力の限界で、Windows 由来の設定ファイル等で起こり得る。
- **I6**: 実 Semgrep のアダプター単体（`probe_semgrep_targets.py`）で、`bin/tool`（`#!/usr/bin/env python3` の実行ファイル）・`app/gui.pyw`・
  `app/legacy.py3`・`app/Upper.PY` は検査されず、`status: success`・`coverage_gaps: ()`。`.pyw`・拡張子なしが範囲外であることは AL-085 の既知の制限と一致。
  ただし実行ファイル（シバン）は実行されるコードなので、`.py` 以外で `#!` の行に `python` を含むファイルは欠けとして数えることを推奨する。
- **I7**: `scripts/al091_confirm.py:828` の `--rules` の既定は `v1`。ADR-032 の追記（AL-093）は「新しい判定は v2」とするので、既定を `v2` にするか
  必須の引数にする（AL-095 で v1 を廃止する予定と整合）。
- **I8**: `active_ranges.py:305` は `len(text.splitlines())` を地図の行数と比べる。地図の行数は `analyzer.split_lines`（Python の改行）で数えるので、
  `"# page\x0cbreak\ndef f(p):\n    return p\n"` は 4 対 3 で一致せず、その入口は `source_missing`。結果は unknown の側（安全側）だが、
  `analyzer.split_lines` で数えれば一致する。

## 持ちこたえた点（確認したもの）

- **改行の定義（AL-084）**: 差分の行の `\r`・`\x0b`・`\x0c`・`\x1c`〜`\x1e`・`\x85`・U+2028・U+2029 は `line_break_in_line` で拒否、追加行の C0・DEL・C1・
  双方向制御文字は `control_character` で拒否。単独の CR を含む対象ファイルは `lone_cr_in_file`。
- **改行の混在の総当たり**（`fuzz_eol.py`、シード 1〜3、各 3,000 回）: LF・CRLF・末尾の改行なしを混ぜ、行の中に `\x0c`・U+2028・`\x85`・U+FEFF・U+3000 を
  含むファイルに `difflib` の差分を当てた。適用 1,222 件で、行の内容の不一致 0、差分で変えない行の改行のバイト列の変化 0、検証を通った差分の適用の失敗 0
  （拒否 4,485 件はすべて検証器の拒否）。最後の行が空の形は差分の表し方が一意でないので数えていない。
- **NFKC の照合**（`probe_nfkc.py`）: `modules`・`settrace`・`_getframe`・`builtins`・`atexit` の各文字を、NFKC で同じ ASCII の文字になる全ての文字に
  置き換えた形と、各位置に ZWJ・ZWNJ・ZWSP・U+2060・U+FEFF・U+00AD・CGJ・異体字セレクタ・結合文字・ハングルの埋め字を差し込んだ形の 1,232 通りで、
  「検証器が受理し、Python が同じオブジェクトに解決する」ものは 0 件。差し込んだ形は Python では別の名前になる（または構文エラー）。
- **禁止パス（AL-086）**: `Tests/`・`TESTS/`・`key.PEM`・`x.PTH`・`.GitHub/`・`Security_Tests/`・`Pprint.py`・`JSON/__init__.py`・`Conftest.py`・
  `SiteCustomize.py` は禁止。`src/tests/`・`app/json.py`・`pprint.pyw` は従来どおり対象外（設計どおり）。`teſts/`（U+017F）は `lower()` で
  `tests/` にならないが、スナップショットは大文字小文字を区別する Linux 上にあり、別のファイルなので影響は無い。
- **Semgrep の欠け（AL-085）**: `paths.scanned` の正規化（`normalize_path`）とスナップショットの名前の正規化は同じ関数なので、名前の細工で
  検査されなかったファイルを「検査した」に見せる形は作れなかった（スナップショットには前後の空白・`\` を含む名前が無い。F2 の衝突は別）。
  `.semgrepignore` はスナップショットにあっても効かない（F2 の 3）。1 MB 超は `too_large`（作者の試験）。
- **Gitleaks の写し（AL-092）**: 実 Gitleaks と `classify` を比べた（`probe_gitleaks_skips.py`・`probe_gitleaks_offsets.py`）。名前の判定は最後の要素だけ
  （`pkg.tar.d/config.txt`・`v1.zip/settings.py`・`dir.lz/settings.py` は検査され、写しも欠けにしない）、大文字（`Notes.ZIP.txt`）も一致、
  `%!` 始まり・短い ELF は binary で一致、2 行目の `%PDF`・PNG の先頭は検査される。改行の無い先頭の後ろに `%PDF` を置く位置を 13 通り
  （100,000〜250,000 バイト）変えた結果は、実ツールと写しが **13/13 で一致**（125,000・153,672 バイトだけ飛ばされる）。入れ子の
  `deep/.gitleaksignore` は読まれず（秘密値は検出）、最上位のものは `control_file`。
- **Trivy（AL-092）**: 固定イメージの作業ディレクトリは `/` で、対象の `.trivyignore`・`trivy.yaml` は読まれない（スナップショットでも除外）。
  Target の突き合わせは `normalize_path` を通した相対パスで、スナップショットの名前も同じ関数で正規化済みなので、名前の細工で別のファイルを
  「読んだ」ことにする形は見つからなかった（コードを読んだ範囲。F2 の衝突は別）。`node_modules` の中の npm 系のロックファイル・`vendor` の中の
  `composer.lock` を数えない例外は作者の実測どおり。
- **欠けの伝搬（AL-085）**: `scan_worker._final_status`・`verify_worker._scan_side` は `coverage_gaps` が空でない結果を completed / 完全な検査にしない。
  件数が 0 以下・真偽値の欠けは監査に残さないが、判定は空でない限り partial（数えすぎる側）。
- **復元時の照合（AL-086）**（`probe_backup_schema.py`、`tests.backup_support.make_env` の合成のデータディレクトリ）: AL-082 F4 の U+00A0 を列名の前に
  入れた DB、U+3000 を列名の後ろ、`/**/`、`COLLATE NOCASE`、型の後ろの U+00A0、`create table`（小文字）はすべて `schema_mismatch`。
  `\x0b`（SQLite も空白とする）は受理され、列名は変わらなかった。変更なしの対照は受理。
- **`check_rel_path`・ラボのパス（AL-086）**: `\t`・`\n`・`\r`・C1・双方向制御文字・U+2028/2029・`\`・先頭の `/`・`..`・`a//b`・末尾の `/`・最初の要素の
  `:` を拒否する（コード）。`_SYSTEM_TREES` にコンテナ実行環境の状態が加わり、`work_dir` を渡さない `snapshot_root` は `/root` の配下も拒否する（コード）。
  `docker_app_lab` を呼ぶのは `scripts/al091_confirm.py` と試験だけで（製品のコードでは注釈と部品の台帳 `components.py` に名前があるだけ）、
  製品の API・CLI からは呼ばれない。
- **コードのグラフの入力の検証（AL-088）**: `parse_codemap` は流れの `call` に対応する呼び出しの辺・同じ関数の中の危険な呼び出し・欠けを
  必ず確かめるので、`flows_to` の `next(…)` が `StopIteration` になる地図は受理されない。正しい地図の数値・値をランダムに書き換えた 3,000 件
  （`fuzz_codemap_mutation.py`）で、受理された 261 件のすべての関数・源に全ての問い合わせを行い、例外 0。拒否 2,739 件はすべて `InvalidCodeMap`。
- **問い合わせの API（AL-088）**（`fuzz_graph_query.py`）: 乱数の関数名・引数（真偽値・文字列の数値・`2**63`・負数・NaN・リスト・未知のキー）で 30,000 回、
  例外 0、拒否はすべて固定の語（`ERROR_REASONS`）。`QuerySession` は壊れた JSON・重複キー・数値だけの要求（`1e999`）を `bad_request`、
  64 KiB を超える要求を `request_too_large`、21 問を `query_limit` で拒否した。深さ・件数の上限に触れた探索は `unknown`・`complete: false`
  （F6 の 16,000 の例でも）。
- **AI の選択（AL-091）**: `validate_selection` は `{"hypothesis","probe","entry"}` ちょうどの id の組だけを受け、`build_plan` は決定的な集合の中の組だけを
  先に置く（集合の外は `ignored_outside_set`）。要求は `RegisteredEntry.spec`（登録の path・param・カタログの id）からだけ作られ、宛先はラボが組み立てる。
  検査器の目印は送信ごとの乱数（`uuid4`）なので、送る順で他の送信の判定を汚せない。`active_plan.ids_to_specs` も id の組だけを受ける。
- **結線（AL-091・AL-093）**: `active_confirm`・`active_ranges` を import するのは `scripts/al091_confirm.py` だけ。`active_worker` は `apps/api` の
  どのモジュールからも import されない（routes・cli・main）。v1 の `link_hypotheses`・`classify` の呼び出しも `scripts/al091_confirm.py` だけ。
  製品に結線していない、という主張は成り立つ。
- **規則 v2 の範囲（AL-093）**: `_decide` は 1 つの変数と文字列の定数の比較だけを決め、呼び出し・部分文字列の `in`・連鎖比較・`f` 文字列は決めない。
  `_rebinds` は代入・`del`・`global`/`nonlocal`・`import` の名前・`except as`・`match` の捕捉・入れ子の同名の仮引数を書き換えとみなす。
  F5 のデコレーターを除き、決めた範囲が実行時の分岐と違う形は見つからなかった（連鎖の前後・呼び出し元・呼び出し先の脆弱性での成立は ADR-032 の
  追記の既知の制限）。

## 再現の手順
使い捨てのスクリプトは作業ツリーの追跡しないディレクトリ（`.scratch/`）に置き、リポジトリのルートで実行した（コミットしていない。
実行後に作業ツリーの外へ移した）。
`tests` の補助関数を使うものは `PYTHONPATH=<リポジトリのルート>`、pytest の形のものは `uv run pytest <ファイル> -s -p no:cacheprovider`。
実コンテナを使うものは上の固定イメージがローカルにあることが前提（`--pull never`）。

| スクリプト | 内容 | 主な結果 |
|---|---|---|
| `probe_coding_cookie.py` | F1: 符号化の宣言の差分を `validate_patch`・`apply_patch` に通し `python -I` で読み込む | `HIDDEN 1/2/3`・`n_modules True`、LF 7 / `ast` 8 |
| `test_probe_verify_cookie.py` | F1: 製品の verify-run（既定の検査器 = 実 Semgrep + 実 Gitleaks） | `raw_unicode_escape`・`utf_7` とも `verified` |
| `probe_cookie_effect.py` | F1: 当てた後に脆弱な呼び出しが動くか | `SYSTEM_CALLED`（対照は呼び出しなし） |
| `probe_snapshot_collision.py` | F2: 名前の衝突の書き出し | 囮が本物を上書き、`skipped: []` |
| `test_probe_scan_collision.py` | F2: 製品の検査 run（実 Semgrep + 実 Gitleaks） | `completed`・指摘 0・`not_scanned` 空（対照は high 1 件） |
| `probe_control_trailing_space.py` | F2: 末尾に空白の制御ファイル | 書き出される。Gitleaks は `partial`、Semgrep は無視 |
| `probe_gitleaks_straddle.py` | F3: 区切りをまたぐ秘密値（実 Gitleaks） | 124,980・124,990 で未検出、`success` |
| `probe_trivy_include.py` | F4: `-r`・`-c` の先（実 Trivy・合成 DB） | `success`・欠けなし、Results は 1 件 |
| `probe_ranges_decorator.py` | F5: デコレーターと規則 v2 | 安全な行の仮説が confirmed |
| `probe_graph_cost.py` | F6: `flows_to` の時間 | 0.10 / 0.39 / 1.73 / 7.36 秒 |
| `probe_nfkc.py` | NFKC の総当たり・I2 | 1,232 通りで回避 0、ASCII の別名は通る |
| `fuzz_eol.py` | 改行の混在の総当たり | 適用 1,222 件で不一致 0 |
| `probe_gitleaks_skips.py`・`probe_gitleaks_offsets.py` | Gitleaks の写しと実ツールの比較・I5 | 13/13 一致、UTF-16 は未検出 |
| `probe_semgrep_targets.py` | I6: 拡張子の無い実行ファイル等 | `success`・欠けなし |
| `probe_anchor_scan_blind.py` | I3: AST 検査の見ない形 | 5 か所中 1 か所だけ検出 |
| `probe_backup_schema.py` | AL-086 の復元時の照合 | 変更 6 種は `schema_mismatch`、`\x0b` は受理 |
| `fuzz_codemap_mutation.py`・`fuzz_graph_query.py` | 地図の検証・問い合わせの API | 例外 0 |

F1 の最小の再現（検証・適用・実行。`os.system` は呼ばない）:

```python
import subprocess
import sys
import tempfile
from pathlib import Path

from aegis_core.applier import apply_patch

diff = (
    "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    "@@ -1 +1,2 @@\n"
    "+# -*- coding: raw_unicode_escape -*-\n"
    " x = 1  # note\\u000aprint('HIDDEN')\n"
)
with tempfile.TemporaryDirectory() as d:
    (Path(d) / "app.py").write_text("x = 1  # note\\u000aprint('HIDDEN')\n")
    apply_patch(Path(d), diff)  # validate_patch を含む。例外なし
    out = subprocess.run([sys.executable, "-I", f"{d}/app.py"], capture_output=True, text=True)
    print(out.stdout)  # HIDDEN（宣言を足す前のファイルでは何も出ない）
```

F2 の最小の再現（書き出し）:

```python
import tempfile
from pathlib import Path

from aegis_api.snapshot import export_snapshot
from tests.repo_support import commit_raw_paths, git

with tempfile.TemporaryDirectory() as td:
    repo = Path(td) / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "work")
    sha = commit_raw_paths(repo, {b"app/x.py": b"REAL\n", b"app/x.py ": b"DECOY\n"})
    info = export_snapshot(repo, sha, Path(td) / "snap")
    print(info.files, info.skipped)  # ['app/x.py', 'app/x.py'] []
    print((Path(td) / "snap" / "app/x.py").read_text())  # DECOY
```

## 作者の記録との突き合わせ（指摘を固めた後に実施）
AL-083〜AL-093 の記録と `benchmark-independent4.md` を読んだ。

- F1（符号化の宣言）・F2（スナップショットの名前の衝突）・F3（区切りをまたぐ秘密値）・F5（デコレーター）・F6（計算量）・I1・I4・I5・I7・I8 に当たる記述は無かった。
  F2 と同じ類（正規化で値が変わるパス）は AL-076 M1・AL-079 で差分のパスについて塞がれているが、スナップショットの書き出しは対象外だった。
- F4 は一部が AL-092 の既知の制限（`pyproject.toml`・`setup.py`・`requirements.in`・`constraints.txt` 等の入力側の定義を数えない、固定の版の無い行）と
  重なる。`-r` の先が黙って読まれない点は書かれていない。
- I2 は AL-084 の既知の制限（`getattr` と文字列連結での回避は残る）と同じ類。I3 は AL-083 の既知の制限（容器の中の正規表現・組み立てたパターン）と
  一部が重なる（タプルへの代入・他モジュールの定数は書かれていない）。I6 は AL-085 の既知の制限（`.pyw`・拡張子なしは範囲外）と一致する。
- AL-084 の既知の制限「`str.splitlines` で行番号を数える検査器とはずれうる」は、製品の検査器には当たらないことを本レビューでも確かめた
  （`active_ranges` の行数の比較だけが `splitlines` を使う。I8）。

## 検査の結果
- 既存の試験（`git diff --name-only 56c17d8 78aef67 -- tests` の試験 33 ファイル。docker の試験を含む）:
  `uv run pytest -q -p no:cacheprovider <33 ファイル>` → **1421 passed**（72.41 秒、SKIP 0）。
- 上の F1・F2 の最小の再現は、そのまま実行して `before: '' after: 'HIDDEN\n'`・`['app/x.py', 'app/x.py'] []` / `DECOY` を確かめた。
- `uv run ruff format --check .`: 593 files already formatted / `uv run ruff check .`: All checks passed（使い捨てのスクリプトを作業ツリーの外へ移した後に実行）。
- 変更はこの記録と `docs/issues/AL-094.md` の受入基準の印だけ（製品コード・試験の変更なし）。

## 既知の制限（このレビュー）
- Bandit・Opengrep の固定イメージでは実行していない（F1 で Bandit が隠れた文を検査するかは確かめていない）。
- Trivy は中身の無い合成 DB で動かし、どのファイルを読んだか（Results の Target・`--list-all-pkgs` の Packages）だけを確かめた。脆弱性の検出は確かめていない。
- F5 の「confirmed」は合成の送信記録で分類した結果で、ラボでの実送信はしていない（実行時にどの分岐が動くかは合成フィクスチャを同じプロセスで呼んで確かめた）。
- F6 の 1 MB のファイルでの時間は測っていない（16,000 回までの実測だけ）。
- 画面（`apps/web`）での差分の表示は確かめていない。
- boundary_check・`check_rel_path` の AL-086 の変更はコードを読んだだけ（ラボは起動していない）。

## 推奨（別 Issue）
1. F1: 検証器で UTF-8 以外の符号化の宣言を足す差分を拒否し、適用器で UTF-8 以外の宣言を持つ `.py` を当てずに拒否する。回帰試験に製品の verify-run の
   誤判定の形を入れる。差分の検証と verify の判定（P0 の安全ゲート）に関わり、既定の検査器だけで到達するので優先する。
2. F2: スナップショットの書き出しで、正規化で値が変わるパスと書き出し先の重複を欠けとして記録する（書き出さない）。制御ファイルの判定を正規化の後の名前でも行う。
3. F3・F4・I6: 欠けの記録の追加（長い行・`-r`/`-c`・シバンの実行ファイル）。
4. F5・F6・I4・I7・I8: 開発時のコード（製品に結線する前に）。デコレーターの付いた振り分け関数の範囲を決めない・辺の索引・`RecursionError` の拒否・
   `--rules` の既定・行数の数え方。
5. I1: `.py` の追加行の不可視の文字（`Cf`・識別子に使える埋め字）の拒否。
