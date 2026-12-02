# AL-098 符号化の宣言（PEP 263）による検査のすり抜けと、見えない文字（AL-094 F1・I1）の記録

- 実施日: 2026-12-02 / ブランチ: `claude/al-098-encoding-cookie`（基点 `bdd73ae`）。push していない
- 要件: FR10 FR11 NFR01 NFR02 / 試験: T10 T11 / 優先度: P0
- 状態: 完了。既存の試験・フィクスチャは変更していない。安全境界は緩めていない（拒否と検査範囲の欠けを足しただけ）。
- 依存の追加・変更: なし（`uv sync --frozen`）。使用した版: Python 3.13.18、ruff 0.17.6、mypy 1.20.2、pytest 9.2.0、git 2.43.0、
  Node.js 22.23.5（`apps/web` の `npm ci --ignore-scripts` は lock どおり。確認後に `node_modules/` は消した）
- 関連: AL-084（行の定義・制御文字。規則はそのまま残した）、AL-081・AL-085（検査範囲の欠けの記録）、AL-094（指摘の出典）。
  AL-099（スナップショットのパスの正規化）が同じ `snapshot.py` を直すため、`export_snapshot` は末尾の 1 行の呼び出しだけを足し、
  判定は別の関数（`record_source_encoding_gaps`）にした。この関数は書き出し先を歩くので、書き出しのパスの扱いに依らない。

## 判断（仕様の範囲での選択）
1. **宣言の形の判定は CPython の正規表現そのもの**（`^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)`。`tokenize.cookie_re.pattern` と一致することを試験で固定）。
   ただし `re.ASCII` を付けない。Unicode の `\w` で照合するので、Python が宣言と見なす行はすべて宣言と見なし、さらに `coding: ｌatin` のような
   行も宣言として扱う（安全側の誤検知）。2 行目の宣言が効くのは 1 行目が空行かコメントだけのとき（`blank_re` と同じ）。
2. **差分の検証（承認の段階）は見える行だけで判定する**（`patching._check_declarations`、拒否の code は `encoding_declaration`）。
   - 1・2 行目に当たる追加行・削除行が宣言の形なら、効くかどうか・名前が utf-8 かに依らず拒否する（足す・消す・変える。utf-8 どうしの変更も含む）。
   - 1・2 行目に当たる追加行・削除行があれば、前後の「宣言の状態」（宣言の形の行とその行番号・効いている宣言・1 行目の BOM の有無）を比べ、
     変わるなら拒否する。1 行目を書き換えて 2 行目の宣言を効かせる／効かなくする差分、1 行目を消して 3 行目の宣言を 2 行目に上げる差分、
     行を足して宣言を 3 行目に押し出す差分がこれに当たる。
   - 差分に見えない行（ハンクの外の変わらない行）は「コードの行」として比べる。見える 1・2 行目に宣言の形の行か BOM があるときは、
     見えない行がコード・コメント・宣言のどれでも状態が変わらないことを求める（総当たり。見えない行は高々 4 つ）。
   - 見えない行だけが関わる形（文脈 0 行で先頭に行を足し、元の 1 行目が見えない等）を承認で拒否すると、文脈 0 行の正当な差分
     （AL-084 の性質試験も含む）を誤って拒否する。そこで、**適用器がファイル全体で同じ比較をやり直す**（下の 3）。
3. **適用器（verify-run の候補への適用）**: 対象ファイルの前後の宣言の状態が変われば `encoding_declaration` で当てない。対象が Python の
   ソースで、効いている宣言が utf-8（別名を含む）でなければ、宣言に触れない差分でも `non_utf8_encoding` で当てない（AL-094 F1 の
   「元から宣言を持つファイル」の形）。verify-run では `apply_failed`（修正は failed、verified にならない）。
4. **検査範囲の欠け**: 検査 run・verify-run のスナップショットで、効いている宣言が utf-8 でない Python のソースを
   欠け（理由 `non_utf8_encoding`。`BY_DESIGN_SKIPS` に入れない）として記録する。run は `partial`（`snapshot_incomplete`）、
   verify-run の両側も `partial` で、判定は `scan_incomplete` を含み verified にならない（AL-081 と同じ経路）。ファイルは書き出したまま
   （テストの実行・他の検査器のため）にし、中身は変えない。レポートの「未検査」に平易な文言で出る。
   - 判定は `tokenize.detect_encoding` をファイルの先頭の行に使う（`readline` で 1〜2 行だけを読む）。ファイルを実行・全体を復号しない。
     名前の解決（`codecs.lookup`）は標準ライブラリの `encodings` だけを読み込み、名前に `.` を含むものは探さない（対象のリポジトリの
     モジュールは読み込まれないことを試験で確認）。
   - 判定できないもの（未知の名前・BOM と矛盾する宣言・宣言なしで先頭の 2 行が UTF-8 として不正・`rot13`・`utf-16`）は utf-8 でないとみなす（fail-closed）。
   - 2 行目の宣言が効くかの判定（空行かコメントだけの行）は、`tokenize.blank_re`（`^[ \t\f]*(?:[#\r\n]|$)`）の `$` を `\Z` にした式を使う。
     最初の全体の実行で、AL-083 の静的検査（`test_regex_anchor_scan.py`: `match`/`search` に `$` で終わる式を使わない）がこれを指摘したため。
     改行は `[\r\n]` が受けるので意味は同じで、`tokenize.blank_re` と 12 通りの行で突き合わせる試験を足した。
   - Python のソースの判定: 拡張子 `.py`・`.pyw`・`.pyi`（大文字小文字を区別しない）、または 1 行目が `#!` で始まり `python` を含むファイル。
   - **理由の名前は Issue の `non_utf8_source_encoding` ではなく `non_utf8_encoding`**。`non_utf8_source_encoding` は 24 文字・
     シャノンエントロピー 3.605 で、監査の metadata のマスク（`redaction._HI_ENTROPY`: 24 文字以上・3.5 以上）に当たり、
     監査には `[REDACTED:high_entropy]:1` と残った（実測。修正の途中の試験で検出）。マスクを緩めずに理由を残すため、短い名前にした
     （`non_utf8_encoding` は 17 文字・3.382）。理由と新しい拒否の code が監査のマスクで消えないことを試験で固定した。
5. **見えない文字（I1）**: 追加行に、一般カテゴリ Cf の文字（U+200B〜U+200D・U+2060〜U+2064・U+FEFF・U+00AD・U+180E・タグ文字等）と、
   Cf 以外の Default_Ignorable_Code_Point（ハングルの埋め字 U+115F・U+1160・U+3164・U+FFA0、U+034F、異体字セレクタ U+FE00〜FE0F・
   U+E0100〜、U+17B4・U+17B5・U+180B〜U+180F・U+FFF0〜U+FFF8・U+1BCA0〜・U+1D173〜・U+E0000〜U+E0FFF・U+2065 等）があれば
   `invisible_character` で拒否する。AL-084 の `control_character`（C0・DEL・C1・双方向制御文字 12 文字）は先に判定するので、
   双方向制御文字の code は変わらない。全てのファイルの追加行が対象（`.py` に限らない）。
   1 行目の先頭の BOM だけは見えない文字の検査から外し、BOM の有無は 2 の宣言の状態で比べる（BOM を保ったまま 1 行目を直せる。
   BOM を足す・消すのは `encoding_declaration`）。
6. **拒否の範囲（差分の検証）は全てのファイル**（`.py` 以外、拡張子の無い実行ファイル等も）。適用器の `non_utf8_encoding` と
   スナップショットの欠けは Python のソースだけ（Ruby の `# encoding:` 等の他の言語のファイルを欠けにしない）。

## 変更
| ファイル | 内容 |
|---|---|
| `packages/core/src/aegis_core/source_encoding.py` | 新規。`COOKIE_PATTERN`・`declaration_state`（宣言の状態）・`declares_utf8`（`tokenize.detect_encoding`）・`is_python_source`・`non_utf8_python_source`・`NON_UTF8_ENCODING` |
| `packages/core/src/aegis_core/patching.py` | `validate_patch` が各ファイルに `_check_declarations`（`encoding_declaration`）。追加行の検査は新しい側の行番号を受け取り、`_has_invisible`（`invisible_character`）を足した。`parse_patch`・禁止パス・禁止語は変えていない |
| `packages/core/src/aegis_core/applier.py` | `non_utf8_encoding`（対象の宣言が utf-8 でない Python のソース）と、前後の宣言の状態の比較（`encoding_declaration`）。`LineMap` の注記 |
| `apps/api/src/aegis_api/snapshot.py` | `export_snapshot` の末尾で `record_source_encoding_gaps(info)` を呼ぶ（別の関数。書き出しのパスの処理には触れていない） |
| `apps/api/src/aegis_api/reporting.py` | 欠けの理由 `non_utf8_encoding` のレポートの文言 |
| `apps/web/lib/actionTexts.ts` | 承認の拒否 `encoding_declaration`・`invisible_character` の画面の文言 |
| `tests/unit/test_patch_encoding_cookie.py` | 新規 98 件（宣言の追加・削除・変更、名前 10 種 × 書き方 5 種、シバンの後、2 行目の宣言を効かせる／効かなくする、行のずれ、BOM、正当な差分の対照、適用器） |
| `tests/unit/test_patch_invisible_chars.py` | 新規 29 件（埋め字 4・幅の無い文字等 16、Cf の全文字の総当たり、双方向制御文字の code の維持、見える非 ASCII の対照） |
| `tests/unit/test_source_encoding.py` | 新規 88 件（utf-8 以外 12 種 × 4 形、utf-8 の別名 8 種、判定できない先頭、対象のモジュールを読み込まない、Python のソースの判定、監査のマスク、空行・コメントの判定と `tokenize.blank_re` の突き合わせ 12 件） |
| `tests/integration/test_encoding_cookie_e2e.py` | 新規 11 件（AL-094 F1 の製品の経路、元から宣言を持つ対象、スナップショット・検査 run・verify-run の欠け） |
| `docs/issues/AL-098.md` | 受入基準の確認欄 |

新しい拒否の code: `encoding_declaration`（検証・適用）、`invisible_character`（検証）、`non_utf8_encoding`（適用。verify-run では
`apply_failed:non_utf8_encoding`）。新しい欠けの理由: `non_utf8_encoding`。

## 実測（修正前 `bdd73ae` / 修正後）

| 入力 | 修正前 | 修正後 |
|---|---|---|
| AL-094 F1 の最小の再現（`+# -*- coding: raw_unicode_escape -*-` と文脈行 `x = 1  # note\u000aprint('HIDDEN')`） | `validate_patch`・`apply_patch` とも例外なし | `encoding_declaration`、ファイルは変わらない |
| 製品の経路: AL-084 の `app/calc.py`、UTF-8 として読んだ構文木で `eval` を報告する検査器（Semgrep の代役。宣言を見ない）。1 行目を宣言にし、9 行目の `eval` をコメントの中の `\u000a`（`utf_7` は `+AAo-`）の後ろに隠す差分 | 承認 200・verify-run **`verified`**（`reasons: ['ok']`。`raw_unicode_escape`・`utf_7` とも）。当てた後のファイルを Python（`ast.parse` にバイト列）で読むと `eval` は 2 つ、UTF-8 の文字列で読むと 1 つ | 承認 422 `encoding_declaration`、verify-run 409 `not_approved` |
| 元から `raw_unicode_escape` を宣言した `app/calc.py` に、宣言に触れず `eval` を隠す差分 | 承認 200・verify-run `verified` | 承認 200（差分だけでは分からない）、verify-run 422 `apply_failed`（`non_utf8_encoding`）、修正は failed、Verification なし |
| `app/legacy.py`（`# -*- coding: latin-1 -*-`）を含むリポジトリの検査 run | `completed`、欠けなし | `partial`（`snapshot_incomplete`）、監査 `coverage_gaps: ['non_utf8_encoding:1']`、レポートの「未検査」に文言 |
| `app/legacy.py`（`unicode_escape`）を含むリポジトリの verify-run（本物の修正） | `verified` | `scan_incomplete` を含み verified にならない。両側の run は `partial`・`snapshot_incomplete` |
| 追加行の U+3164・U+200B・U+2060・U+FEFF・U+00AD 等 | 受理 | `invisible_character` |

修正前の欄は、新しい試験のファイルを基点 `bdd73ae` の作業ツリー（別の worktree）に写して実行した結果と、`verified` を出力するだけの作業用の
pytest ファイル（コミットしていない）で確かめたもの。

### 新しい試験（4 ファイル・226 件）の修正前後
- 修正前（基点 `bdd73ae` に試験だけを写した状態）: `test_patch_encoding_cookie.py` 89 failed / 9 passed、`test_patch_invisible_chars.py`
  25 failed / 4 passed、`test_encoding_cookie_e2e.py` 7 failed / 4 passed（計 **121 failed / 17 passed**）。`test_source_encoding.py`（修正前の計測の時点で 76 件。後で 12 件を足した）は
  新しいモジュールが無いため収集の段階で失敗。
- 修正後: **226 passed**。
- 修正前に通った 17 件は、脅威の前提（Python が宣言に従う・埋め字を識別子にできる）と、正当な差分・utf-8 の宣言・双方向制御文字の code・
  見える非 ASCII 文字の対照で、修正の前後で結果が変わらないことを確かめるもの。

### 誤った拒否の計測（既存のファイル）
作業用スクリプト（リポジトリの外。コミットしていない）で、修正後のコードに既存のファイルを通した。
- **見えない文字**: `fixtures/`・`tests/`（`tests/fixtures/` を含む）・`packages/`・`apps/api/`・`scripts/`・`worker/`・`infra/` の UTF-8 の
  テキスト 457 ファイル・94,732 行を、それぞれ追加行として `_check_added_line` に通した。AL-084 の規則で既に拒否される行を除き、
  新しい規則（`invisible_character`）で拒否されたのは 2 行で、どちらもフィクスチャではない AEGIS 自身のコード
  （`apps/api/src/aegis_api/test_deps.py:194` の文字列の中の BOM そのもの、`tests/unit/test_patch_consistency.py:116` の
  幅の無い空白を含むパスの試験）。**フィクスチャ（`fixtures/`・`tests/fixtures/`）では 0 行**。
- **宣言**: 上の中の Python のファイル 397 個それぞれに、1 行目の変更・先頭への行の追加・1 行目の削除・2 行目の変更の差分を、文脈 0・1・3 行で
  作り（4,752 件）、`validate_patch` と `apply_patch` に通した。**拒否 0 件**（既存のファイルに 1・2 行目の宣言を持つものは無い）。
- **既存の試験**: 変更せずにすべて通る（下の「検査の結果」）。AL-084 の性質試験（文脈 0・1・3 行の差分、先頭への挿入を含む）も通る。

## 既知の制限
- **承認の段階は差分から見える行だけで判定する**。文脈の足りない差分で、見えない 1・2 行目の宣言の効き方を変えるもの（例: 文脈 0 行で
  1 行目をコードからコメントに変え、見えない 2 行目に宣言がある）は承認を通り、verify-run の適用で `encoding_declaration` として拒否される
  （修正は failed。verified にはならない）。承認の記録は残る。
- **utf-8 以外の宣言を持つ Python のファイルが 1 つでもあれば**、そのリポジトリの検査 run はすべて `partial`、修正の確認は verified に
  ならない。そのファイル自身を直す修正も適用器が拒否する（fail-closed。直すには宣言を外したコミットが必要）。
- Python のソースの判定は拡張子（`.py`・`.pyw`・`.pyi`）とシバンだけ。他の拡張子のファイルを `exec`・独自のローダーで読むコードは対象外。
  シバンの判定は 1 行目に `python` を含むかだけ。
- 宣言の判定は Python 3.13 の `tokenize` に合わせた。CPython の字句解析器（C）と `tokenize` の挙動の差は、PEP 263 の範囲では無いと
  読んだが、全ての入力で突き合わせてはいない（判定できないものは utf-8 でないとみなす）。
- 見えない文字は追加行だけ。文脈行・削除行（既にファイルにある行）は検査しない（既存のファイルの隣を直せなくしないため）。
  Cf・Default_Ignorable_Code_Point 以外の未割り当ての文字（Cn）は拒否しない。絵文字の異体字セレクタ（U+FE0F）・ZWJ（U+200D）を含む
  追加行（U+26A0 U+FE0F の警告の絵文字等）も拒否する（誤検知の方向）。
- 実 Semgrep・実 Bandit での F1 の再確認はしていない（承認の段階で拒否されるので検査器まで届かない。製品の経路の試験は決定的な代役の
  検査器を使う）。AL-094 は同じ形を実 Semgrep で確かめている。
- verify-run の候補側の欠けは、差分を当てる前のスナップショットで数える。差分で宣言を変えることは検証器と適用器が拒否するので、
  候補側の欠けは元の側と同じになる。
- AL-094 の I2（ASCII の別名での禁止語の回避）・F2（AL-099）は対象外。
- `apps/web` の文言は `npm run typecheck`・`npm run lint` だけ確かめた（画面での表示は確かめていない）。

## 検査の結果
- `scripts/check-python.sh -q -rs`（修正後）: **4736 passed, 16 skipped**（9 分 58 秒）、`safety tests: no skips`、終了コード 0。
  基点 `bdd73ae` の同じ実行は 4510 passed, 16 skipped（`safety tests: no skips`）。差の 226 件は新しい試験。
  SKIP 16 件はどちらも safety でない docker の試験（Bandit の固定イメージ未作成 7・Opengrep の固定イメージ未作成 8・Trivy の DB の取得失敗 1）。
- 1 回目の全体の実行は 1 failed（`test_regex_anchor_scan.py`。上の判断 4 の `blank_re` の `$`）。式を `\Z` に直して 2 回目で上の結果。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 605 files already formatted / `uv run mypy`: no issues（126 files）。
- `apps/web`: `npm ci --ignore-scripts`（lock どおり）の後、`npm run typecheck`（`tsc --noEmit`）と `npm run lint`（`eslint .`）がエラーなし。
  確認後に `node_modules/`・`tsconfig.tsbuildinfo` は消した。
- 変更・追加したファイルに、見えない文字・制御文字がそのまま書かれていないこと（`\uXXXX` の形で書いたこと）を `_has_invisible` で確かめた。
