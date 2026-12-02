# AL-084 差分の行区切りの食い違い（単独の CR）・互換文字の禁止語・制御文字・空のファイル（AL-082 F1・F3・I1・I3）の記録

- 実施日: 2026-12-02 / ブランチ: `claude/al-084-cr-nfkc`（基点 `72d2379`）。push していない
- 要件: FR10 FR11 NFR01 NFR02 / 試験: T10 T11 / 優先度: P0
- 状態: 完了。既存の試験・フィクスチャは変更していない（新しい規則で拒否されるようになった既存の正当なフィクスチャは無かった）。
  安全境界は緩めていない（拒否を足しただけで、受け付ける形は I3 の空のファイルへの「改行なし」の追加と、CRLF のファイルへの適用で
  改行を保つことの 2 つ。どちらも検証器が以前から受け付けていた差分で、適用器の結果を unified diff の意味どおりに直したもの）。
- 依存の追加・変更: なし（`uv sync --frozen`）。使用した版: Python 3.13.18、ruff 0.17.6、mypy 1.20.2、pytest 9.2.0、git 2.43.0、
  Node.js 22.23.5（`apps/web` の `npm ci` は lock どおり。`node_modules/` は追跡しない）
- 関連: AL-079（解析器の共有）、AL-082（指摘の出典）。AL-086 が触る `_is_forbidden`・接頭辞の大文字小文字、AL-085 の Semgrep アダプターには触れていない

## 判断（仕様の範囲での選択）
1. **行の定義を 1 つにした**: 差分の行は「差分全体の `\r\n` を `\n` にした後、`\n` で区切ったもの」。ハンクの見出しと本文（追加・削除・文脈・
   「改行なし」の印）に、単独の `\r` と `str.splitlines` が改行とする `\x0b`・`\x0c`・`\x1c`〜`\x1e`・`\x85`・U+2028・U+2029 が残れば
   `line_break_in_line` で拒否する。検査は検証器・適用器・`LineMap` が共有する解析器（`_parse_hunk`）の中にあるので、3 つとも同じ定義になる。
   対象ファイルは `\n`・`\r\n` で区切る（`applier.split_file_lines`）。単独の `\r` が無ければ、この行は Python の字句解析の行・`\n` の数
   （Semgrep 等）・構文木の行番号（Bandit）と一致する。
2. **単独の CR を含む対象ファイルは当てずに拒否する**（`lone_cr_in_file`）。Python・Bandit は改行、Semgrep は行の中の文字と数えるので、
   どちらに合わせても `LineMap` が一方の検査器とずれる。Issue の「保てない場合は拒否する」に当たる。
3. **CRLF のファイルはハンクの外のバイト列をそのまま残す**。読み書きは改行を変換しない（`read_bytes`/`write_bytes`）。文脈行も元の改行のまま。
   足した行の改行は「ファイルの改行がすべて CRLF なら CRLF、それ以外（LF・LF と CRLF の混在・改行の無いファイル）は LF」。
4. **`\x0c`・U+2028 等がファイルのハンクの外にある場合**は行の中の文字として扱い、元のバイト列のまま残す（Python の字句解析は改行としない）。
   差分の行には書けないので、こうした文字を含む行はハンクに入れられない（文脈行にすると `context_mismatch`）。
5. **追加行の制御文字（I1）**: タブ以外の C0・DEL・C1 と、Bidi_Control の全 12 文字（U+061C・U+200E・U+200F・U+202A〜202E・U+2066〜2069）を
   `control_character` で拒否する。Issue の範囲（U+202A〜202E・U+2066〜2069・タブ以外の C0/C1）に、同じ性質の U+061C・U+200E・U+200F・DEL を足した。
   全てのファイルの追加行が対象（`.py` に限らない）。
6. **禁止語（F3）**: 元の行と `unicodedata.normalize("NFKC", line)` の両方で `_TEST_WEAKENING` を照合する。元の行も残すのは、正規化で語の境界が
   消える形（`skip™` → `skipTM`）があるため。

## 変更
| ファイル | 内容 |
|---|---|
| `packages/core/src/aegis_core/patching.py` | `_LINE_BREAK_IN_LINE`・`_check_line_breaks`（ハンクの見出しと本文の各行。`line_break_in_line`）。`_CONTROL_IN_ADDED`（追加行。`control_character`）。`_check_added_line` は元の行と NFKC の行の両方を照合。`_is_forbidden` と禁止パスの一覧は変えていない |
| `packages/core/src/aegis_core/applier.py` | 改行を変換しない読み書き。`split_file_lines`（`\n`・`\r\n`、単独の CR は拒否）。`_apply_file` は (内容, 改行) の組で当て、ハンクの外と文脈行の改行を保つ。空のファイルには「改行の無い最後の行」が無いものとして扱う（I3）。`LineMap` は処理を変えず、行の定義を注記した |
| `apps/web/lib/actionTexts.ts` | 新しい拒否コード 2 つ（`line_break_in_line`・`control_character`）の画面の文言 |
| `tests/unit/test_patch_line_breaks.py` | F1・F3・I1・I3 の単体試験（新規、96 件） |
| `tests/unit/test_patch_line_endings_property.py` | AL-079 の性質テストを CRLF・単独の CR・空のファイル・「改行なし」へ広げたもの（新規、240 件。既存の `test_patch_consistency_property.py` は変えていない） |
| `tests/integration/test_verify_line_breaks.py` | AL-082 F1 の再現を API の承認・verify-run で（新規、3 件） |
| `docs/issues/AL-084.md` | 受入基準の確認欄 |

新しい拒否コード: `line_break_in_line`（検証。差分の行の中の改行文字）、`control_character`（検証。追加行の制御文字・双方向制御文字）、
`lone_cr_in_file`（適用。対象ファイルの単独の CR。verify-run では `apply_failed:lone_cr_in_file` で修正は failed）。

## 実測（修正前 `72d2379` / 修正後）
修正前の `patching.py`・`applier.py` の写し（`git show 72d2379:…`）と修正後のコードに、同じ合成の入力を通した（作業用スクリプトはリポジトリの外。コミットしていない）。

| 入力 | 修正前 | 修正後 |
|---|---|---|
| F1: `+# harmless comment\rimport os; print('HIDDEN')`（AL-082 の最小の再現） | 検証 accepted（+1）・適用され、`python -I` の出力は `HIDDEN` | `line_break_in_line`、ファイルは変わらない |
| F1: `\r` で区切った 301 文の追加行 | accepted（+1。上限 300 を通る） | `line_break_in_line` |
| F1: CRLF のファイル `a\r\nb\r\nc\r\n` に `-a +A` | 適用結果 `A\nb\nc\n`（ハンクの外の CRLF も LF に） | `A\r\nb\r\nc\r\n` |
| F1: 単独の CR のファイル `a\necho 'x\ry'\n` に `-a +A` | 適用結果 `A\necho 'x\ny'\n`（差分に無いバイトの変更） | `lone_cr_in_file`、ファイルは変わらない |
| F3: `sys.ｍｏｄｕｌｅｓ`・`import ｕｎｉｔｔｅｓｔ` | accepted・適用された | `test_weakening` |
| I1: `s = 'user<U+202E> <U+2066># admin<U+2069> <U+2066>'`・ESC | accepted・適用された | `control_character` |
| I3: 空のファイルに `@@ -0,0 +1 @@` `+x` と「改行なし」の印 | 適用器が `no_newline_mismatch` で拒否 | 適用結果 `x` |
| F1 の製品の経路: AL-082 の `app/calc.py`、構文木の行番号で `eval` を報告する検査器、コメント行だけを変える差分（`SHIFT`） | 承認 200・verify-run **`verified`**（`reasons: ['ok']`。2 つの `eval` は残ったまま） | 承認 422 `line_break_in_line`、verify-run 409 `not_approved` |

最後の行は `tests/integration/test_verify_line_breaks.py` の `_setup`・`SHIFT` を修正前のコードで動かした結果（作業用の pytest ファイル）。
AL-082 は同じ形を実 Semgrep と Bandit 1.9.4 で確かめている。この試験の検査器は Bandit の代役で、`ast` の `lineno` を使う（Bandit と同じ数え方）。

### 新しい試験（3 ファイル・339 件）の修正前後
修正前のコード（`git checkout` で `patching.py`・`applier.py` だけを戻した状態）: **293 failed / 46 passed**。修正後: **339 passed**。

| 試験 | 修正前の失敗 / 件数 |
|---|---|
| `test_line_break_inside_a_diff_line_is_rejected`（追加・削除・文脈 × 9 文字） | 27 / 27 |
| `test_line_break_in_hunk_header_is_rejected` | 9 / 9 |
| `test_line_break_after_crlf_normalisation_is_rejected`・`test_al082_f1_hidden_code_after_comment_is_rejected`・`test_line_limit_counts_python_lines` | 3 / 3 |
| CRLF の適用（`keeps_bytes_outside_hunks`・`two_hunks_with_context`・`no_newline_at_end`・`mixed_line_endings`） | 4 / 4 |
| `test_file_with_lone_cr_is_not_rewritten` | 4 / 4 |
| `test_matches_git_for_crlf_and_empty_files`（実 git の差分） | 5 / 6（`empty_add` は修正前も通る） |
| `test_nfkc_spelling_of_banned_terms_is_rejected` | 10 / 10 |
| `test_control_characters_in_added_lines_are_rejected`・`test_al082_i1_trojan_source_line_is_rejected` | 23 / 23 |
| `test_add_without_newline_to_empty_file`（I3） | 1 / 1 |
| 性質: `test_line_endings_apply_exactly_as_validated` | 49 / 80 |
| 性質: `test_file_with_lone_cr_is_never_rewritten` | 76 / 80（通った 4 件は単独の CR を入れる行が無い組み合わせ） |
| 性質: `test_line_break_in_any_diff_line_is_rejected` | 80 / 80 |
| E2E: `test_al082_f1_cr_line_shift_never_reaches_verified`・`test_crlf_target_file_keeps_bytes_outside_hunks` | 2 / 2 |
| 対照（修正前も通る）: 改行ありの空のファイルへの追加・差分全体の CRLF の正規化・タブ・全角の禁止語でない文・元の行の照合・`\x0c` 等のハンクの外の保持・`LineMap` の CRLF・`real_fix_still_verified` | 0 / 10 |

性質テストの規模（シード 0〜79）: 80 件の差分、157 ファイル（CRLF 59・LF 63・空 35）、古い側の末尾に改行の無いもの 26・新しい側 38、
差分全体を CRLF にしたもの 47。単独の CR を入れた組み合わせは 74 件。各適用で、適用後の各行について `LineMap.to_old` の行と元の行の内容が
Python の行の数え方（`\r\n`・`\r`・`\n` で区切る）で一致することも確かめた。

## 試験
- 新規の 3 ファイルはすべて `safety` マーカー付き。外部への接続・実コンテナは使わない（実 git は差分の生成にだけ使う）。
- 既存の試験: 変更していない。差分・適用・verify に関わる既存の試験（`test_patching*.py`・`test_patch_consistency*.py`・`test_applier.py`・
  `test_repro_runner.py`・`test_host_repro_spec.py`・`test_redteam_inputs.py`・`test_verify_worker*.py`・`test_external_finding_e2e.py`）は修正後も 583 passed。
- 全体の結果は末尾の「検査の結果」。

## 既知の制限
- **単独の CR を含むファイルは、当てる差分が正しくても修正できない**（`lone_cr_in_file`。fail-closed）。ハンクから離れた場所の CR でも拒否する。
- **`\x0c`・U+2028 等を含む行はハンクに入れられない**（差分の行に書けないため）。そうした行の隣を直す差分は、文脈を 0 行にするか行を避ける必要がある。
- **`str.splitlines` で行番号を数える検査器**とは、`\x0c`・U+2028 等を含むファイルで `LineMap` がずれうる。製品の検査器（Semgrep・Opengrep・
  Bandit・Gitleaks・Trivy）はこの数え方をしない（コードを読んだ範囲。Gitleaks・Trivy・Opengrep の行番号は実行して確かめていない）。
- **LF と CRLF が混在するファイル**では、足した行は LF になる（ハンクの外・文脈行の改行は元のまま）。
- 禁止語の照合は従来どおり多層防御の 1 つで、`getattr` と文字列の連結での回避は残る（ADR-026 の受容済みの残リスク）。NFKC で全角の文字列も
  照合するので、全角で禁止語を書いた文字列リテラル・コメントも拒否する（誤検知の方向）。
- 制御文字の拒否は追加行だけ。文脈行・削除行（既にファイルにある行）の制御文字は拒否しない。
- `apps/web` の文言は `tsc --noEmit` と `eslint lib/actionTexts.ts` だけ確かめた（画面での表示は確かめていない）。
- AL-082 の作業用スクリプト（総当たり・実 Bandit）は参照しただけで、このブランチでは実行していない。実 Bandit・実 Semgrep での F1 の再確認はしていない
  （承認の段階で拒否されるので、検査器まで届かない）。

## 検査の結果
- `scripts/check-python.sh -q -rs`: **3541 passed, 16 skipped**（8 分 47 秒）、`safety tests: no skips`、終了コード 0。SKIP 16 件はすべて
  safety でない docker の試験（Bandit の固定イメージ未作成 7・Opengrep の固定イメージ未作成 8・Trivy の DB の取得失敗 1）。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 533 files already formatted / `uv run mypy`: no issues（120 files）。
- `apps/web`: `npm ci`（lock どおり）の後、`npm run typecheck`（`tsc --noEmit`）と `npx eslint lib/actionTexts.ts` がエラーなし。
- 変更したファイルに、目に見えない制御文字・双方向制御文字・行区切りがそのまま書かれていないこと（`\uXXXX` の形で書いたこと）を確かめた。
