# AL-079 差分の検証器と適用器の食い違いの解消・固定テストの件数比較（AL-076 M1・M2・L1）の記録

- 実施日: 2026-12-02 / ブランチ: `claude/al-079-patch-consistency`（基点 `5e81092`）。push していない
- 要件: FR10 FR11 NFR01 NFR02 / 試験: T10 T11
- 状態: 完了。仕様どおりの厳密な規則で実装すると、`@@` の行数が本文と合わない既存の試験のフィクスチャで 35 件が失敗した。
  規則は緩めず [ADR-029](../adr/ADR-029-hunk-count-mismatch-fixtures.md) で判断を求め、2026-12-02 に採用（利用者の「推奨で進めて」により案 A・Q2 は直す）。
  フィクスチャの `@@` の数字だけを直した（下の「ADR-029 によるフィクスチャの修正」）。
- コミット: `4d8cd1b`（実装と ADR 案。WIP）→ 本コミット（フィクスチャの修正・ADR-029 の採用・記録の更新）
- 依存の追加・変更: なし。使用した版: Python 3.13.18、uv（lock 固定、`uv sync --frozen`）、ruff 0.17.6、mypy 1.20.2、pytest 9.2.0

## 変更
| ファイル | 内容 |
|---|---|
| `packages/core/src/aegis_core/patching.py` | 差分の解析を 1 つにした（`parse_patch`・`Hunk`・`FilePatch`）。`canonical_patch_path` が正規化で値が変わるパスを拒否する（M1）。`diff --git a/X b/X`・`--- a/X`・`+++ b/X` の 3 つが同じ X を指すことを必須にした。ハンクの本文は `@@` の行数で読み、範囲内の行は `+++`/`---` で始まっても本文として数え、追加行は禁止語を検査する（M2）。行数の不一致・ハンクの外の余計な行・重なる/順番が逆/新しい側の開始行が食い違うハンク・最初の `diff --git` より前の行・`index` 以外の拡張ヘッダー（モード変更・バイナリ等）を拒否する |
| `packages/core/src/aegis_core/applier.py` | 独自の解析と `normalize_path` をやめ、`patching.parse_patch` の結果（検証したパスそのもの）を使う。古い側に加えて新しい側の行数も照合する（M2）。途中の要素がリンクのパスを拒否する。「改行なし」の印とファイルの末尾が合わなければ拒否する |
| `apps/api/src/aegis_api/test_runner.py` | `compare_test_runs`: 固定テストの実行件数・スキップ件数が元と一致しなければ不合格（L1。従来は候補が多い場合を受け入れた）。合言葉は「読めない」とする注記を事実（フレームをたどれば読める）に直した |
| `apps/web/lib/actionTexts.ts` | 新しい拒否コード 4 つ（`non_canonical_path`・`malformed_header`・`malformed_hunk`・`no_hunks`）の画面の文言。node_modules が無く `tsc`・lint は実行していない |
| `tests/unit/test_patch_consistency.py` | M1・M2 の再現と境界の試験（新規） |
| `tests/unit/test_patch_consistency_property.py` | 性質テスト（新規。シード固定の生成器、外部接続なし） |
| `tests/security/test_fixed_test_counts.py` | L1 の試験（新規） |
| `docs/adr/ADR-029-hunk-count-mismatch-fixtures.md`・`docs/adr/README.md` | 仕様と既存の試験の矛盾の ADR（採用: 案 A・Q2 は直す） |
| 既存の試験 8 ファイル | ADR-029 案 A: フィクスチャの `@@` の数字だけを本文に合わせた（下の表） |

新しい拒否コード: `non_canonical_path`（パスの形）、`malformed_header`（ファイルの見出しの欠け・不一致・未対応の拡張ヘッダー）、
`malformed_hunk`（ハンクの形・行数・余計な行）、`no_hunks`（ハンクの無いファイル）。`..`・絶対パスは従来どおり `forbidden_path`。

## 実測（修正前 `5e81092` / 修正後）
AL-076 の再現を同じ形で書いた作業用スクリプト（リポジトリの外、合成のファイルのみ）で `validate_patch` と `apply_patch` に通した。

| 再現 | 修正前 | 修正後 |
|---|---|---|
| M1: 12 通り（直書き 4・`./` 付き 5・前後に空白で `---`/`+++` 行なし 3） | 検証を通った 8・適用された 8（`./tests/test_x.py` 等を検証し、`tests/test_x.py` 等を書き換え） | 検証を通った 0・適用された 0 |
| M2: 4 通り（禁止語入りの `+++` 行を行数に含める/含めない、`+++0` を 5,000 行足す（行数に含める/含めない）） | 検証を通った 4（どれも added=1 と数えた）・適用された 4 | 検証を通った 0・適用された 0（禁止語は `test_weakening`、5,000 行は `too_large`、行数に含めない形は `malformed_hunk`） |
| L1: `compare_test_runs(passed, passed, ran 1, ran 99)` | passed | failed |

新しい試験（3 ファイル・210 件）: 修正前のコードでは **147 failed / 63 passed**、修正後は **210 passed**。
修正前に失敗した内訳は、M1 の `./` 5・空白 3・正規でないパス 15・見出しの不一致 9・未対応の拡張ヘッダー 5、M2 の各再現 10・行数の不一致 15・
並び 2、性質テスト 77（生成した差分 17・崩した差分 60。例: 検証したパスは `./app/util.py`、適用器が書いたのは `app/util.py`）、L1 3 など。

性質テストの規模: 生成した差分 60（シード 0〜59、1〜3 ファイル、文脈 0/1/3 行、ヘッダーや印に見える内容の行を含む）。
崩した差分 1,680（各シード 28）: 拒否 1,363（`malformed_hunk` 612・`non_canonical_path` 480・`forbidden_path` 125・`malformed_header` 113・`no_hunks` 33）、
受理 317。受理したものはすべて、適用器が要約のファイルだけを変え、行数の増減が要約の追加−削除と一致し、禁止パスのおとりは一度も変わらなかった。

## 試験
- 新規: `tests/unit/test_patch_consistency.py`（M1: `./`・空白・正規でないパス 17 種・見出しの欠けと不一致 9 種・`diff --git` 行の形 5 種・拡張ヘッダー 5 種・`/dev/null`・最初のファイルより前のハンク・ハンクの無いファイル。M2: `+++` 行の検査と数え方・`---` 行・5,000 行・行数の不一致 15 種・ハンクの重なりと順番・新しい側の開始行・「改行なし」の印・適用器の新しい側の照合）、
  `tests/unit/test_patch_consistency_property.py`（生成 60・崩し 60）、`tests/security/test_fixed_test_counts.py`（L1）。すべて `safety` マーカー付き。
- 既存の試験: 主張・パラメーター・本文の行・試験名・期待値は変更していない。ADR-029 の採用後、フィクスチャの `@@` の数字だけを直した（次節）。
- フィクスチャ修正前の全体の実測（厳密な規則、`uv run pytest -q tests`）: **35 failed, 2945 passed, 16 skipped**（7 分 41 秒）。失敗 35 件はすべて
  ADR-029 の表のフィクスチャ（`@@` の行数が本文と合わない差分）による。内訳: `test_patching.py` 3、`test_patching_shadowing.py` 7、
  `test_publish_api.py` 6、`test_redteam_api.py` 14、`test_repair_approve.py` 1、`test_verify_api.py` 3、`test_verify_worker.py` 1。
- 確認のため一時的に「途中で切れたハンクを検証では通す」緩和（ADR-029 案 B）を入れて該当 7 ファイルを流すと、2 failed / 198 passed
  （`test_too_large_rejected` と `test_line_shift_does_not_create_new_severe`）。後者のフィクスチャは新しい側が 13 行なのに `+1,14` で、
  AL-079 が必須とする適用器の新しい側の照合だけで失敗する。緩和は元に戻した（コミットに含めていない）。
- `scripts/check-python.sh -q -rs`・`ruff check .`・`ruff format --check .`・`mypy` の結果は末尾の「検査の結果」。

## ADR-029 によるフィクスチャの修正
決定: ADR-029 案 A・Q2 は直す（2026-12-02、調整役のエージェントが利用者の常設の指示「推奨で進めて」を適用して伝えた）。
変えたのは `@@ -a,b +c,d @@` の数字だけ（`test_patching.py` の `_diff` は本文の行数から計算する式）。本文の行数は修正前と同じ。

| ファイル:行 | 前 | 後 | 本文の実数（古い側/新しい側） |
|---|---|---|---|
| `tests/unit/test_patching.py:16` | `..., "+++ b/" + path, "@@ -1,3 +1,4 @@"]` | `hunk = f"@@ -{int(removed > 0)},{removed} +{int(added > 0)},{added} @@"` と `..., "+++ b/" + path, hunk]`（2 行） | `removed` / `added`（既定 1/2 → `@@ -1,1 +1,2 @@`、`added=301, removed=0` → `@@ -0,0 +1,301 @@`） |
| `tests/unit/test_patching_shadowing.py:16` | `"@@ -1,2 +1,2 @@"` | `"@@ -1 +1 @@"` | 1/1 |
| `tests/integration/test_publish_api.py:26` | `@@ -1,2 +1,3 @@\n-bad\n+good\n+safe\n` | `@@ -1 +1,2 @@\n-bad\n+good\n+safe\n` | 1/2 |
| `tests/integration/test_redteam_api.py:45` | 同上 | 同上 | 1/2 |
| `tests/integration/test_repair_approve.py:24` | 同上 | 同上 | 1/2 |
| `tests/integration/test_verify_api.py:26` | 同上 | 同上 | 1/2 |
| `tests/model_server_support.py:126`（Q2） | 同上 | 同上 | 1/2 |
| `tests/integration/test_verify_worker.py:365`（`SHIFT_FIX`） | `@@ -1,3 +1,14 @@\n import os\n-run(bad())\n` | `@@ -1,3 +1,13 @@\n import os\n-run(bad())\n` | 3/13 |

既存の試験ファイルの差分が `@@` の行（と `_diff` の計算）だけであることの確認:

```
$ git diff 5e81092 --stat -- tests/ ':(exclude)tests/unit/test_patch_consistency.py' \
    ':(exclude)tests/unit/test_patch_consistency_property.py' ':(exclude)tests/security/test_fixed_test_counts.py'
 tests/integration/test_publish_api.py    | 2 +-
 tests/integration/test_redteam_api.py    | 2 +-
 tests/integration/test_repair_approve.py | 2 +-
 tests/integration/test_verify_api.py     | 2 +-
 tests/integration/test_verify_worker.py  | 2 +-
 tests/model_server_support.py            | 2 +-
 tests/unit/test_patching.py              | 3 ++-
 tests/unit/test_patching_shadowing.py    | 2 +-
 8 files changed, 9 insertions(+), 8 deletions(-)

$ git diff 5e81092 -U0 -- tests/ <同じ除外> | grep -E '^[-+]' | grep -vE '^(\+\+\+|---) [ab/]'
-    "+++ b/app/tasks.py\n@@ -1,2 +1,3 @@\n-bad\n+good\n+safe\n"      ← publish_api / redteam_api / repair_approve / verify_api（4 回）
+    "+++ b/app/tasks.py\n@@ -1 +1,2 @@\n-bad\n+good\n+safe\n"
-    "@@ -1,3 +1,14 @@\n import os\n-run(bad())\n"                    ← verify_worker（SHIFT_FIX）
+    "@@ -1,3 +1,13 @@\n import os\n-run(bad())\n"
-        "@@ -1,2 +1,3 @@\n-bad\n+good\n+safe\n"                        ← model_server_support（Q2）
+        "@@ -1 +1,2 @@\n-bad\n+good\n+safe\n"
-    lines = [..., "+++ b/" + path, "@@ -1,3 +1,4 @@"]                    ← test_patching の _diff
+    hunk = f"@@ -{int(removed > 0)},{removed} +{int(added > 0)},{added} @@"
+    lines = [..., "+++ b/" + path, hunk]
-    lines = [..., "+++ b/" + path, "@@ -1,2 +1,2 @@"]                    ← test_patching_shadowing の _diff
+    lines = [..., "+++ b/" + path, "@@ -1 +1 @@"]
```

（`...` は変わっていない `f"diff --git a/{path} b/{path}", "--- a/" + path` の省略、`←` 以降は注記。同じ行は 1 回だけ示した）
変更行は 8 ファイル・削除 8 行・追加 9 行で、すべて `@@` の数字（と `_diff` の計算の 1 行）。assert・パラメーター・本文の行・試験名・期待値の行は差分に無い。

`tests/unit/test_patching_shadowing.py:53`（`test_stdlib_name_in_hunk_header_rejected`）にも同じ形の行数の誤りがあるが、ADR-029 の表に無く、
禁止パスで先に拒否される（試験は合格する）ため変更していない。

修正後、ADR-029 の表の 35 件を含む該当 7 ファイルは **200 passed**（52.6 秒）。

## 既知の制限
- git が引用符で囲むパス（タブ・引用符・既定の `core.quotepath` での非 ASCII 等）は、従来どおり拒否される（`malformed_header`）。
- 大文字小文字を区別しないファイルシステムでの別名（`Tests/…`・`App.py` と `app.py`）は、`security_tests/` 以外は従来どおり区別しない（本 Issue の範囲外）。
  Unicode の正規化形（NFC/NFD）の違いも同様。
- パスの途中の空白（`tests /x.py`）は正規化で値が変わらないため受け付ける（別のディレクトリとして扱われる）。
- ハンクヘッダーの `@@` の後ろの関数名の部分は適用されないため検査していない（人の確認画面には表示される）。
- 固定テストの件数の一致は、偽の結果行（ADR-026 の A1）が元と同じ件数を書けば通る。件数の一致は多層防御の 1 つで、ADR-026 の残リスクは変わらない。
- `compare_test_runs` は件数を返さないランナー（試験用の代役）では従来どおり件数を比べない。
- 画面の文言（`actionTexts.ts`）は型検査・lint・E2E を実行していない（node_modules が無い）。

## 検査の結果
最終（ADR-029 のフィクスチャ修正後）:
- `scripts/check-python.sh -q -rs`: **2980 passed, 16 skipped**（7 分 51 秒）、終了コード 0、`safety tests: no skips`。
  SKIP 16 件はすべて safety マーカーの無い Docker 依存の試験（`test_bandit_docker.py` 7・`test_opengrep_docker.py` 8: イメージ未ビルド、
  `test_trivy_docker.py` 1: DB の取得失敗）。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 504 files already formatted / `uv run mypy`: no issues found in 120 source files。

参考（フィクスチャ修正前、`4d8cd1b` の時点）:
- `scripts/check-python.sh -q -rs`: **35 failed, 2945 passed, 16 skipped**（7 分 50 秒）、終了コード 1。失敗は上記 35 件（ADR-029）。
  pytest の失敗でスクリプトが止まるため safety の SKIP 判定の段は走らないが、SKIP 16 件はすべて safety マーカーの無い Docker 依存の試験
  （`test_bandit_docker.py` 7・`test_opengrep_docker.py` 8: イメージ未ビルド、`test_trivy_docker.py` 1: DB の取得失敗）で、**safety の SKIP は 0**。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 504 files already formatted / `uv run mypy`: no issues found in 120 source files。
