# AL-079 差分の検証器と適用器の食い違いの解消・固定テストの件数比較（AL-076 M1・M2・L1）の記録

- 実施日: 2026-12-02 / ブランチ: `claude/al-079-patch-consistency`（基点 `5e81092`）。push していない
- 要件: FR10 FR11 NFR01 NFR02 / 試験: T10 T11
- **状態: 未完了（人の判断待ち）**。仕様どおりの厳密な規則で実装すると、行数の合わない差分を使う既存の試験 35 件が失敗する。
  指示に従い規則は緩めず、[ADR-029](../adr/ADR-029-hunk-count-mismatch-fixtures.md)（提案）で判断を求めている。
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
| `docs/adr/ADR-029-hunk-count-mismatch-fixtures.md`・`docs/adr/README.md` | 仕様と既存の試験の矛盾の ADR 案 |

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
- 既存の試験: 変更していない。
- 全体の実測（厳密な規則、`uv run pytest -q tests`）: **35 failed, 2945 passed, 16 skipped**（7 分 41 秒）。失敗 35 件はすべて
  ADR-029 の表のフィクスチャ（`@@` の行数が本文と合わない差分）による。内訳: `test_patching.py` 3、`test_patching_shadowing.py` 7、
  `test_publish_api.py` 6、`test_redteam_api.py` 14、`test_repair_approve.py` 1、`test_verify_api.py` 3、`test_verify_worker.py` 1。
- 確認のため一時的に「途中で切れたハンクを検証では通す」緩和（ADR-029 案 B）を入れて該当 7 ファイルを流すと、2 failed / 198 passed
  （`test_too_large_rejected` と `test_line_shift_does_not_create_new_severe`）。後者のフィクスチャは新しい側が 13 行なのに `+1,14` で、
  AL-079 が必須とする適用器の新しい側の照合だけで失敗する。緩和は元に戻した（コミットに含めていない）。
- `scripts/check-python.sh -q -rs`・`ruff check .`・`ruff format --check .`・`mypy` の結果は末尾の「検査の結果」。

## 既知の制限
- **未解決（P0）**: 上の 35 件。ADR-029 の判断（推奨は案 A: 規則は厳密のまま、フィクスチャの `@@` の数字だけを本文に合わせる）が出るまで AL-079 は完了ではない。
- git が引用符で囲むパス（タブ・引用符・既定の `core.quotepath` での非 ASCII 等）は、従来どおり拒否される（`malformed_header`）。
- 大文字小文字を区別しないファイルシステムでの別名（`Tests/…`・`App.py` と `app.py`）は、`security_tests/` 以外は従来どおり区別しない（本 Issue の範囲外）。
  Unicode の正規化形（NFC/NFD）の違いも同様。
- パスの途中の空白（`tests /x.py`）は正規化で値が変わらないため受け付ける（別のディレクトリとして扱われる）。
- ハンクヘッダーの `@@` の後ろの関数名の部分は適用されないため検査していない（人の確認画面には表示される）。
- 固定テストの件数の一致は、偽の結果行（ADR-026 の A1）が元と同じ件数を書けば通る。件数の一致は多層防御の 1 つで、ADR-026 の残リスクは変わらない。
- `compare_test_runs` は件数を返さないランナー（試験用の代役）では従来どおり件数を比べない。
- 画面の文言（`actionTexts.ts`）は型検査・lint・E2E を実行していない（node_modules が無い）。

## 検査の結果
- `scripts/check-python.sh -q -rs`: **35 failed, 2945 passed, 16 skipped**（7 分 50 秒）、終了コード 1。失敗は上記 35 件（ADR-029）。
  pytest の失敗でスクリプトが止まるため safety の SKIP 判定の段は走らないが、SKIP 16 件はすべて safety マーカーの無い Docker 依存の試験
  （`test_bandit_docker.py` 7・`test_opengrep_docker.py` 8: イメージ未ビルド、`test_trivy_docker.py` 1: DB の取得失敗）で、**safety の SKIP は 0**。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 504 files already formatted / `uv run mypy`: no issues found in 120 source files。
