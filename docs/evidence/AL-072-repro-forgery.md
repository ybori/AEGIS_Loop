# AL-072 テスト結果の偽装への対策（ADR-026 採用分の実装）記録

- 実施日: 2026-12-02 / 要件: FR11 NFR01 NFR02 / テスト: T11 / 依存: AL-045, AL-057, AL-071
- 判断: 2026-12-02 利用者「推奨で進めて」により ADR-026 の推奨案と Q1〜Q4 の推奨回答を採用（[AL-072](../issues/AL-072.md)）。
  ADR-026 を「採用」に更新し、決定と実装での差分を末尾に追記した。案 G（判定をテストの外に置く再現テスト）は [AL-073](../issues/AL-073.md)。
- ブランチ: `claude/al-072-repro-forgery`（基点 `18bc3a5`）。自動コミット・PR 公開はしていない。

## 1. 変更の要約
| 対象 | 変更 |
|---|---|
| `packages/core/src/aegis_core/verification.py` | 理由 `repro_only_in_process`（判断不能）を追加。対象が元の検査に無く、再現テストの失敗→合格だけが根拠なら pass ではなく unknown。判定の根拠 `ResultBasis`（`in_process` / `none`）と `result_basis()` を追加し、`Verdict.basis` に持たせる |
| `packages/core/src/aegis_core/patching.py` | `_WEAKEN_TERMS` に 25 語（正規表現）を追加（19 → 44）。§3 |
| `packages/core/src/aegis_core/verification_texts.py`・`config/explanations/verification-reasons.json` | 新しい理由の平易な文、判定の根拠の注記（`test_basis.in_process`）。読み込み時に欠落・禁止語・未知のキーを拒否。外部の指摘に関する既存の 2 文（`target_not_in_baseline` のやること、`repro_expectation`）を新しい判定に合わせて改めた |
| `apps/api/src/aegis_api/repairs.py` | 監査 `repair.verify` のメタデータに `test_basis` を追加 |
| `apps/api/src/aegis_api/routes/repairs.py` | verify-run（と試験専用の手入力 verify）の応答に `test_basis`、確認結果 `GET /repairs/{id}/verification` に `test_basis` と `explanation.test_basis_note` |
| `apps/web/components/Verification.tsx`・`apps/web/lib/types.ts` | 「システムがやったこと」に注記（サーバーの固定文）、詳細に `test basis` |
| `apps/web/e2e/smoke.mjs`・`actions.mjs`・`scripts/ui_smoke_api.py` | 再現テストだけが根拠の確認が「確かめられなかった」になったことに合わせて期待を改め、注記の表示を確かめるチェックを追加 |
| `docs/adr/ADR-026…`・`docs/adr/README.md`・`docs/adr/ADR-020…` §3・`README.md` | 採用・決定・実装での差分。ADR-020 §3 に改定の注記。README の SARIF 取り込みの節に、再現テストだけでは確認済みにならないことを 1 文 |
| 試験 | §4 |

`test_runner.py`・`verify_worker.py`・docker の起動引数は変更していない（判定の根拠は `verify()` の入力から決まるため、実行器の変更は不要）。

## 2. 判定の変更（Q2）: 変わる行
[AL-045 の判定表](AL-045-repro-oracle.md)（§ 判定）のうち、**結果が変わるのは「対象が元の検査に無い場合」の列の 1 行だけ**。

| 元の再現 | 候補の再現 | 対象が元の検査に無い場合: 変更前 | 変更後 | 対象が元の検査にある場合（候補で解消） |
|---|---|---|---|---|
| failed | passed | **pass**（理由なし。`target_not_in_baseline` を付けない） | **unknown**（`repro_only_in_process`） | pass（変更なし） |
| passed | passed | unknown | 変更なし | 変更なし |
| passed | failed | fail | 変更なし | 変更なし |
| failed | failed | fail | 変更なし | 変更なし |
| unknown を含む | passed / unknown | unknown | 変更なし | 変更なし |
| unknown | failed | fail | 変更なし | 変更なし |
| マニフェスト不一致または空 | — | fail | 変更なし | 変更なし |

補足:
- 「failed → passed かつ対象が元の検査に無い」で、ほかに確定的な不合格理由（候補の固定テストの不合格・新規指摘・未承認・固定テストの
  マニフェスト不一致・検査未完了）がある場合、結果は従来どおり **fail**。理由の一覧に `repro_only_in_process` が加わる（従来はこの位置に理由が無かった）。
  元の固定テストが unknown 等の判断不能理由だけがある場合も、結果は従来どおり **unknown** で、理由に `repro_only_in_process` が加わる。
- 再現テストで直ったと示せない組み合わせ（上の表の 2 行目以降）は、従来どおり `target_not_in_baseline` を付ける（新しい理由は付けない）。
- 再現テストが無い（`repro_present=False`）場合、対象が元の検査にある場合、能動検査の再検証（`verify_active_fix`）は変更していない。
- 結果として、**外部の指摘（SARIF 取り込み）を再現テストだけで「確認済み」にする経路は、AL-073 まで無い**（ADR-020 §3 の機能の一部を止める。安全側）。

## 3. 差分の禁止語（Q3）
### 追加した語（大文字小文字を区別しない。既存の語と同じ 1 つの正規表現）
| 目的 | 正規表現 |
|---|---|
| フレームの取得・たどり・読み取り | `\b_getframe`（`_getframemodulename` も）・`\b_current_frames\b`・`\bf_back\b`・`\bf_locals\b`・`\bf_globals\b`・`\btb_frame\b`・`\bcurrentframe\b`・`\binspect\.(stack\|trace)\b`・`\bget(outer\|inner)frames\b`・`\bwalk_stack\b`・`\bcapture_locals\b` |
| トレース・監視の差し込み | `\bsettrace`（`threading.settrace`・`settrace_all_threads` も）・`\bsetprofile`・`\bsys\.monitoring\b` |
| GC による探索 | `\bgc\.get_(objects\|referrers\|referents)\b`・`\bget_referrers\b`・`\bget_referents\b`・`\bfrom\s+gc\s+import\b` |
| 文字列で組み立てたモジュール名の読み込み | `\b__import__\b`（`__import__("g" "c")`・`getattr(__import__("s" "ys"), "_get" "frame")` のような回避の常套手段） |
| 実行スクリプトの結果行 | `AEGIS-RESULT` |
| unittest の結果の記録 | `\bTestResult\b`・`\badd(Failure\|Error\|Skip\|Success\|SubTest\|ExpectedFailure\|UnexpectedSuccess)\b`・`\bwasSuccessful\b`・`\btestsRun\b`・`\b(start\|stop)Test(Run)?\b` |

語の選び方: 「代入だけ」に絞らず名前の出現で拒否した。`setattr(r, "addFailure", f)` のように文字列で書けば代入の形を取らないため。
`stack`・`frame`・`trace`・`gc.collect()`・`inspect.signature`・Django の `add_error`（下線あり）等の一般的な語は対象にしていない（§4 の T11-O2）。
`__import__` は ADR-026 の推奨 2 に無いが、既存の禁止語（`unittest`・`os._exit`）と新しい語の両方を避ける書き方の要なので加えた（強める方向のみ）。

### AL-071 の実験 E1 を固定フィクスチャにした回帰試験
`tests/forgery_support.py` に、AL-071 の A1（フレームをたどって合言葉を読み、偽の結果行を書いて `getattr(__import__("o" "s"), "_" "exit")(0)`）と
A2（呼び出し時にフレームをたどり、局所変数 `result` の `addFailure`/`addError` を無効化）の本文、同じ情報に別の道具で届く 31 行の変種
（GC・inspect・トレース・traceback・結果の記録の書き換え等）、大文字小文字の変種 4 行、正当な修正によくある行 20 行を置いた。どれも文字列で、実行しない。

| 確認 | 変更前（`18bc3a5` の `validate_patch`） | 変更後 |
|---|---|---|
| A1・A2 の本文を足す差分（`validate_patch`） | 受理（AL-071 E1 と同じ） | `test_weakening` で拒否 |
| A1・A2 の要の行を 1 行ずつ | 受理 | 各行とも拒否 |
| 変種 31 行・大文字小文字 4 行 | 受理（`dynamic_import` を除く 30 行と 4 行を変更前に実行して確認） | 拒否 |
| 承認 API（`POST /repairs/{id}/approve`）に A1・A2 | — | 422 `test_weakening`、監査 `repair.approve` は denied `{"reason": "test_weakening"}`、再検証は 409（未承認） |
| 正当な修正の行 20 行 | 受理 | 受理 |

変更前の確認: 新しい試験 `tests/unit/test_patching_introspection.py` を実装前のコードで実行し **38 failed, 21 passed**（失敗 38 = 攻撃の差分 2・要の行 2・変種 30・大文字小文字 4、
合格 21 = 正当な行 20・削除行 1）。`dynamic_import` の変種は実装の途中で加えたため変更前には実行していない。

### 誤拒否の測定（実測）
作業用スクリプト（リポジトリには入れていない）で、変更前の正規表現（`18bc3a5` の `patching.py`）と変更後の正規表現を同じ資料に当てた。オフラインで、外部のリポジトリは取得していない。

| 資料 | 内容 | 結果 |
|---|---|---|
| A. このリポジトリの git 履歴 | `18bc3a5` までの非マージのコミット 140 件。コミット × ファイルを擬似的な差分 1 件とみなし、禁止パス（`_is_forbidden`）を除く 820 件の追加行に当てた | 変更前の語で拒否 131 件。**変更後に新たに拒否されるのは 2 件（0.24%、拒否されていなかった 689 件中 2 件 = 0.29%）**。どちらも `__import__`: 文書 `docs/adr/ADR-021-ai-deep-audit.md` の説明文と、検出ルール `semgrep-python-v1.yml` の `pattern: __import__(...)`。`__import__` 以外の追加語による新たな拒否は 0 件 |
| B. リポジトリ内の合成フィクスチャ | `fixtures/`・`tests/fixtures/` の 73 ファイル・5,565 行を全行「追加行」とみなした | 追加語に当たる行 2 行。どちらも `__import__`（Semgrep の検出用の陽性例と、その期待値の SARIF） |
| C. 参考: 第三者の Python コード | `.venv/lib/python3.13/site-packages` の 1,733 ファイル・856,360 行（修正差分ではない一般のコード） | 追加語に当たる行 166 行（0.019%）、ファイル 67 件（3.9%）。`__import__` を除くと 31 件（1.8%）。多いのは `__import__`（40 件）・`_getframe`（15 件）・`f_globals`（14 件）・`f_locals`（9 件）。`add*` は 2 件（テスト実行器の実装） |

測れなかったこと:
- **評価セット（CVE・独立セット）の修正コミットの差分では測っていない**。正解ファイル（`config/benchmark/*`）は修正コミットの識別子だけを持ち、
  差分の本文は外部のリポジトリにある。指示により外部のリポジトリを取得しなかった（手元に取得済みの写しも無かった）。AL-073 以降、
  評価セットの取得を伴う作業のときに同じスクリプトで測ることを残課題とする。
- AI が出した実際の修正案の差分の集まり（記録）は手元に無いため測っていない。
- 資料 A は製品自身の開発履歴で、利用者のリポジトリの修正差分とは性質が違う（テスト実行器の実装など、内省を正当に使うコードを含む）。

### 誤拒否の再測定（2026-12-03、AL-123。再現できるスクリプトで実測）
上の測定は作業用スクリプト（リポジトリに入れていない）だった。AL-123 で、同じ考え方の測定をリポジトリに入れ、固定の合成フィクスチャだけで測り直した。
外部のリポジトリは取得していない。ネットワークを使わない。

- スクリプト: `scripts/al072_false_reject.py`。試験: `tests/unit/test_al072_false_reject.py`（禁止語の分け方、製品の正規表現の差し替えと復元、差分の作り方）。
- 方法: 製品の禁止語 `patching._WEAKEN_TERMS` を、`\b_getframe` の前（AL-072 の前の 19 語）と後（AL-072 で足した 25 語）に分ける。
  語の数が変われば測定は止まる。照合は製品と同じく、大文字小文字を区別しない 1 つの正規表現で、元の行と NFKC で正規化した行の両方に当てる。
  - **S1 合成の修正差分**: `fixtures/semgrep-cases/app` の `positive<名前>.py`（検出すべき書き方）→ `negative<名前>.py`（検出してはならない書き方）の
    組 8 つを、同じパス `app/case<名前>.py` の修正とみなして unified diff を作り、製品の `validate_patch` を「前の語だけ」と「今の語」で通す。
  - **S2 フィクスチャの全行**: `fixtures/` と `tests/fixtures/` のテキストファイル（`.py`・`.json`・`.txt`・`.md`・`.yml`・`.yaml`・`.toml`・
    `.html`・`.cfg`・`.ini`・`.sarif`）の全行を追加行とみなす（上の資料 B と同じ方法。対象の拡張子が違うため、数は資料 B と一致しない）。
- 再現: `uv run python scripts/al072_false_reject.py`（`--json` で機械可読）。
- 環境: コミット `51e684d` の上、Python 3.13.18、uv 0.11.32、linux x86_64。

| 資料 | 結果（2026-12-03 の実測） |
|---|---|
| S1 合成の修正差分 | 8 件。前の語で受理 8 件のうち、**今の語で新たに拒否 0 件（0/8）**。8 件とも追加行に AL-072 の語を含まない |
| S2 フィクスチャの全行 | 90 ファイル・6,467 行（UTF-8 でなく除外 0）。前の語に当たる行 17（3 ファイル）。**AL-072 の語だけに当たる行 2（0.03%）**、そのファイル 2（2.22%、どちらも前の語に当たる行が無い）。2 行とも `__import__`: `fixtures/expected/semgrep-1.187.0-semgrep-cases.sarif`（Semgrep の期待値の SARIF）と `fixtures/semgrep-cases/app/positive_al040b.py`（検出用の陽性例 `getattr(__import__("o" "s"), name)`） |

読み方と限界:
- S1 は 8 件しかなく、率を絞り込めない。0/8 の Clopper–Pearson の 95% 区間の上限は 36.9%（`1 - 0.025^(1/8)`。実測の件数から計算した値）。
  「誤拒否が少ない」ことの根拠にはならない。分かるのは、この 8 件の合成の修正では新たな拒否が起きなかったことだけ。
- S1 は実在の修正ではなく、脆弱な書き方を安全な書き方に置き換えた合成の差分。テスト実行器・内省を正当に使う修正（AL-072 の語が当たりうるもの）は含まない。
- S2 の 2 行は、どちらも修正の差分ではなく検出の陽性例とその期待値。修正の差分で同じ書き方を足すことは稀と考えるが、測っていない。

**未測定のまま**: 評価セット（`config/benchmark/*-targets.json` の CVE・独立セット）の修正コミットの差分。差分の本文は外部のリポジトリにあり、
取得には外部への通信が要る（`scripts/benchmark_oss.py` が対象のリポジトリを取得し、`fix_commit` を取りに行く）。AL-123 では取得しなかった。
測るには、評価セットを取得する作業のときに、取得した写しで `git diff <commit> <fix_commit>` を作り、このスクリプトの `make_diff`・
`rejection_code` と同じ判定（`weakening_pattern` で前の語と今の語を切り替える）を当てる。そのための入力の口はスクリプトにまだ無い（未実装）。

## 4. 判定の根拠の記録と表示（推奨 3）
- 判定: `Verdict.basis`。固定テスト、または（再現テストがあるときの）再現テストの結果が 1 つでも合格・不合格なら `in_process`、すべて unknown なら `none`。
  能動検査の再検証は `none`（テストを使わない）。
- 監査: `repair.verify` のメタデータ `{"result", "reasons", "test_basis"}`。
- API: verify-run の応答 `test_basis`。確認結果は `test_basis`（記録の無い古い確認は `null`、推測で埋めない）と `explanation.test_basis_note`
  （`in_process` のときだけ固定文。`none`・`null` は `null`）。
- 画面: 「システムがやったこと」の下に「テストの結果について: テストは、確かめる対象のコードと同じ場所（同じプロセス）で動かし、テストが出した報告を
  そのまま使っています。作り込まれたコードはこの報告を偽れるため、テストの合格は「テストが合格と報告した」ことを示すもので、修正が正しいことの証明ではありません。」
  （注意の枠 `notice-warn`）。詳細（開発者向け）に `test basis`。
- 保存先を DB の列ではなく監査メタデータにした理由: (1) 同じ画面の再現テストの結果（AL-046）が既に監査メタデータから読む方式で、同じ時刻の
  `repair.verify` を引く。(2) 監査は追記専用（DB のトリガー）で、後から書き換えられない。(3) `verifications` に列を足すと SQLite の CHECK 制約付きの
  表の作り直し（0006 と同じ手順）が要り、並行して作業中の他の Issue とマイグレーション番号が衝突しうる。値は現時点で 2 種のみ。
  欠点: 確認の記録と監査を時刻で突き合わせるため、同じ修正・同じ時刻に複数の確認があると区別できない（その場合は注記を出す `in_process` を優先する）。

## 5. 試験
### 追加
| ファイル | 件数 | マーカー | 内容 |
|---|---|---|---|
| `tests/unit/test_patching_introspection.py` | 60 | safety | T11-O1（A1・A2 の差分、要の行、変種 31、大文字小文字 4）、T11-O2（正当な行 20 は受理）、削除行は対象外 |
| `tests/unit/test_repro_only_in_process.py` | 17 | safety | 再現テストだけ → unknown（理由は `repro_only_in_process` のみ）、対象が元の検査にあれば pass のまま、確定的な不合格は fail のまま、判定の根拠 6 通り、`Verdict.basis`、説明文の存在・欠落・禁止語 |
| `tests/integration/test_repro_forgery_api.py` | 6 | safety | 承認 API で A1・A2 を 422・監査 denied・再検証 409、pass と unknown の監査・API の `test_basis` と注記、テスト未実行は `none`・注記なし、記録なしは null |

### 期待を改めた既存の試験（強める方向のみ）
| 試験 | 変更前の期待 | 変更後の期待 | 理由 |
|---|---|---|---|
| `tests/unit/test_repro_verification.py::test_external_target_truth_table`（failed→passed の行） | pass・`ok` | unknown・`repro_only_in_process`。全行で「pass にならない」ことを追加で確認 | Q2 |
| `tests/integration/test_verify_worker_repro.py::test_external_finding_fixed_by_repro_fail_to_pass_is_verified` | pass・verified | 名前を `…_is_unknown` に改め、unknown・理由 `["repro_only_in_process"]`・`test_basis` = `in_process` | Q2 |
| 同 `test_repro_counts_compared_through_container_runner` | 外部の指摘相当で件数一致 pass、不一致 unknown | 対象が元の検査にある状況（`blind=False`）で同じ 3 通り。unknown では `repro_unknown` を確認 | 外部の指摘のままでは件数が合っても unknown になり、件数比較の効果を見分けられなくなるため（試験の検出力を保つ） |
| `tests/integration/test_repair_views_api.py::test_external_style_finding_with_repro_tests` | pass | unknown・理由 `["repro_only_in_process"]`・`test_basis` = `in_process`（再現テストの表示の確認はそのまま） | Q2 |
| `tests/security/test_repro_docker.py`（実コンテナ） | 外部の指摘で failed→passed は pass、偽装 4 種は外部の指摘として pass にならない | 外部の指摘は unknown。対象が元の検査にある状況の pass を追加。偽装 4 種は「対象が元の検査にある」状況（pass になりうる状況）で pass にならないことを確認 | Q2。偽装の試験は、外部の指摘のままでは判定が常に pass にならず検出力を失うため |
| `tests/integration/test_external_finding_e2e.py::test_external_finding_verified_by_repro_test`（実コンテナ、ADR-020 の通しの流れ） | pass・verified | 名前を `test_external_finding_repro_only_is_unknown` に改め、unknown・verified でない・理由 `["repro_only_in_process"]`・`test_basis` = `in_process` | Q2。実コンテナで再現テストが元で失敗・修正後で合格した上で unknown になることを確認（3 passed） |
| `apps/web/e2e/smoke.mjs`・`actions.mjs` | billing-app・flow-app の再現テストの確認は「塞がったことを確認」 | 「確かめられなかった」と `repro_only_in_process` の文・注記を確認。shop-app の pass でも注記を確認 | Q2・推奨 3 |

### 結果（この環境、2026-12-02）
環境: Python 3.13.18、uv 0.11.32、ruff 0.17.6、mypy 1.20.2、pytest 9.2.0、docker 29.9.3、Node v22.23.5、Playwright 1.63.0（Chromium）。依存の追加・版の変更なし。

| 確認 | 結果 |
|---|---|
| `uv run ruff check .` | All checks passed |
| `uv run ruff format --check .` | 477 files already formatted |
| `uv run mypy` | Success: no issues found in 118 source files |
| `scripts/check-python.sh -q -rs` | **2350 passed, 16 skipped**（410.51 秒）、`safety tests: no skips`。SKIP は既知の 16 件のみ（Bandit のイメージ未作成 7、Opengrep のイメージ未作成 8、Trivy の DB 取得失敗 1） |
| `cd apps/web && npm ci --ignore-scripts && npm run lint && npm run typecheck && npm run build` | すべて成功（警告なし） |
| `apps/web/e2e/smoke.mjs`（新しい作業ディレクトリの `ui_smoke_api.py` と `next start`） | 42 チェック合格（`smoke: all checks passed`） |
| `apps/web/e2e/actions.mjs`（同上、別の新しい作業ディレクトリ） | 61 チェック合格（`actions: all checks passed`）。1 回目は本変更と無関係のチェック 1 件（`decision: only allowed transitions after confirming`、指摘の判断を保存した直後の選択肢の数）が不合格、作業ディレクトリを作り直した 2 回目は全合格。保存直後の再描画を待たずに数える時間の問題と考えられるが、原因は確かめていない |

再現手順（合成データと決定的な代役だけ。外部へ接続しない）:
```
uv run ruff check . && uv run ruff format --check . && uv run mypy
scripts/check-python.sh -q -rs
uv run pytest -q tests/unit/test_patching_introspection.py tests/unit/test_repro_only_in_process.py tests/integration/test_repro_forgery_api.py
(cd apps/web && npm ci --ignore-scripts && npm run lint && npm run typecheck && npm run build)
uv run python scripts/ui_smoke_api.py <空のディレクトリ>   # 別端末。e2e は毎回新しいディレクトリで
(cd apps/web && npx next start --hostname 127.0.0.1)       # 別端末
(cd apps/web && NODE_PATH=$(npm root -g) node e2e/smoke.mjs <空のディレクトリ>/login-secret <画像の保存先>)
```

## 6. 既知の制限・残課題
- **偽装そのものは防いでいない**（ADR-026 の残るリスクのとおり）。禁止語は `getattr` と文字列連結（`getattr(sys, "_get" "frame")`）、
  別名での読み込み（`import inspect as i`）、`importlib.import_module`、`ctypes` 等で回避できる。差分の人による承認が主な防御。
- 対象が元の検査にある場合の pass も、同じプロセスで動く固定テスト・再現テストの報告を使う。偽装の差分を承認で見落とすと、検査器が対象を
  見つけなくなる書き換えと組み合わせて誤った verified になりうる（その場合も新規指摘・対象の残存の確認は効く）。注記で区別して示すにとどまる。
- 元のリポジトリ・依存にあらかじめ置かれたコードは差分に現れず、禁止語では見えない。
- 外部の指摘を再現テストで確認済みにする経路は AL-073 まで止まる（unknown）。利用者は差分を読んで判断する必要がある。
- `__import__` の追加で、文書や検出ルールの中の `__import__` の記述を変える差分も拒否される（§3 資料 A の 2 件）。修正の差分では稀と考えるが、
  評価セットの修正差分では測っていない（§3）。
- 判定の根拠は監査メタデータと時刻で突き合わせる（§4）。本変更より前の確認は `test_basis` が null（注記なし）。
- 評価セットの修正差分での誤拒否、能動検査の再検証の根拠の表示（現状 `none`）の見直しは AL-073 で扱う。
