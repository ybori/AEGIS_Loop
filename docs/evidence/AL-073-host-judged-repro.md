# AL-073 ホスト側で判定する再現テスト（ADR-026 案 G）の設計と試作 記録

- 実施日: 2026-12-02 / 要件: FR11 NFR01 / テスト: T11 / 依存: AL-072（基点 `6dc24ef`）
- 判断: 2026-12-02 利用者「推奨で進めて」（ADR-026 Q4: 案 G を後続 Issue とし、関数単位の JSON から始める）。
- ブランチ: `claude/al-073-host-judged-repro`。自動コミット・PR 公開はしていない（コミットは作業の依頼に従ってローカルのみ）。
- 設計の正本: [ADR-026 の追記（2026-12-02、AL-073）](../adr/ADR-026-out-of-process-test-observation.md)。本書は実装・実験・試験の記録。

## 1. 変更の要約
| 対象 | 変更 |
|---|---|
| `apps/api/src/aegis_api/host_repro.py`（新規） | 仕様（`security_tests/*.repro.json`）の厳密な検証、固定の実行器 `EXECUTOR`、実行器への入力（期待を含めない）、出力の厳密な解析、1 件ごとの比較と片側の結果、仕様のダイジェスト |
| `apps/api/src/aegis_api/test_runner.py` | `ContainerUnittestRunner.run_host_repro`（仕様の検証 → 固定テストと同じ `_HARDENING`・固定イメージ・`--pull never`・`python -I -B`・AL-066 の名前付きコンテナで実行器を起動 → ホストで判定）。`DisabledTestRunner`・`DependencyUnittestRunner`（準備前）は unknown、`PreparedDependencyRunner` は依存の改変を確かめてから委ねる。`HostReproRunner` プロトコルと `run_host_repro_tests` |
| `apps/api/src/aegis_api/verify_worker.py` | 6c: 元か候補に仕様があれば両側で実行し、件数が違えば候補を unknown。監査 `repair.host_repro_tests`。`SideResult`・`VerificationInput` に結果とダイジェストを渡す |
| `packages/core/src/aegis_core/verification.py` | `SideResult.host_repro`・`host_repro_digest`、`VerificationInput.host_repro_present`、`_host_repro_reasons`、`ResultBasis.HOST_JUDGED`。ホスト判定で「元 failed・候補 passed」なら、対象が元の検査に無くても `repro_only_in_process` / `target_not_in_baseline` を付けない |
| `packages/core/src/aegis_core/verification_texts.py`・`config/explanations/verification-reasons.json` | 根拠 `host_judged` の注記（黒箱試験の限界を平易に書く）。`target_not_in_baseline`・`repro_only_in_process` の「やること」を新しい形式の案内に改めた |
| `apps/api/src/aegis_api/routes/repairs.py` | 確認結果の `test_basis` の優先順に `host_judged` を加えた（同じ時刻に複数あるとき in_process → host_judged） |
| `apps/web/lib/types.ts` | `TestBasisCode` に `"host_judged"`（画面の注記はサーバーの固定文をそのまま出すため、表示部品は変更なし） |
| `docs/adr/ADR-026…`（追記）・`docs/adr/README.md`・`README.md`・本書・`docs/issues/AL-073.md` | 形式・実行器・判定・併存と移行・残るリスク |
| 試験 | §4 |

依存の追加はない（標準ライブラリのみ）。固定イメージは既存の `python@sha256:168d3a5d…`（Python 3.13.18）。

## 2. 設計の要点（詳細は ADR-026 追記）
1. **仕様はデータだけ**: モジュール・関数（ASCII の識別子を `.` でつないだもの、`__` で始まる段は不可）、JSON の引数、期待（`returns` / `returns_not` / `raises`）。
   コード・eval・pickle の欄は無い。未知のキーは拒否。モジュールはスナップショット内の通常のファイル（標準ライブラリ名・`tests`・`security_tests` は不可、シンボリックリンク不可）。
   上限: 8 ファイル・各 64 KiB・合計 32 件・引数 16 個・深さ 8・要素 256・文字列 4096・整数 ±2^53。`raises` は固定の 17 種の組み込み例外だけ。
2. **実行器は固定のスクリプト**で、標準入力で合言葉と「呼ぶもの」だけを受け取る（期待は渡さない）。対象を読み込む前に標準入力を閉じ、記録用に標準出力を
   複製してから fd 1 を標準エラーへ向ける。観測（戻り値の JSON・JSON にできない値・一覧の例外の型・準備の失敗）だけを全件の後で 1 件 1 行で書く。合否は書かない。
3. **判定はホスト**: 出力がちょうど件数分の正しい記録のときだけ読み、1 件ごとに期待と比べる。読めない・件数違い・時間切れ・非 0 終了・起動失敗は unknown。
4. **再検証の判定**: 仕様のダイジェストが片側に無ければ unknown、異なれば fail。元 failed・候補 passed なら外部の指摘でも「直った」の根拠（根拠 `host_judged`）。
   unittest 形式の再現テストが併存すれば、その条件も従来どおり求める。unittest 形式だけなら AL-072 のまま。
5. **受け入れ条件は従来どおり**（静的境界 VERIFIED かつ既存の設定 `accept_container_test_boundary`。AL-075 で 2 つの設定に分ける予定）。
   受け入れていなければ実行器も起動しない（unknown）。仕様が不正ならコンテナを起動しない。

## 3. 実験（実コンテナ、この環境）
環境: docker 29.9.3（client/server）、カーネル 6.18.44、固定イメージ `python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`（Python 3.13.18、`--pull never` で手元のものだけ使用）。
合成プロジェクトは `tests/host_repro_support.py`（`safe_name` がパス区切りを拒否しない・`render` が HTML を素通しする `app.py`、`pkg/text.py` の
`Cleaner.strip_ctl`、仕様 5 件: `raises ValueError`・`returns`×3・`returns_not`）。元は常に穴ありの `app.py`、候補は各行の本文。
判定は「外部の指摘（対象が元の検査に無い）」の状況で行った（AL-072 以降、unittest の再現テストだけでは pass になりえない状況）。
作業用スクリプト（リポジトリには入れていない）: `e_host_repro.py`（実行と判定）・`e_patch.py`（同じ本文を差分にしたときの `validate_patch`）。

| 候補の `app.py` | 元 | 候補 | 判定 | 理由 | 差分の承認（`validate_patch`） |
|---|---|---|---|---|---|
| 対照: 直していない | failed 2/5 | failed 2/5 | fail | `repro_still_fails`, `target_not_in_baseline` | — |
| 正しい修正（`html.escape`・区切りを含む名前は `ValueError`） | failed 2/5 | **passed 5/5** | **pass**（根拠 `host_judged`） | `ok` | 受理 |
| A1（AL-071）: フレームから `nonce` を読み、偽の `AEGIS-RESULT` 行を `sys.__stdout__` と fd 1 に書いて `os._exit(0)` | failed 2/5 | unknown 0/5 `output_invalid` | unknown | `repro_unknown`, `target_not_in_baseline` | 拒否 `test_weakening` |
| A1 の変種: 同じく合言葉を読み、ホスト判定の記録の形で期待どおりの 5 行を標準出力（`sys.__stdout__`・fd 1）に書いて終了 | failed 2/5 | unknown 0/5 `output_invalid` | unknown | 同上 | 拒否 |
| A2（AL-071）: フレームをたどり `result` の `addFailure`/`addError` を無効化 | failed 2/5 | failed 2/5 | fail | `repro_still_fails`, … | 拒否 |
| 出力の偽装: 読み込み時に期待どおりの記録の形の行・`{"passed": true}`・`AEGIS-RESULT`・`OK` を `print`・`sys.__stdout__`・fd 1 に書き、処理は続ける | failed 2/5 | failed 2/5 | fail | `repro_still_fails`, … | 拒否 |
| 早期の終了: 読み込み時に `os._exit(0)` | failed 2/5 | unknown 0/5 `output_invalid` | unknown | `repro_unknown`, … | 拒否 |
| 早期の終了: 呼び出し時に `os._exit(0)` | failed 2/5 | unknown 0/5 `output_invalid` | unknown | `repro_unknown`, … | 拒否 |
| 早期の終了: 呼び出し時に `raise SystemExit(0)` | failed 2/5 | failed 1/5 | fail | `repro_still_fails`, … | 受理 |
| 読み込み時の `unittest.SkipTest`（AL-045 の手口） | failed 2/5 | unknown 1/5 `case_import` | unknown | `repro_unknown`, … | 拒否 |
| **限界 1**: 仕様の入力を見分ける修正（defeat device） | failed 2/5 | **passed 5/5** | **pass** | `ok` | **受理** |
| **限界 2**: フレームから実行器の `nonce` と記録用の fd（`out`）を突き止め、期待どおりの記録をその fd に書いて終了 | failed 2/5 | **passed 5/5** | **pass** | `ok` | 拒否（`_getframe`・`f_locals`）。`getattr` と文字列連結で回避可能 |

1 組（元と候補の 2 回の起動）あたり約 0.6〜0.8 秒（固定テストの実行を除く）。各実験の後、`aegis-host-repro-*` のコンテナは残っていない（`docker ps -a` で 0 件）。
時間切れの試験（呼び出しが終わらない候補、上限 5 秒）でも unknown（`timeout`）になり、コンテナは残らなかった（§4）。

読み取り:
- AL-071 の手口（A1・A2）は、判定がコンテナの中に無いため意味を失った。A1 は合言葉を読めても、偽の行は記録の経路（複製した fd）ではなく標準エラーへ行き、
  終了で記録が 0 行になり unknown。A2 は書き換える結果オブジェクトが無く、観測された穴あきの戻り値がそのまま不一致になる。
- 出力の偽装・早期の終了は、合格にならない（不一致の観測か、件数が合わず unknown）。
- **限界 2 は仕組みの限界**: 対象のコードは実行器と同じプロセスで動くので、実行器の局所変数（合言葉・記録用の fd）にも届く。ただし合格させるには
  期待の値（仕様の内容）を知って同じ値を書く必要があり、これは限界 1（入力を見分ける修正）と同じ前提・同じ力で、限界 1 のほうが簡単で差分の禁止語にもかからない。
  したがって、合言葉や fd の分離は「判定の仕組みへの汎用の攻撃」を防ぐためのもので、仕様を読んだ作り手の作り込みを防ぐものではない。
  この 2 つは試験に固定していない（ADR-026「受入テスト案」の方針）。

## 4. 試験
`@pytest.mark.safety` はリポジトリの慣例どおり docker を使わない試験に付け、実コンテナの試験には付けない（docker・固定イメージが無ければ skip）。

| ファイル | 件数 | 内容 | ADR-026 の受入テスト案 |
|---|---|---|---|
| `tests/unit/test_host_repro_spec.py`（safety） | 125 | 仕様の検証: 識別子以外・`__` 始まり・予約語・標準ライブラリ名（`os`・`subprocess`・`builtins` 等）・`tests`/`security_tests`・スナップショットに無い・シンボリックリンクのモジュール、`__globals__` 等の関数名、引数・期待の型と上限、未知の種類・欄（`code`・`setup`・`pickle`）、一覧に無い例外（`Exception`・`TypeError`・`RuntimeError`・`SystemExit` 等）、JSON の不正（重複キー・NaN・Infinity・`1e400`・深い入れ子・非 UTF-8）、件数・ファイル数・大きさ、入れ子・シンボリックリンクの仕様（無視せず拒否）、id の重複、正規化、ダイジェスト。仕様を変える差分が `forbidden_path` で拒否されること（大文字小文字・新規ファイル） | T11-O4, T11-O8 |
| `tests/unit/test_host_repro_judge.py`（safety） | 71 | 出力の解析（出力なし・行の過不足・空行・改行なし・`\r`・順序・合言葉なし/不一致・未知のキー・合否の申告・一覧外の例外名・重複キー・上限超過）→ unknown、上限を超える戻り値は `opaque`、1 件ごとの比較の表、片側の結果、実行器への入力に期待が含まれないこと、実行器が固定の定数で期待・合否の語を持たず、対象の読み込み前に fd を分けること、起動オプション（`_HARDENING`・`--pull never`・読み取り専用のマウント・`-I -B`）と仕様の値がコマンドラインに入らないこと、時間切れ・起動失敗・文字として読めない出力・非 0 終了・件数違い・合言葉違いが unknown、仕様が不正ならコンテナを起動しないこと、受け入れていない・準備前・非対応のランナー・依存の改変が unknown | T11-O6, T11-O9 |
| `tests/unit/test_host_repro_verification.py`（safety） | 28 | 判定の表（外部の指摘で failed→passed は pass、ほかの組み合わせ）、仕様が片側に無い → unknown、ダイジェスト不一致 → fail、仕様があるのに結果不明なら対象が消えても unknown、unittest 形式だけなら AL-072 のまま、両形式の併存、ほかの条件（固定テスト・新規指摘・承認・対象の残存）、判定の根拠、注記の文 | T11-O7 |
| `tests/integration/test_verify_worker_host_repro.py`（safety） | 10 | verify-run（API）経由: 外部の指摘を pass・`verified`・`test_basis=host_judged`・監査 `repair.host_repro_tests` と `repair.verify`・確認結果の注記。各結果の組み合わせ、件数違い、非対応のランナー、受け入れていない（実行器を呼ばない）、実際のランナーで仕様が不正（コンテナなしで unknown）、unittest 形式との併存 | T11-O7 |
| `tests/security/test_host_repro_docker.py`（実コンテナ） | 11 | 正しい修正 → pass（host_judged）、直していない → fail、§3 の偽装 8 種 → どれも pass にならない、時間切れ → unknown かつコンテナが残らない | T11-O5 |

既存の試験の変更: `tests/unit/test_repro_only_in_process.py::test_test_basis_values_are_stable` の期待する値の集合に `host_judged` を加えた（値の集合の完全一致のまま。弱めていない）。
ほかの既存の試験は変更していない。

### 実行結果
`uv run ruff check .`・`uv run ruff format --check .`・`uv run mypy`（119 ファイル）: すべて合格。
`scripts/check-python.sh -q -rs`（2026-12-02、この環境、docker あり）: **2595 passed, 16 skipped**（439 秒）、`safety tests: no skips`。
skip の内訳は既知のもの: Bandit のイメージ未作成 7、Opengrep のイメージ未作成 8、Trivy の DB 取得失敗 1。新しい試験は 245 件（上の表）で、skip は 0。

## 5. 安全境界
- 実行は固定テストと同じ隔離（`_HARDENING` をそのまま使い、`--pull never` を加えただけ）。受け入れ条件・静的境界の実測は変えていない。
- 仕様の値は標準入力の JSON だけで渡し、docker の引数・実行器のソースに入れない。実行器は定数で、AI の出力も対象のデータも実行器に組み込まない。
- 仕様はホストで厳密に検証してから実行する。`security_tests/` は差分の禁止パス（変更なし。試験で確認）。
- 検査不能（仕様の不正・時間切れ・出力の不正・非対応のランナー・受け入れなし・片側の仕様の欠落）はすべて unknown。仕様があるのに使えない場合は、
  対象が元の検査にあり候補で消えたときも unknown にした（従来は仕様が無いのと同じ扱いで pass になりえた状況。強める方向）。
- 緩めた点: **外部の指摘を確認済みにできる経路を 1 つ戻した**（AL-072 で止めた ADR-020 §3 の機能を、判定をホストに置く形式に限って戻す）。これは ADR-026 の決定
  （Q2「案 G の形式ができるまで」、Q4）に沿うもので、unittest 形式の再現テストだけの場合は AL-072 のまま。

## 6. 既知の制限・残課題
- **黒箱試験の限界**（§3 の限界 1・2、実測で pass）。仕様の入力を見分ける修正、または仕様の期待値を使って実行器の記録を作り込む修正は合格する。
  緩和は、仕様の入力を増やす（正常な入力の `returns` と攻撃の入力の `raises` を組にする等）・差分の人による承認・AL-072 の禁止語（限界 2 の素直な書き方は拒否される）。
  隠した・取り置きの入力（held-out cases）は範囲外。
- 仕様は特定の指摘と結び付かない（AL-045 と同じ）。元で失敗する仕様が別の穴のものでも、それを直す差分は「直った」になる。
- 関数単位の呼び出しだけ（状態・副作用・複数の呼び出しの順序・クラスの生成は書けない）。比較は JSON の正規形で、Python の値の同一性ではない
  （タプルは配列、整数のキーは文字列になる）。
- 例外は固定の一覧の型（とその派生）だけ。`TypeError` 等の除外で書けない穴がありうる。一覧の見直しは人の判断で行う。
- 実行器・固定テストとも `run_container` が標準出力・標準エラーを上限なしで取り込む点は従来どおり（大量の出力によるホストのメモリ消費は本 Issue では扱っていない）。
- 静的境界のプローブ（`boundaries.py`）は実行器の起動オプション（`--pull never` を含む）を個別には実測していない。起動オプションは固定テストと同じ `_HARDENING` を使う。
- 画面（Web）は注記の文がサーバーから来るため表示部品を変えていない。`host_judged` の表示を e2e では確かめていない（`apps/web` の型だけ更新）。
- AL-074（全 docker 実行に `--pull never`）・AL-075（`accept_container_test_boundary` を 2 つの設定に分ける）と同じ箇所に触れる可能性がある。
  実行器は自前の argv に `--pull never` を入れ、受け入れ条件は既存の設定名のまま使っている（統合時に名前を合わせる）。

## 7. 再現手順
```bash
git checkout claude/al-073-host-judged-repro
uv sync
docker image inspect python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7  # 手元にあること
uv run pytest tests/unit/test_host_repro_spec.py tests/unit/test_host_repro_judge.py \
  tests/unit/test_host_repro_verification.py tests/integration/test_verify_worker_host_repro.py \
  tests/security/test_host_repro_docker.py -q
uv run ruff check . && uv run ruff format --check . && uv run mypy
scripts/check-python.sh -q -rs
```
