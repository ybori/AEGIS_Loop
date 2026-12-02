# AL-093 能動検査による裏付けの判定規則 v2（入口の分岐単位の結び付け、上限で切った入口は unknown）

- 日付: 2026-12-02
- Issue: [AL-093](../issues/AL-093.md)（FR18 FR21 NFR01 / T18 T21）。仕様: [ADR-032 の追記（AL-093）](../adr/ADR-032-ai-probe-selection.md)。
  元の測定: [AL-091 の記録](AL-091-active-confirmation.md)（§2・§4、本書の要約は §6）。
- ブランチ: `claude/al-093-confirm-rules`（基点 `origin/claude/eager-pascal-n4sy35` の `ccd73a3`）。
- 判断: 2026-12-02 利用者「すべて推奨で検証を進めて」。AL-091 の記録 §4 の推奨案（どちらも unknown に寄せる側）を採る。
- **製品には結線していない**（ADR-032 §8。P0 が DONE でない）。新しいコードは `aegis_adapters.active_ranges`（新規）と `active_confirm` の追加関数、
  開発用の `scripts/al091_confirm.py` だけ。

## 1. 変更

| 規則 | 内容 | 実装 |
|---|---|---|
| 1. 結び付けの粒度 | 仮説は、その行が入口の処理する範囲（登録した関数の中の、その入口のパスでの振り分けの分岐の本体）に入るときだけ結び付く。範囲を決められない入口には結び付けず、関数の単位へ戻さない。結び付く入口が無ければ `link_incomplete`（地図の上でも届かないと欠けなしに言える場合だけ `no_linked_entry`）。範囲を決められない別の入口が届き得る仮説は refuted にしない | `active_ranges.derive_entry_ranges`（構文木を読むだけ）、`active_confirm.link_hypotheses_by_branch` |
| 2. 上限 | 結び付く入口が 1 仮説 10 件の上限（V6）で切られた仮説は refuted にせず unknown（`entries_truncated`） | `active_confirm.classify_by_branch` |

- 範囲を決める条件と、決めない理由の固定の語（`no_function`・`source_missing`・`function_not_found`・`no_branch`・`ambiguous_branch`・`not_top_level`・
  `undecidable_test`・`dispatch_not_param`・`dispatch_rebound`・`early_exit`）は ADR-032 の追記と `active_ranges` の docstring のとおり。
- 版: v1（`link_hypotheses`・`classify`、AL-091 の凍結）は AL-091 の記録の再現のために残す。v2 は `link_hypotheses_by_branch`・`classify_by_branch`
  （`RULES_V2 = "aegis-confirm-rules-v2"`）。`UNKNOWN_REASONS` に `entries_truncated` を足した。`HypothesisLink` に `partial`（既定 False）を足した。
- `scripts/al091_confirm.py`: `rescore`（記録から v2 で再判定。送らない）と `run --rules v2`（v2 の追加の実行。既定は v1 のまま）を足した。

### 1.1 試験（実装の前に書き、失敗を確かめた）

- `tests/unit/test_al093_confirm_rules.py`（21 件、safety）: 規則 1（分岐ごとの範囲、分岐の外・呼び出し先・条件の行は結び付けない、範囲を決めない 9 つの形で
  v1 なら結び付く仮説がどれも結び付かない、ソースの不一致、範囲を決められない兄弟の入口は refuted を止める）、規則 2（11 入口が 1 つの分岐を共有 →
  先頭 10 件だけ送り、成立なしで v1 は refuted、v2 は `entries_truncated`。送った入口での成立は confirmed のまま）、`link_incomplete` を `hit_unlinked`
  にしない、範囲の導出に実行・評価・ネットワークの部品が無い、製品から届かない。
- `tests/unit/test_al093_rescore.py`（12 件、safety）: AL-091 の記録 4 つの再判定（受入。§3）、v1 の分類に偽の confirmed と誤った refuted があったこと
  （失敗の条件）、失った真の confirmed とその理由、規則ごとの切り分け、C と D の再判定が同じ、別の登録の記録を拒否、`rescore` の出力。
- 実装の前の実行: `test_al093_confirm_rules.py` は収集で失敗（`active_ranges` が無い）、`test_al093_rescore.py` は 2 failed・9 errors。実装後はすべて合格。
- 全体: `scripts/check-python.sh -q -rs` で 4494 passed・16 skipped（bandit・opengrep のイメージ未作成 15、Trivy の DB の取得失敗 1。どれも safety ではない）、
  safety SKIP なし。`ruff check`・`ruff format --check`・`mypy` 合格。

## 2. 再判定の方法（送信はやり直さない）

- 入力: AL-091 の記録 [T01-D](data/al091-record-T01-D.json)・[T01-C-a1](data/al091-record-T01-C-a1.json)・[T02-D](data/al091-record-T02-D.json)・
  [T02-C-a1](data/al091-record-T02-C-a1.json)（sha256 は [出力](data/al093-rescore.json) の `inputs_sha256`）、固定の登録 `tests/fixtures/al091`（記録の
  `entries_sha256`・`hypotheses_sha256` と一致しなければ止める）、地図（`tests/fixtures/vulnlab` を `codemap.analyzer.analyze` で解析、AL-091 と同じ）、
  同じソースの構文木。
- 手順: v2 で範囲 → 結び付け → 決定的な集合を作り、記録の送信（入口・項目・束の前の境界・到達・判定の成立）と実行の状態（境界の測定・停止の理由・完了・
  ラボの失敗）を `Execution` に組み立て直して `classify_by_branch` で分類する。成立は記録にある送信だけで決まる。
- **記録から決められない場合**: v2 の集合が要る（入口, 項目）の組が記録に無い（AL-091 は v1 の上限で、関数の単位で結び付いた先頭 10 入口にしか送っていない）
  仮説は、成立が記録に無い限り unknown（理由 `not_in_record`、再判定だけの語）。refuted にも confirmed にもしない。
- 出力: [`docs/evidence/data/al093-rescore.json`](data/al093-rescore.json)（形式 `aegis-al093-rescore-v1`。入口ごとの範囲、仮説ごとの結び付けと分類、v1・v2 の
  正解との照合、失った真の confirmed、切り分け、参考）。

## 3. 結果（分母 = 仮説数。C と D の再判定は完全に同じなので 1 行にまとめる）

| | T01 v1（AL-091） | **T01 v2** | T02 v1（AL-091） | **T02 v2** |
|---|---|---|---|---|
| confirmed / refuted / unknown | 13 / 6 / 5 | **0 / 0 / 24** | 6 / 5 / 2 | **3 / 3 / 7** |
| unknown の理由 | `not_in_catalog` 3・`hit_unlinked` 1・`link_incomplete` 1 | `not_in_catalog` 3・`link_incomplete` 21 | `not_in_catalog` 1・`link_incomplete` 1 | `not_in_catalog` 1・`link_incomplete` 1・`not_in_record` 5 |
| **偽の confirmed** | **8**（H004・H005・H007・H009・H011・H012・H014・H017） | **0** | **3**（H007・H009・H012） | **0** |
| **誤った refuted**（refuted ∧ 真） | **3**（H002・H015・H020） | **0** | 0 | **0** |
| 真の confirmed | 5 / 9 | 0 / 9 | 3 / 3 | 3 / 3（H001・H004・H006） |
| refuted ∧ 偽 | 3 | 0 | 5 | 3（H003・H005・H007） |
| 上限で切られた仮説 | 19 | 0 | 6 | 0 |

- 受入（偽の confirmed 0・誤った refuted 0、T01・T02、記録 4 つすべて）: **満たした**（`test_new_rules_have_no_false_confirmed_and_no_wrong_refuted`）。
- T02 の範囲は 17 入口すべてで決まった（例: `/search` 50–51 行、`/order`・`/invoice` は同じ分岐 118–122 行）。T02 の `not_in_record` 5 件（H008・H009・
  H010・H011・H012）は `_route_benign` の中の偽の仮説で、v2 で結び付く入口（`/invoice`・`/next`・`/report`・`/lookup`・`/color`）に、AL-091 は上限のため
  その項目を送っていない。§5 の追加の実行では、5 件とも refuted（偽）になった。

## 4. 失った真の confirmed（隠さない）

**T01 で 5 件（H003 xss・H006 sql-injection・H008 open-redirect・H010 path-traversal・H013 command-injection）。T02 は 0 件。**

- 理由: T01 の振り分け関数 `_Handler._route`（`tests/fixtures/vulnlab/app.py`）は、79–80 行で経路の変数を書き換える
  （`if self.patched and route.endswith("_vuln"): route = route.removesuffix("_vuln") + "_safe"`。AL-056 の「修正後の双子」の付け替え）。
  `patched` は実行時の属性なので、構文木からはどの分岐が動くか決められない。実際、`patched` が真なら `/xss_vuln` は安全な双子の分岐で処理される。
  よって 16 入口すべての範囲が `dispatch_rebound` で決まらず、規則 1 のとおり結び付けず `link_incomplete` にした（関数の単位へ戻さない）。
  5 件の再判定の結果はどれも `unknown`（`link_incomplete`）、v1 で結び付いていた入口 16 件の範囲の理由はどれも `dispatch_rebound`（出力の `lost_true_confirmed`）。
- T01 で v2 が言えることは無い（confirmed・refuted とも 0）。これは規則が unknown に寄せた結果で、検査不能を合格にしない（AGENTS.md）の側である。

### 4.1 参考（測定でも判定でもない。受入に使わない）

- 書き換えの 2 行を、行の数を変えずに `pass` に置き換えたソースで範囲を決めると（出力の `reference_without_rebinding`）、同じ T01 の記録から
  confirmed 5（すべて真: H003・H006・H008・H010・H013）・refuted 7（すべて偽）・unknown 12（`not_in_record` 6・`link_incomplete` 3・`not_in_catalog` 3）、
  偽の confirmed 0・誤った refuted 0 になる。規則 1 が T01 の形（1 つの関数が全経路を振り分ける）でも働き、失った 5 件は書き換えの 2 行だけによることを示す。
  実際の T01 の判定は §3 の v2 の列である。

## 5. 規則ごとの切り分け（参考。出力の `ablation_rule2_only`）

結び付けは v1（関数の単位）のまま、規則 2 だけを足した場合:

| | T01 | T02 |
|---|---|---|
| confirmed / refuted / unknown | 13 / 0 / 11（`entries_truncated` 6） | 6 / 2 / 5（`entries_truncated` 3） |
| 偽の confirmed / 誤った refuted | 8 / 0 | 3 / 0 |

- 誤った refuted 3 件は、規則 2 だけでも消える（3 件とも上限で切られた仮説）。偽の confirmed は規則 1 が要る。
- v2（規則 1 ＋ 2）では、記録の上で上限に触れる仮説は 0 件（T02 の最大は 2 入口）。T01 の誤った refuted 3 件は v2 では規則 1 で `link_incomplete` になる。
  規則 2 は単体の試験（11 入口が 1 つの分岐を共有）で固定した。

## 6. 追加の実行（T02、構成 D、規則 v2、隔離ラボ。AL-091 の記録を置き換えない）

- 2026-12-02、`run --target T02 --config D --rules v2`（AL-091 と同じ `docker_app_lab`、対象 `python@sha256:168d3a5d…82a7` を `--network none`・`--pull never`、
  境界の測定 `busybox@sha256:a7dbc319…289ec`、同じ固定の起動の 1 行とポート 18092）。壁時計 約 7 秒。記録 [al093-record-T02-D-v2.json](data/al093-record-T02-D-v2.json)、
  採点 [al093-score-T02-D-v2.json](data/al093-score-T02-D-v2.json)。1 回だけ。
- 送信 12（届いた 12・届かない 0、成立 3: E001 reflected-xss・E003 open-redirect・E005 command-injection）。AL-091 の D は 55 送信。境界の測定 3 回、すべて VERIFIED。
  停止の理由 `iteration_limit`（正常な終了）。ラボの失敗なし。判定の誤検出（凍結正解に無い（入口, 項目）での成立）0。
- 分類: confirmed 3（すべて真）・refuted 8（すべて偽）・unknown 2（`not_in_catalog` 1・`link_incomplete` 1）。**偽の confirmed 0・誤った refuted 0。**
  最初の confirmed は 1 送信目、真の仮説がすべて confirmed になるまで 5 送信。
- T01 は v2 で結び付く仮説が無く（§4）送る組が 0 なので、実行していない。

## 7. 既存の試験（変えていない）

- 既存の試験は 1 行も変えていない。AL-091 の試験（`test_active_confirm.py`・`test_active_confirm_safety.py`・`test_al091_script.py`・
  `tests/integration/test_active_confirm_vulnlab.py`・`test_active_plan.py`）は、すべて合格のまま。
- **報告: 次の既存の試験は、v1 の関数の単位の結び付け（と上限で切った refuted）を前提にしている。** v1 の関数（`link_hypotheses`・`classify`）を
  AL-091 の再現のために残したので、変えずに v1 を試験し続けている。v1 を退役させる場合は、これらを v2 に置き換えるか削るかを別に決める必要がある。
  （追記: AL-095 で v1 を製品のパッケージから除き、これらの試験を v2 の試験に置き換えた。前後の主張は [AL-095 の記録](AL-095-retire-v1.md) §2）
  - `test_active_confirm.py`: `test_links_follow_the_code_graph`（振り分け関数の中の仮説が全入口に結び付き、上限で切られる）、
    `test_classification_confirmed_refuted_unknown`（安全な双子の H005 が confirmed になることを「地図の粒度の限界」として、上限で切られた H008 が
    refuted になることを主張）、`test_unreached_is_unknown_not_refuted`（上限で切られた H003 が refuted）、`test_deterministic_plan`（8 項目 × 先頭 10 入口
    = 80 組）、`test_ai_order_only_reorders_the_deterministic_set`（E011 が先頭 10 件の外）、ほか T01 の 80 組を前提にする分類の試験
    （`test_boundary_lost_after_last_batch_means_no_refuted`・`test_ssrf_without_canary` 等）。
  - `test_active_confirm_safety.py::test_ai_strings_never_reach_a_request`・`tests/integration/test_active_confirm_vulnlab.py`: v1 の結び付けで送る集合を作る
    （主張は送る要求の形・安全性で、粒度そのものではない）。
- AL-091 の安全の試験はすべて残した。v2 の部分には同じ種類の安全の試験（実行・評価・ネットワークの部品が無い、製品から届かない）を足した。

## 8. 再現手順と依存

```bash
uv sync --frozen
uv run pytest -q tests/unit/test_al093_confirm_rules.py tests/unit/test_al093_rescore.py
uv run python scripts/al091_confirm.py rescore --records docs/evidence/data --write docs/evidence/data/al093-rescore.json
# 追加の実行（Docker、ローカルのダイジェスト固定のイメージ、--pull never）
OUT=<リポジトリの外の空のディレクトリ>
uv run python scripts/al091_confirm.py packets --out "$OUT"
uv run python scripts/al091_confirm.py run --out "$OUT" --target T02 --config D --rules v2
uv run python scripts/al091_confirm.py score --out "$OUT"
```

- 依存の追加なし（範囲の導出は標準ライブラリの `ast` だけ。Python 3.13.18、Docker 29.9.3）。イメージは AL-091 と同じダイジェスト。

## 9. 既知の制限と残課題

- 範囲を決められる形は、仮引数の文字列を定数と比べる関数の直下の `if`・`elif` の連鎖だけ。正規化・付け替え（T01）・経路の表・デコレーターでの経路の登録・
  `match` 文・呼び出しを含む前の条件は、決めずに `link_incomplete` になる。実アプリでは unknown が多くなり得る（ADR-032 の追記）。
- 分岐の外（連鎖の前後・呼び出し元・補助関数）の脆弱性での成立も、分岐の中の仮説に結び付き得る（行への帰属は近似）。補助関数の中の仮説は結び付かない
  （T01 の H002 xxe は真だが、`_expand_entities` の中なので常に `link_incomplete`）。他の入口から振り分け関数を呼び直す経路は扱わない。
- 再判定は記録の送信の範囲だけで決まる。`not_in_record` は「送れば決まる」もので、合格・反証にしない。
- 対象は 2 つの小さな合成アプリで、仮説は固定の代役（AL-091 と同じ）。T01 の参考（§4.1）はソースを書き換えた計算で、測定ではない。追加の実行は 1 回だけ。
- 範囲を人が入口と一緒に登録する形式（T01 の形への対処）は作っていない。必要なら別の Issue で、結果を見る前の人の登録として扱う。
