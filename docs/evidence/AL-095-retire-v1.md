# AL-095 能動検査の判定規則 v1 の廃止（製品のパッケージは v2 だけ）

- 日付: 2026-12-02
- Issue: [AL-095](../issues/AL-095.md)（FR18 NFR01 / T18）。仕様: [ADR-032 の追記（AL-093・AL-095）](../adr/ADR-032-ai-probe-selection.md)。
  前提: [AL-093 の記録](AL-093-confirm-rules.md)（§7 で v1 を前提にする既存の試験を報告していた）。
- ブランチ: `claude/al-095-retire-v1`（基点 `origin/claude/eager-pascal-n4sy35` の `eba7c0d`）。
- 判断: 2026-12-02 利用者「推奨で進めて」。
- **v2 の意味は変えていない。製品には結線していない**（ADR-032 §8。P0 が DONE でない）。安全境界（送る宛先・カタログ・上限の値・
  隔離・AI の出力の扱い）は変えていない。

## 1. 変更

| 場所 | 変更 |
|---|---|
| `packages/adapters/src/aegis_adapters/active_confirm.py` | v1 の `link_hypotheses`・`classify`・`RULES_V1` を削除。`classify_by_branch` は v1 の分類を呼んで後から直す形をやめ、v2 の規則（上限で切れば `entries_truncated`、`partial` なら `link_incomplete`、`link_incomplete` を `hit_unlinked` にしない）を分類の中に直接書いた（結果は同じ。§3.3）。`_reach`（関数の単位の到達）は v2 の上界と `partial` の判定にだけ使うことを docstring に明記 |
| `scripts/al091_rules_v1.py`（新規） | v1 の写し（`link_hypotheses`・`classify`・`RULES_V1` と、それが使う `_innermost`・`_entry_fid`・`_reach`・`_stop_reason`）。`eba7c0d` の製品の関数を変えずに写した。scripts/ はパッケージではなく、製品の import の経路からは探せない |
| `scripts/al091_confirm.py` | v1 は `al091_rules_v1` の写しから使う（`run --rules v1`・rescore の切り分け）。`reproduce_v1`（新規）: AL-091 の記録を写しで送り直さずに分類し直し、結び付け・送る集合・分類・件数が記録と 1 つでも違えば止める。`rescore_record` はこれを必ず通す。`run` の `--rules` は必須（既定で v1 を使わない） |
| 試験 | v1 を前提にした試験を v2 の試験に置き換えた（§2）。v1 との対比の 3 行（AL-093 の試験）は写しを使う。`tests/unit/test_al095_retire_v1.py`（新規、safety） |

- 再現の手順への影響: AL-091 の事前登録（[AL-091-prereg.md](AL-091-prereg.md)、凍結のため変えない）の `run` の行は、今は `--rules v1` を付けて実行する
  （付けないと引数の誤りで止まり、何も送らない）。AL-093 の `run ... --rules v2` は変わらない。

## 2. 置き換えた試験（前 → 後）

主張は弱めていない。v1 の誤りを固定していた主張（安全な双子の confirmed、上限で切った仮説の refuted、`link_incomplete` の `hit_unlinked`）は、
同じ場面での v2 の正しい挙動（unknown・confirmed にしない・refuted にしない）の主張に変えた。各試験が守っていた安全の性質（決定性、AI は順序だけを
変える、境界・停止・ラボの失敗で refuted にしない、計画に無い送信で confirmed にしない、記録にペイロード・宛先を残さない）は v2 で同じく確かめる。
T01 は v2 では範囲が決まらず（`dispatch_rebound`）送る組が 0 なので、分類の各枝の試験は範囲がすべて決まる T02（`realistic.py`）に移した。

### 2.1 `tests/unit/test_active_confirm.py`（31 関数・収集 60 件 → 33 関数・62 件。消した試験は無い）

| 試験 | 前（v1） | 後（v2） |
|---|---|---|
| `test_links_follow_the_code_graph` → **`test_links_follow_the_entry_branch`** | T01 の H003 は全 16 入口に結び付き先頭 10 件で切られる。呼び出し先（`_expand_entities`）の H002 は LINKED。T02 の H001 は `_H._route` の 5 入口、H007 は 17 入口で切られる | T01 の範囲はすべて `dispatch_rebound`、H003・H005・H008・H015・H002 は `link_incomplete`（結び付く入口 0・切りなし）、LINKED は 0。T02 の H001 は E001 だけ、H007 は E006 だけ、H008 は E010・E011（共有の分岐）。T02 に切られた仮説・`partial` は無い。変えない主張: H001・H016 は `not_in_catalog`、H024 は `link_incomplete` |
| `test_link_none_when_graph_is_complete` | 地図に欠けが無いとき、`handler` から呼ぶ `helper` の行（H001）が E001 に LINKED。無関係・関数の外は `no_linked_entry` | `/h` の分岐の行（H001）だけが E001 に LINKED。呼び出し先 `helper` の行（H004）は `link_incomplete`（結び付けない）。無関係（H002）・関数の外（H003）は `no_linked_entry` |
| `test_unknown_registered_function_is_refused` | `link_hypotheses` が登録の誤り（関数が地図に無い・行が範囲外）で `RegistrationError` | `link_hypotheses_by_branch` が同じ誤りで `RegistrationError`（範囲は決まらないことも確かめる） |
| `test_deterministic_plan` | T01: 8 項目 × 先頭 10 入口 = 80 組、入口の順・カタログの順、各組 1 回。E001 の xss の組は H003・H005（安全な双子）・H017 が共有 | T02: 12 組を順に列挙して一致、入口の順・カタログの順、各組 1 回、要求は登録 × カタログだけ。組の持ち主は、その入口に結び付いた仮説だけ。E001 の xss の組は H001 だけ。同じ入力から同じ計画（決定性）。T01 は 0 組 |
| `test_ai_order_only_reorders_the_deterministic_set` | T01: 先頭 10 件の外（E011）の選択は送らない（ignored 1）。同じ組の 2 つ目の選択は 1 回だけ。AI の組が先頭、集合と件数は D と同じ | T02: 形は正しいが集合の外（H007 × E001。v1 なら集合の中）の選択は送らない（ignored 1）。AI の組が先頭、集合と件数は D と同じ。加えて、各仮説 × 全入口の形の正しい選択すべてで、集合は D と同じ・残りは D の順・`ai_pairs + ignored` = 選択数。同じ組の 2 つ目は **`test_ai_selection_of_a_shared_pair_is_placed_once`（新規）** に分けた |
| `test_rejected_selection_falls_back_to_deterministic_order` | T01（v1）で、拒否された選択は D と同じ順 | T02（v2）で同じ主張 |
| `test_classification_confirmed_refuted_unknown` | T01、80 送信。H003 は confirmed（1 送信目）。**安全な双子 H005 も confirmed**（「地図の粒度の限界」）。**上限で切った H008 は refuted**。H001 `not_in_catalog`、H024・H023 `link_incomplete` | T02、12 送信、境界 3 回すべて VERIFIED。H001（E001、1 送信目）・H004（E003）は confirmed。同じ項目の成立があっても別の分岐の H007・H012・H009 は **refuted（confirmed にしない）**（AL-091 の v1 では偽の confirmed だった仮説）。H008 は 2 入口とも送って refuted・切りなし。H002 `not_in_catalog`、H013 `link_incomplete`。切られた仮説は無い |
| （新規）**`test_t01_v2_never_confirms_the_safe_twin`** | — | 旧試験の T01 の場面（`/xss_vuln`・`/sqli_vuln` で成立、`/sqli_safe` は届かない）をそのまま v2 で: 送る組 0・送信 0。**H005 は confirmed にならず** `link_incomplete`、**H008・H003 は refuted にならず** `link_incomplete`。confirmed・refuted とも 0 |
| `test_hit_unlinked` | T01: `/read_vuln` の path-traversal の成立で、結び付かない H023（v1 でも `link_incomplete`）が **`hit_unlinked`** | T02: `/download` の成立で H005 は confirmed、`link_incomplete` の H013 は **`link_incomplete` のまま**（`hit_unlinked` にしない）、別の入口の H010 は refuted。`hit_unlinked` は、地図に欠けが無くどの入口からも届かない（`no_linked_entry`）仮説で同じ項目が成立した場合だけ（合成のソースで確かめる） |
| `test_unreached_is_unknown_not_refuted` | T01: `/sqli_safe` が届かない → sql-injection の 3 仮説は `unreached`。**上限で切った H003 は refuted** | T02: `/account`・`/order` が届かない → H003 は `unreached`、2 入口の分岐の H008 は片方が届いても `unreached`。届いて成立なし・切りなしの H001 は refuted |
| `test_boundary_lost_means_no_refuted` | T01: 2 束目の前に境界を失う → 10 送信で停止、H003 は confirmed のまま、refuted 0、H008 は `boundary_not_verified` | T02: 同じ。H001 は confirmed のまま、refuted 0、送った H003・送らなかった H012 とも `boundary_not_verified` |
| `test_boundary_lost_after_last_batch_means_no_refuted` | T01: 80 送信の後の測定で失う → refuted 0 | T02: 12 送信、測定は VERIFIED・VERIFIED・FAILED → refuted 0、H001 は `boundary_not_verified` |
| `test_stopped_by_send_limit_is_unknown` | T01: 上限 15 で停止 → refuted 0、`stopped`。上限 200 を超える値は拒否 | T02: 上限 5 で同じ主張 |
| `test_cancel_is_stopped` | T01: 停止要求で止まる → refuted 0 | T02: 同じ（送信 < 12 も確かめる） |
| `test_lab_error_is_unknown` | T01: 2 束目でラボが壊れる → 壊れる前の H003 は confirmed、refuted 0、`lab_error` | T02: 同じ（H001） |
| `test_contract_violation_confirms_nothing` | T01: 計画に無い送信を報告するラボ → すべて unknown | T02: 同じ |
| `test_ssrf_without_canary` | T01: H020・H021 が `ssrf_without_canary` | T02: `/lookup` の分岐の H011 が `ssrf_without_canary`（T01 は v2 では ssrf の仮説も結び付かない） |
| `test_unattended_disabled_sends_nothing` | T01: 無人の実行が無効なら送らず、すべて unknown | T02: 同じ（計画が空でないことも確かめる） |
| `test_lab_must_be_a_lab_object` | T01 の計画で、ラボでない値は `TypeError` | T02 の計画で同じ |
| `test_refuted_and_unknown_never_pass` | T01: 分類の値は confirmed・refuted・unknown だけ、記録の鍵は固定 | T02: 同じ（成立なしで refuted・unknown だけ） |
| `test_record_has_digests_and_no_payloads` | T01、AI の選択 H003 × E001。1 送信目は AI の組で成立。confirmed ≥ 1 | T02、AI の選択 H006 × E005。1 送信目は AI の組（成立なし）、2 送信目は決定的な E001（成立）。confirmed = 1。ダイジェスト・上限・ペイロード/宛先を残さないことは同じ |

### 2.2 その他の試験

| 試験 | 前（v1） | 後（v2） |
|---|---|---|
| `tests/unit/test_active_confirm_safety.py::test_ai_strings_never_reach_a_request` | T01・v1 の集合。AI の文字列を含む項目はすべて捨て、残る 1 組（H003 × E002）が先頭。送る要求は登録 × カタログだけ、各組 1 回 | T02・v2 の集合（T01 は v2 で送る組が無い）。同じ悪意の選択、同じ主張。残る 1 組（H006 × E005 → `/diagnostics`）が先頭、12 送信。プロセス起動・動的評価の禁止も同じ |
| `tests/integration/test_active_confirm_vulnlab.py::test_vulnlab_deterministic_order` | 実際の検査器で T01: 70 送信、先頭 10 入口の真の仮説は confirmed、**おとり H005 も confirmed**、**上限の外に脆弱な入口がある真の H015・H002 は refuted**、H020 `ssrf_without_canary` | 実際の検査器で T01: 送る組 0・送信 0。H005・H015・H002・H003・H020 は `link_incomplete`、H016 `not_in_catalog`、すべて unknown（confirmed・refuted とも 0） |
| 同 `::test_realistic_deterministic_order` | T02: 成立の組は 3 つ、H001・H004・H006 confirmed、H003 refuted、H013 `link_incomplete` | T02: 11 送信（ssrf は代役が送らない）、送った要求は登録 × カタログで各 1 回、成立の組は同じ 3 つ、H001・H004・H006 confirmed、**偽の H003・H005・H007・H008・H009・H010・H012 はすべて refuted**（v1 では H007・H009・H012 が偽の confirmed）、H011 `ssrf_without_canary`、H013 `link_incomplete` |
| 同 `::test_ai_order_changes_only_the_order` | v1 の集合で、C と D の送る集合・分類が同じ、AI の組が先頭 | v2 の集合で同じ主張（主張の行は変えていない） |
| `tests/unit/test_al093_confirm_rules.py` の 3 行 | `AC.link_hypotheses`（2 か所）・`AC.classify`（1 か所）で v1 との対比 | 同じ対比を `scripts/al091_rules_v1.py` の写しで（主張は変えていない） |

### 2.3 追加した試験（`tests/unit/test_al095_retire_v1.py`、14 件、safety）

- **構文木の走査**（apps/・packages/ の全 `.py`）: `link_hypotheses` の定義、引数が `(hypotheses, links, plan, execution)` の `classify` の定義、
  範囲を受け取らない `(hypotheses, entries, graph)` の結び付けの関数、`classify_by_branch` 以外の分類の形の関数、`RULES_V1` の代入、
  `aegis-confirm-rules-v1` の文字列、`active_confirm` からの v1 の名前の import、`al091*` の import、`.link_hypotheses`・`.RULES_V1`・
  4 引数の `.classify(...)` の呼び出しが、どれも無い。`classify_by_branch` は他の分類の関数（`classify`・`replace` で後から直す形）を呼ばない。
- **import の確認**: `active_confirm` に v1 の名前が無く、`from aegis_adapters.active_confirm import link_hypotheses`・`classify` は `ImportError`。
  別のプロセスで `aegis_core`・`aegis_adapters`・`aegis_api` の全モジュールを読み込み（migrations を除く）、v1 の名前・scripts/ 由来の関数・v1 の形の
  `classify` が無いこと、`al091_rules_v1`・`al091_confirm` が読み込まれず、製品の import の経路から探せないこと。
- v1 の写しは `scripts/al091_rules_v1.py` にだけあり（リポジトリの全 `.py` で `def link_hypotheses` は 1 か所）、scripts/ はパッケージでない。写しは
  実行・ネットワーク・モデルの部品を import しない。`run` は `--rules` を付けないと引数の誤り（終了コード 2）で何も送らない。
- **再判定**（§3）と、v2 の分類が AL-093 の定義と同じ結果を出すこと（§3.3）。
- 変異の確認（試験が空でないこと。手で 1 回ずつ戻した）: `active_confirm` に `link_function_level(hypotheses, entries, graph)`・4 引数の `classify`・
  `RULES_V1` を足すと走査と import の試験が失敗する。`classify_by_branch` の規則 2 の枝を無効にすると §3.3 の試験が失敗する。

## 3. 再判定（送信はやり直さない）

### 3.1 AL-091 の v1 の数

`scripts/al091_confirm.py rescore` は、記録ごとに `reproduce_v1` を通す: 評価用の v1 の写しで、記録の登録（`entries_sha256`・`hypotheses_sha256` を照合）・
地図・記録の送信から、結び付け → 送る集合 → 分類を作り直し、記録の `links`・`plan` の組の集合・`outcomes`・`counts` と 1 つでも違えば止める。
4 つの記録すべてで一致した（`test_v1_copy_reproduces_the_al091_records`、AL-091 の採点の記録 `al091-score.json` の数とも一致）。

| 記録 | confirmed / refuted / unknown | unknown の理由 |
|---|---|---|
| T01-D・T01-C-a1 | 13 / 6 / 5 | `hit_unlinked` 1・`link_incomplete` 1・`not_in_catalog` 3 |
| T02-D・T02-C-a1 | 6 / 5 / 2 | `link_incomplete` 1・`not_in_catalog` 1 |

記録の分類を 1 つ変える・成立を 1 つ消す・v2 の記録を渡すと、再現は止まる（`test_v1_reproduction_is_not_vacuous`）。

### 3.2 AL-093 の v2 の数

`rescore --records docs/evidence/data --write <一時ファイル>` の出力は、AL-093 で記録した
[`al093-rescore.json`](data/al093-rescore.json) と**バイト単位で同じ**（`test_rescore_reproduces_v1_and_v2_counts_exactly`）。
T01 0 / 0 / 24（`link_incomplete` 21・`not_in_catalog` 3）、T02 3 / 3 / 7（`not_in_record` 5 を含む）、偽の confirmed 0・誤った refuted 0。
AL-093 の追加の実行の記録 [`al093-record-T02-D-v2.json`](data/al093-record-T02-D-v2.json) も、今の v2 で範囲・結び付け・送る組・分類を作り直すと
記録と同じ（confirmed 3・refuted 8・unknown 2。`test_v2_additional_run_record_still_classifies_the_same`）。

### 3.3 v2 の意味は変えていない

`classify_by_branch` を書き直したので、AL-093 で採用した定義（`eba7c0d` の `classify_by_branch` そのまま = v1 の分類に 3 つの規則を足す）と、
4 つの結び付け（T02 の v2、T02 の v1 の結び付け（AL-093 §5 の切り分け）、合成のソースで `partial` と上限 11 入口を含むもの、含まないもの）× 10 の実行の
場面（成立なし・成立・届かない・境界の喪失（途中・最後の測定）・送信の上限・ssrf の未送信・ラボの失敗・約束違反・停止要求）の 40 通りで比べ、
すべて同じ結果だった。比べた結果は、confirmed・refuted と unknown の 10 の理由すべてを含む（`test_v2_classifier_matches_the_al093_definition`）。

## 4. 試験の結果

- 対象の試験（収集の件数）: `test_active_confirm.py` 62・`test_active_confirm_safety.py` 6・`test_active_confirm_vulnlab.py` 3・`test_al093_confirm_rules.py` 21・
  `test_al093_rescore.py` 12・`test_al091_script.py` 6・`test_al095_retire_v1.py` 14、すべて合格。
- 全体: `scripts/check-python.sh -q -rs` で 4510 passed・16 skipped（bandit のイメージ未作成 7・opengrep のイメージ未作成 8・Trivy の DB の取得失敗 1。どれも safety ではない）、
  safety SKIP なし（AL-093 の 4494 passed から、置き換えで増えた 2 件と新しい 14 件で +16）。
- `ruff check .`・`ruff format --check .`・`mypy` 合格。

## 5. 再現手順と依存

```bash
uv sync --frozen
uv run pytest -q tests/unit/test_al095_retire_v1.py tests/unit/test_active_confirm.py \
  tests/unit/test_active_confirm_safety.py tests/integration/test_active_confirm_vulnlab.py \
  tests/unit/test_al093_confirm_rules.py tests/unit/test_al093_rescore.py
uv run python scripts/al091_confirm.py rescore --records docs/evidence/data --write "$(mktemp)"
# AL-091 の手順の再現（Docker、v1）は --rules v1 を明示する
uv run python scripts/al091_confirm.py run --out "$OUT" --target T02 --config D --rules v1
```

- 依存の追加なし（Python 3.13.18、pytest 9.2.0、ruff 0.17.6、mypy 1.20.2。`uv.lock` は変えていない）。

## 6. 既知の制限と残課題

- T01（`app.py`）は v2 では範囲が決まらないため、置き換えた試験で T01 について言えるのは「結び付けず・送らず・何も言わない」ことだけ。分類の各枝
  （confirmed・refuted・届かない・境界・停止・ラボの失敗・ssrf）は T02 と合成のソースで確かめる。実際の検査器で T01 の真の仮説が confirmed になる
  経路は、v2 では試験していない（v2 の規則どおり。AL-093 §4 の制限のまま）。
- v1 の写しは scripts/ にあり、`tests/` の試験（AL-093 の対比・再判定・本書の比較）からは読み込む。製品のパッケージから呼べないことは構文木と
  import の両方で固定したが、scripts/ の別のスクリプトから写しを使うことは止めていない（評価用の道具の中は人のレビューで扱う）。
- 構文木の走査は名前と引数の形で v1 を見分ける。名前も引数も変えて v1 と同じ処理を書き直したものは見分けられない。その場合でも §3.3 の比較は
  v2 の分類の意味の変化を見つけるが、新しい別の関数は見ない。
- AL-091 の事前登録の `run` の行（`--rules` なし）は凍結の文書なので変えていない。今は `--rules v1` を付ける必要がある（§1）。
- 製品への結線（ADR-032 §8）は引き続き行っていない。
