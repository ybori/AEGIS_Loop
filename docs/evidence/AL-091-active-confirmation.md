# AL-091 AI の指摘を固定の能動検査で裏付けられる割合（合成フィクスチャだけ）

- 日付: 2026-12-02
- Issue: [AL-091](../issues/AL-091.md)（FR18 FR21 NFR01 / T18 T21）。仕様: [ADR-032](../adr/ADR-032-ai-probe-selection.md)。
  事前登録: [AL-091-prereg.md](AL-091-prereg.md)（コミット `916d4ec`。実装 `bf6bfe8`）。
- 状態: **段 2（構成 D）・段 3（構成 C）・段 4（採点）を実施済み（2026-12-02）。** 採点は 1 回だけ（[al091-score.json](data/al091-score.json)）。

## 1. 実装（段 1）

- `packages/adapters/src/aegis_adapters/active_confirm.py`: id の組だけの選択の検証（V6 の上限、理由別に数える）、ADR-031 の地図での入口と仮説の
  結び付け、決定的な展開（案 D）と AI の順（案 C）、固定の実行器（`run_active_campaign`、反復 1・送信 200・束 10）での送信、
  confirmed / refuted / unknown（理由つき）の分類、記録（ADR-032 §6）。製品の API・CLI・画面・ワーカーからは import しない。
- `active_plan.ids_to_specs`: AI 由来の候補は `{"entry": <登録済みの入口の id>, "probe": <カタログの id>}` だけ。未結線の
  `active_worker.run_unattended_active_audit` の `plan_candidates` もこれに狭めた（AI は path・URL・ペイロードを書けない）。
  `plan_to_specs` は人が登録した固定の一覧（総当たりの基準線）にだけ使う。
- `scripts/al091_confirm.py`（packets・check・run・score）、固定の入口・仮説・正解 `tests/fixtures/al091/`。
- 試験（すべて safety マーカー付き、Docker・AI なし）: `tests/unit/test_active_confirm.py`・`test_active_confirm_safety.py`・`test_al091_script.py`・
  `test_active_plan.py`（追加分）、`tests/integration/test_active_confirm_vulnlab.py`・`test_active_worker_e2e.py`（`test_ai_plan_cannot_supply_paths` を追加、
  既存の計画の試験は入力を id の形に変えた。主張は同じ）、`tests/unit/test_active_lease.py`（補助の計画の入力を id の形に変えた。主張は同じ）。

## 2. 構成 D（AI を使わない決定的な順）の実測（段 2）

実行: 2026-12-02、隔離ラボ（`docker_app_lab`、対象 `python@sha256:168d3a5d…82a7` を `--network none`・`--pull never`、境界の測定
`busybox@sha256:a7dbc319…289ec`）。T01 は 22 秒、T02 は 17 秒（起動・境界の測定を含む壁時計）。記録:
[T01](data/al091-record-T01-D.json)・[T02](data/al091-record-T02-D.json)、採点 [score](data/al091-score-D.json)、パケットのマニフェスト
[manifest](data/al091-manifest.json)。

### 2.1 分類（分母 = 仮説数）

| | T01（24） | T02（13） |
|---|---|---|
| confirmed | 13 | 6 |
| refuted | 6 | 5 |
| unknown | 5（`not_in_catalog` 3・`hit_unlinked` 1・`link_incomplete` 1） | 2（`not_in_catalog` 1・`link_incomplete` 1） |

### 2.2 正解との照合

| | T01（真 9 / 偽 15） | T02（真 3 / 偽 10） |
|---|---|---|
| confirmed ∧ 真（裏付けの当たり） | 5 / 9 | 3 / 3 |
| **confirmed ∧ 偽**（偽の仮説の裏付け） | **8 / 15**（H004・H005・H007・H009・H011・H012・H014・H017） | **3 / 10**（H007・H009・H012） |
| **refuted ∧ 真（誤った反証）** | **3 / 9**（H002 xxe・H015 ssti・H020 ssrf） | 0 / 3 |
| refuted ∧ 偽 | 3 | 5 |
| unknown ∧ 真 / 偽 | 1（H016 `code-eval`、カタログに無い）/ 4 | 0 / 2 |
| 入口が 10 件で切られた仮説 / そのうち refuted | 19 / 6 | 6 / 3 |

- 判定の誤検出（フィクスチャの凍結正解に無い（入口, 項目）での成立）: T01 0 / 成立 5、T02 0 / 成立 3。成立は T01 が E001 xss・E003 sql-injection・
  E005 open-redirect・E007 path-traversal・E009 command-injection、T02 が E001 xss・E003 open-redirect・E005 command-injection。
  固定の検査器の判定そのものは、送った範囲で凍結正解と一致した（AL-034 の再確認）。
- 送信: T01 80（届いた 80・届かない 0）、T02 55（55・0）。境界の測定 T01 9 回・T02 7 回（束の前ごと + 最後の停止判定）、すべて VERIFIED。
  停止の理由はどちらも `iteration_limit`（反復 1 回を終えた正常な終了）。ラボの失敗なし。
- D の順で、最初の confirmed は両対象とも 1 送信目（E001 の reflected-xss）。真の仮説がすべて confirmed（になるもの）になるまで: T01 69 送信、T02 29 送信。

### 2.3 読み方（D の結果から言えること）

- **confirmed の偽の多さは、検査器の誤検出ではなく結び付けの粒度による。** 判定は正しい入口でだけ成立した（誤検出 0）。しかし T01 は全入口が
  1 つの振り分け関数 `_Handler._route` を登録しているため、関数の粒度の地図では「全入口 ↔ その関数の中の全仮説」が結び付き、例えば安全な双子の行の
  xss の仮説（H005）が `/xss_vuln` での成立で confirmed になった。T02 でも `_route_benign` の中の仮説が、そこを呼ぶ `_H._route` の入口
  （`/search`・`/go`）での成立で confirmed になった。ADR-032 V1 の「結び付けを必須にする」は、この形のアプリでは偽の仮説を区別できなかった。
- **誤った反証 3 件は、入口 10 件の上限（V6）による。** T01 の xxe・ssti・ssrf の脆弱な入口は E013・E011・E015 で、結び付く 16 件の先頭 10 件に入らず、
  送られなかった。ADR-032 §4 の refuted の条件（「§3 の集合をすべて送った」）は満たすため、規則どおり refuted になった。refuted は安全の証明ではない
  （ADR-032 §4）が、この 3 件は「上限で切った集合の中で成立しなかった」だけである。
- 事前登録 §6.1 のとおり、どちらも測定の前に規則と地図から決まる構造で、本測定は件数を記録した。規則は変えていない。

## 3. 構成 C（AI の選択の順）

親（開発セッション）が対象ごとに新しいサブエージェントを 1 体ずつ起動し（Read・Write のみ、起動の文は事前登録 §7）、`al091_confirm.py check` で形を確かめてから
`run --config C` で送信した。選択は T01 21 項目・T02 29 項目で、捨てた項目は 0、再実行も 0。記録は [T01](data/al091-record-T01-C-a1.json)・[T02](data/al091-record-T02-C-a1.json)。

| | T01 C | T01 D | T02 C | T02 D |
|---|---|---|---|---|
| confirmed / refuted / unknown | 13 / 6 / 5 | 13 / 6 / 5 | 6 / 5 / 2 | 6 / 5 / 2 |
| confirmed で偽 / refuted で実は脆弱 | 8 / 3 | 8 / 3 | 3 / 0 | 3 / 0 |
| 送信数（すべて到達） | 80 | 80 | 55 | 55 |
| 最初の confirmed までの送信数 | 1 | 1 | 1 | 1 |
| **真の仮説がすべて confirmed になるまでの送信数** | **5** | 69 | **6** | 29 |

- **分類は C と D で完全に同じ**（違いは 0 件）。送る集合が同じで、AI が変えられるのは順序だけだからである（ADR-032 の設計どおり）。
- **AI の順序は、真の仮説を確かめ終えるまでの送信数を大きく減らした**（T01 69 → 5、T02 29 → 6）。ただし、T01 は入口の名前が答えを示している（`/xss_vuln` など）ので、
  実アプリより良く見える。T02 の 29 → 6 の方が参考になる値である。
- 送信の上限を「先頭の数件で止める」ように使えば費用は減る。しかし現行の規則では、refuted は「集合をすべて送った」ことが条件なので、途中で止めると refuted にならず unknown になる。
- **偽の confirmed（11 件）と誤った refuted（3 件）は、AI の順序では直らない**。§2 のとおり、規則（結び付けの粒度と上限）から生じる問題である。

## 4. ADR への追記の候補（AL-093 で扱う）

- 結び付けの粒度: 振り分け関数を入口の関数に登録した場合、経路（入口の分岐）の単位で結び付けないと confirmed が偽の仮説を含む。
  案: 入口ごとに「処理する行の範囲」を登録する、または振り分け関数の中の仮説は行の範囲が入口の分岐に入るときだけ結び付ける。
- refuted と上限: 結び付く入口が上限で切られた仮説は refuted にせず unknown（例: `entries_truncated`）にする案。どちらも unknown に寄せる側の変更。

## 5. 既知の制限

- 仮説は固定の代役（事前登録 §4）で、AI の指摘の分布を表さない。対象は 2 つの小さな合成アプリだけで、dev・heldout は測定していない（V3）。
- T01 の入口の名前は答えを示す。1 回だけの実行。開発セッションのサブエージェントによる値（段 3）は製品の実行時の値ではない。
- 製品には結線していない（P0 が DONE でない。ADR-032 §8）。

## 6. AL-093: 判定の規則 v2 での再判定（送信はやり直さない）

AL-093 で §4 の 2 つの候補を ADR-032 に追記して採用し（規則 v2: 入口の分岐の単位の結び付け、上限で切った入口の仮説は `entries_truncated` の unknown）、
本書の 4 つの記録を、同じ送信結果のまま v2 で分類し直した。詳細・方法・切り分け・追加の実行は [AL-093 の記録](AL-093-confirm-rules.md)、出力は
[al093-rescore.json](data/al093-rescore.json)。C と D の再判定は完全に同じ。

| | T01 前（v1） | T01 後（v2） | T02 前（v1） | T02 後（v2） |
|---|---|---|---|---|
| confirmed / refuted / unknown | 13 / 6 / 5 | 0 / 0 / 24 | 6 / 5 / 2 | 3 / 3 / 7 |
| 偽の confirmed | 8 | **0** | 3 | **0** |
| 誤った refuted | 3 | **0** | 0 | **0** |
| 真の confirmed | 5 | 0 | 3 | 3 |

- **失った真の confirmed: T01 の 5 件（H003・H006・H008・H010・H013）。** T01 の振り分け関数は 79–80 行で経路の変数 `route` を書き換える（修正後の双子の
  付け替え）ため、どの入口の分岐も構文木から決められず、規則どおり `link_incomplete` にした。T02 は 0 件。
- T02 の unknown のうち 5 件は `not_in_record`（v2 で結び付く入口に、本測定は v1 の上限のため送っていない）。v2 での追加の実行（T02、構成 D、1 回）では
  12 送信で confirmed 3（すべて真）・refuted 8（すべて偽）・unknown 2 だった（[AL-093 の記録](AL-093-confirm-rules.md) §6。本書の記録は置き換えない）。
