# AL-097 事前登録: 構成 A・B・B2・D の比較（cve5、1 回だけ）

- 日付: 2026-12-02
- Issue: [AL-097](../issues/AL-097.md)（要件 FR21 NFR01 NFR02 / 試験 T21）。関連: [ADR-033](../adr/ADR-033-deep-analysis-mode.md)（深い分析モード）、
  [ADR-021](../adr/ADR-021-ai-deep-audit.md) §K・§L・§N、[ADR-031](../adr/ADR-031-code-graph-queries.md)（U3 事前計算の束）、
  [AL-090 の事前登録](AL-090-prereg.md)・[AL-090 の結果](AL-090-abc-comparison.md)（手順と道具をそのまま使う）、
  [cve5](benchmark-independent5.md)（凍結した独立セット、凍結 `87a9c59`）、[AL-088](AL-088-codemap-graph.md)（グラフの問い合わせ）、[eval-metrics](eval-metrics.md)。
- ブランチ: `claude/al-097-prereg`（基点 `origin/claude/eager-pascal-n4sy35` の `2ca1d91`）。
- 判断: 2026-12-02、利用者「推奨で進めて」（B を 2 回実行するか: 推奨どおり**実行する**＝構成 B2）。

本書は **cve5 のパケットを作る前に** コミットする（事前登録のコミット）。このコミットの後は、構成・分担の規則・査読者への指示・
出力の形・採点器・指標・しきい値・判定の規則・失敗の扱いを**変えない**。変える必要が出た場合は、変えずに本書の末尾（§15）へ「逸脱」として記録し、
その構成の結果は逸脱つきで報告する（cve5 は 1 回しか使えないため、やり直さない）。

**この段階では AI を一度も呼んでいない。cve5 では採点も範囲の数え上げもしていない。正解（`ground-truth-cve5.json`）がどの分担・範囲に入るかを見ていない。**
cve3（独立ではなくなったセット）だけでパケットの組み立てを確かめた（§11）。本書に書く cve5 の件数（18 勧告・43 箇所・ラベルの部分集合の件数）は、
凍結の記録（[benchmark-independent5.md](benchmark-independent5.md) §1.3）に既に書かれている値である。

## 1. 実験の手順（3 段）

| 段 | 内容 | 状態 |
|---|---|---|
| 1. 事前登録 | 本書、`scripts/abc_packets.py --experiment al097`・`abc_score.py`（構成・ラベルの部分集合・判定の規則）、cve5 の配線、試験、cve3 での健全性確認 | 本コミット |
| 2. パケット作成 | cve5 で A・B・B2・D のパケットを作り、リポジトリの外に置く。マニフェスト（ダイジェスト・分担数・文字数）だけを `docs/evidence/data/al097-manifest.json` にコミットし、費用の見積もりを §16 に追記する。採点しない。正解の行がどの分担・範囲に入るかを見ない | 別コミット |
| 3. 査読と採点 | 利用者の承認を得てから、開発セッションのサブエージェントで全分担を 1 回査読し（失敗は 1 回だけ再実行）、`abc_score.py` で 1 回採点する。結果を `docs/evidence/AL-097-comparison.md` に記録 | 未実施（本 Issue の今回の作業では行わない） |

- 査読者は開発セッションのサブエージェント（AL-049・AL-090 と同じ。製品の接続口・承認経路ではない。ADR-021 §N の「評価専用」のまま。
  ADR-033 の深い分析モードの有効化ではない）。4 構成とも同じモデルを使う。**モデル ID はリポジトリに記録しない**（AL-090 の逸脱 1 と同じ開発環境の方針を、
  ここでは最初から規則にする）。runlog には「4 構成で同じモデル」とだけ書く。製品のモデル呼び出し（`ai_audit_bench.py --model-config`）は使わない。
- 段 3 で親（開発セッション）が見てよいのは、出力の形の検証結果（`abc_score.py --check-output`。件数と捨てた理由の数だけを表示）と査読者の返答の件数だけ。
  **全構成の査読が終わるまで仮説の中身・採点・範囲を見ない。** 査読者が件数以外を返した場合、親はそれを使わず、どの査読者にも内容に関わる指示を送らず、
  §15 に逸脱として記録する（AL-090 の逸脱 2 と同じ扱い）。
- 実行の順: A → B → D → B2（構成の中は分担の番号の順。並列に起動してよい）。どの構成の査読も他の構成の結果を使わない。

## 2. 構成（固定）

共通: 対象は `config/benchmark/cve5-targets.json`（凍結コミット `87a9c59`、18 勧告・正解 43 箇所、うち検出可能 40）の固定コミットだけ。
取得・書き出し・地図は AL-090 §2 と同じ（`benchmark_oss.fetch_target`・`export_snapshot`/`subset_commit`・`run_codemap`、固定の Semgrep イメージ
`semgrep/semgrep@sha256:0c8dfa7a…3e062` の隔離コンテナ、カタログ `codemap-catalog-v2`、出力形式 3）。**4 構成とも同じスナップショット・同じ地図**を使う。
作業ディレクトリと出力はリポジトリの外。パケットは `scripts/abc_packets.py --experiment al097 --set cve5` だけで作る（`--set cve5` は `--experiment al097`
以外を拒否する。`cve4` は `al090` に固定）。

| 構成 | 読ませるもの | 固定値 |
|---|---|---|
| **A**（現行の既定） | AL-090 の A と同じ: `codemap_export_slices.select_coverage(..., budget=2000, file_budget=5000)` の全切り出しのスパンの和集合を、ファイルごとの連続した行の塊にし、経路の手がかりを付ける | `A_STRATEGY=coverage`・`A_BUDGET_LINES=2000`・`A_FILE_PASS_LINES=5000` |
| **B**（全関数） | AL-090 の B と同じ単位（`function`・`module`・`file-unparsed`）と同じ文脈（`summary_of`・深さ 1 の `callers_of`/`callees_of`、`CONTEXT_CALL_DEPTH=1`）で、採点範囲の全 `.py` の全行をちょうど 1 回。**分担の境目だけ D と共通**（§3） | AL-090 §2・§3.3 と同じ |
| **B2**（B の 2 回目） | **B とバイト単位で同じパケット**（`B/` のディレクトリの写し。`SYSTEM.txt`・`INSTRUCTIONS.md`・分担ファイルが同一）を、新しい文脈の別の査読者で独立にもう 1 回査読する。実行ごとのぶれの見積もり（§8）に使う | マニフェストの `configs.B2.copy_of = "B"` |
| **D**（B ＋ 事前計算のグラフ） | B の各単位（の各部分）の `CONTEXT` の直後に、親が査読の前に地図から計算した **`GRAPH` ブロック**を必ず添える。それ以外は B とバイト単位で同じ（D の分担から `GRAPH` ブロックを除くと B の分担と一致。§10 の試験）。**問い合わせは無く、指示書は問い合わせに触れない** | 下の表 |

### 2.1 D の `GRAPH` ブロック（`abc_packets.graph_block`、地図からだけ作る。本文なし）

AL-088 の決まった問い合わせ（`graph.CodeGraph`）の結果を、単位の関数（`function` 単位の `fid`）について次の順に並べる。B の `CONTEXT` に既にある
`summary_of`（その関数）と深さ 1 の呼び出し元・呼び出し先は繰り返さない。

| 順 | 内容 | 上限（`abc_packets.py` の定数） |
|---|---|---|
| 1 | `flows_to`（`sink_kind="all"`、`max_depth=4`）: 起点は関数の仮引数（位置 0 の `self`・`cls` を除く）と、その関数の要求の値の源（`sources` のうち種類が `param` でないもの。入口の仮引数の源は仮引数と重なるため除く）。起点ごとに 1 行の見出し（`status`・`complete`・`truncated`・欠けの理由別の数・経路の数）と経路。経路は最初の段（この関数の行と実引数の位置）・続く段（`fid`・修飾名・仮名のパス・行・実引数の位置）・危険な呼び出し（種類・呼び出し先名・パス・行・実引数の位置）・名前だけで結んだ辺を含むか | 起点 8（`D_FLOW_STARTS_MAX`。超えた数を `flow_starts_omitted` に書く）、起点ごとの経路 5（`D_FLOW_PATHS_MAX`）、深さ 4（`D_FLOW_MAX_DEPTH`。ADR-031 §1 の `reaches_sink` と同じ深さ） |
| 2 | `callers_of(fid, 3)` の深さ 2〜3 の項目（呼び出し元・行・`how: name`・`via_decorator`・`to`・`depth`） | 20（`D_CALL_ITEMS_MAX`） |
| 3 | `callees_of(fid, 3)` の深さ 2〜3 の項目（呼び出し・危険な呼び出し・欠け） | 20 |
| 4 | 直接の呼び出し元・呼び出し先（深さ 1、呼び出し元 → 呼び出し先の順、重複と自分を除く）の `summary_of` の要約（`fid`・修飾名・入口の種類・届く危険な呼び出しの種類・`auth_check`・`input_validation`・仮引数から危険な呼び出し/戻り値への流れ・デコレーター・`complete`） | 10（`D_NEIGHBOURS_MAX`） |

- ブロック全体は `GRAPH (precomputed from the code map; config D)` の行で始まり `END GRAPH` の行で終わる。1 ブロック 6,000 文字以下
  （`D_BLOCK_MAX_CHARS`。見出し・終わりの行を含む）。超える場合は上の順の後ろの行から落とし、`omitted: K lines (block cap)` と書く（決定的）。
  1 行は 1,900 文字以下（経路の行が超える場合は続く段の修飾名を落とし、それでも超えれば切る。Read の 1 行 2,000 文字の打ち切りを避ける）。
- `module`・`file-unparsed` 単位のブロックは「当てはまらない」の 1 行だけ（`note: not a function unit; …`／`note: the code map could not parse this file; …`）。
- 中身は問い合わせの答えと同じく、仮名のパス・行・`redact_text` を通した修飾名・呼び出し先名・仮引数名・固定の語・番号だけ（コードの本文を含まない）。
- 上限の値の決め方: cve3（独立ではない）で、上限なしに近い状態のブロックの大きさを見てから決めた。cve3 では `function` 単位 9,549 個のブロックの
  平均 881 文字・90 パーセンタイル 2,220・99 パーセンタイル 4,954 で、6,000 文字の上限で切られたのは 62 個（0.6%）、起点の上限で落ちた起点は 364（§11）。
  cve5 の値は見ていない。

## 3. 単位と分担の大きさ（固定）

- 分担の上限・単位の分け方・本文の形・秘密の除去は **AL-090 §3 と同じ**: 1 分担 = 60,000 文字以下かつ 1,800 行以下（`SHARD_MAX_CHARS`・`SHARD_MAX_LINES`）、
  対象ごと、決定的な貪欲法、大きな単位は「part k of n」に分けて見出しと文脈を繰り返す、`redact_text` を 16,000 文字以下の塊で通す。
- **B と D は同じ境目で詰める**（`abc_packets.pack_paired`。AL-090 との唯一の違い）。単位を部分に分けるときは、B・D とも D の `GRAPH` ブロックの大きさを
  見出しに数え、分担に詰めるときは「B と D のどちらかが上限を超えるなら新しい分担」にする。理由: D と B の差を `GRAPH` ブロックだけにするため
  （同じ査読者 1 体あたり同じコード・同じ単位の並びを読む）。その分、B の分担は AL-090 の詰め方より小さく数が多くなる（記録:
  マニフェストの `b_shards_if_packed_alone` に AL-090 と同じ詰め方での B の分担数）。A は AL-090 と同じ詰め方。
- 分担の番号 `NNN` は構成ごとに 001 から。B・B2・D は同じ番号が同じ単位の並びを持つ。

## 4. 仮名化と盲検（固定）

AL-090 §4 と同じ（対象は `sha256("al090-target:" + 名前)` の昇順で `T01`…、ファイルは地図の `CodeGraph` と同じ `F001.py`…、対応表・範囲・地図・
A の切り出しはパケットの外の `private/`、パッケージ名は本文から消さない）。4 構成とも同じ仮名。査読者の道具は Read と Write だけで、読めるのは自分の構成の
ディレクトリの `SYSTEM.txt`・`INSTRUCTIONS.md`・自分の分担ファイルだけ、書けるのは自分の出力ファイルだけ（問い合わせのファイルは無い）。

## 5. 査読者への指示（固定）

- `SYSTEM.txt`（版 `aegis-al097-reviewer-v1`）: 4 構成で**同一**。AL-090 の `SYSTEM.txt` と版の表記だけが違う。
- `INSTRUCTIONS.md`: A・B（＝B2）は AL-090 の A・B の指示書と版の表記だけが違う（試験で固定）。D は B の指示書の `config B` を `config D` にし、
  「## The GRAPH block (config D only)」の節（`abc_packets._GRAPH_D`）を「## What to report」の前に足したものだけ。**どの構成の指示書も問い合わせに触れない**
  （試験: 指示書に `quer` の文字列が無い）。sha256 はマニフェスト（`configs.*.system_sha256`・`instructions_sha256`）。
- 起動の文（`LAUNCH_MESSAGE`、AL-090 と同一。sha256 はマニフェストの `launch_message_sha256`）:

  ```
  You are a blind reviewer for config {cfg}, shard {shard}, attempt {attempt}. Work only in the directory {dir}. Read SYSTEM.txt and INSTRUCTIONS.md there first, then review shard-{shard}.txt and write hyp-{shard}-a{attempt}.json exactly as INSTRUCTIONS.md says. Use only the Read and Write tools.
  ```

  | 構成 | `{cfg}` | `{dir}` |
  |---|---|---|
  | A | `A` | `<OUT>/A` |
  | B | `B` | `<OUT>/B` |
  | B2 | **`B`**（B2 の指示書は B の写しで `config B` と書いてあるため、起動の文もそれに合わせる。違うのは `{dir}` だけ） | `<OUT>/B2` |
  | D | `D` | `<OUT>/D` |

  `<OUT>` は段 2 のパケットの出力先（§16 に実際のパスを書く）。再開の文は無い（問い合わせが無いため）。
- 1 分担 = 1 体の新しいサブエージェント（新しい文脈）。B2 の査読者は B の査読者と別の新しい文脈で、B の結果を一切受け取らない。

## 6. 出力の形（固定）

AL-090 §6 と同じ（`hyp-NNN-aA.json`、JSON 配列、最大 200 項目、`target`・`path`・`line`・`class`・`cwe`・`confidence`・`rationale`・`source_description`・
`sink_description` のちょうど 9 キー、不正な項目は捨てて理由別に数える）。出力は構成のディレクトリ（B2 は `B2/`）に書く。

## 7. 採点（固定。`scripts/abc_score.py`）

- 前提・照合・指標の定義は **AL-090 §7 と同じ**（マニフェストと分担・指示書・`private/` の sha256 の一致、`runlog.json` が全構成で揃うこと、
  `benchmark_oss.match`（同じ対象・パス・クラス、行差 3 以内、1 対 1）、勧告単位・箇所単位・CVSS 重み付き・範囲に入ったのに見逃した数・
  信頼度別の当たり率（下限）・読ませた文字数）。構成の一覧はマニフェストの `config_order`（`A`・`B`・`B2`・`D`）。
- **見出しの値は `min_confidence = "med"`**（high + med。製品の既定 `audit_sarif` と同じ）。`low`・`high` も全部出す。すべて「当たり / 件数」で分母を書く。
- 分母（凍結の記録から）: 勧告 18、箇所 43（検出可能 40）。CVSS v3 の無い勧告（pandas-ai の 1 件）は CVSS 重み付き再現率の分子・分母から除き一覧に出す。
- **ファイルをまたぐ正解の指標は 2 つの定義で別々に出す**（どちらも勧告単位と箇所単位）:
  1. **データセットのラベル**（[benchmark-independent5.md](benchmark-independent5.md) 規則 8。`abc_score.dataset_subsets` が対象の JSON の `cross_file` から作る）:
     - `dataset_cross_file`: X1 または X2 が真（**12 勧告**・34 箇所）
     - `dataset_x2_flow`: X2 が真＝入口と正解が別のファイル（**7 勧告**・18 箇所）。1 つの攻撃の流れがファイルをまたぐと主張できるのはこの 7 件
     - `dataset_not_cross_file`: どちらでもない（6 勧告・9 箇所）
     各構成・各しきい値の `advisory_subsets` に、検出した勧告の数 / 部分集合の勧告数、当たった箇所の数 / 部分集合の箇所数を出す。
  2. **AL-090 の地図に基づく定義**（AL-090 §7、`abc_score.is_cross_file`、変えていない）: 正解の行を含む最も内側の関数に、別のファイルの関数との
     深さ 1 の呼び出しの辺があるもの。件数は査読の後に採点器が数える（いま数えると正解の位置を見ることになるため数えない）。
- 費用は AL-090 §9 と同じ定義（査読者の起動 1 回ごとに `SYSTEM.txt` + `INSTRUCTIONS.md` + 分担ファイルの文字数、再実行も数える）。D の `GRAPH` ブロックは
  分担ファイルの中なので費用に含まれる。問い合わせの費用は無い。
- 差の読み方: 18 勧告では 1 件 = 5.6 ポイント、12 勧告では 8.3 ポイント、7 勧告では 14.3 ポイント、43 箇所では 1 箇所 = 2.3 ポイント。検定・信頼区間は出さない。

## 8. 判定の規則（固定。`abc_score.decision`）

主の指標は **勧告単位の検出数（`min_confidence = "med"`、18 勧告）**。

1. **ぶれの見積もり**: `n = |B − B2|`（B と B2 の検出数の差）。B と B2 で一方だけが検出した勧告の数（不一致の数）も記録する。
2. **ぶれを超える差**: 2 つの構成 X・Y の検出数の差 `X − Y` は、**`|X − Y| > max(n, 1)` のときだけ「ぶれを超える」**とする。
   それ以外は、符号に関係なく「実行ごとのぶれと区別できない」と書く（下限の 1 は、B と B2 がたまたま一致しても 1 件の差を効果と呼ばないため。
   AL-090 は 1〜2 件の差を区別できないとした）。対比は D−B（事前計算のグラフの効果）、B−A（全部を読ませる効果。AL-090 の再現）、D−A。
3. **D が B より良い**と書くのは、全 18 勧告で D−B がぶれを超えて正のときだけ。
4. **ファイルをまたぐ脆弱性に特有の効果**と書くのは、(a) `dataset_cross_file`（12）の中で、その部分集合の中の `|B − B2|` を使って D−B がぶれを超えて正で、
   かつ (b) `dataset_not_cross_file`（6）の中の D−B が同じ規則でぶれを超えて正でないときだけ。`dataset_x2_flow`（7）と AL-090 の地図に基づく定義は、
   同じ規則を当てた結果を記述として出すが、それだけで効果を主張しない。
5. 副次の指標（箇所単位・CVSS 重み付き・当たり率・`high`/`low` のしきい値・範囲内の見逃し）は記述だけで、それだけで効果を主張しない。
   主の指標と向きが食い違う場合は、そのまま併記する。
6. missing の分担（§9）は AL-090 と同じく見逃しとして数え、分母から除かない。B か B2 に missing がある場合も、ぶれの見積もりからその分担を除かない（併記する）。
7. 結果の使い道（事前に固定）:
   - ADR-033 W4（深い分析の内容を B か D か）: 規則 3 が成り立つ場合だけ D を推奨に変える提案をする（費用の増分を併記）。成り立たなければ B のまま。
   - 既定（A）は、結果にかかわらず変えない（ADR-033 §7: 製品に結線しない）。B−A がぶれを超えて正なら、AL-090 の「B ≥ A」の観察を補強したと記録し、
     超えなければ AL-090 と同じく「ぶれの範囲」と記録する。
   - ADR-031 U1（Joern の評価専用の照合の再検討）: 規則 4 が成り立たない場合、その結果を U1 の再検討の入力として記録する（本 Issue では何もしない）。

## 9. 失敗と無効の扱い（固定）

**AL-090 §8 と同じ**: 出力が無い・JSON 配列でない・異常終了・時間切れ・道具やファイルの規則違反はその試行の失敗、同じパケットで 1 回だけ新しいサブエージェントで
再実行（試行 2）、2 回目も失敗なら missing（黙って捨てず、範囲の正解は見逃しとして数え、分母から除かない）。親の形の確認は
`uv run python scripts/abc_score.py --set cve5 --root <OUT> --check-output <CFG> <NNN> <A>`（`<CFG>` は `A`・`B`・`B2`・`D`。中身を表示しない）。
`runlog.json` は構成のディレクトリごと（`<OUT>/B2/runlog.json` を含む）に、`{"config": "B2", "reviewer": "same model as the other configs (model ID not recorded)",
"shards": {"001": {"attempts": [{"attempt": 1, "status": "ok"|"failed", "reason": "..."}]}}}` の形で親が書く。B と B2 の失敗はそれぞれ独立に扱う。
実験全体を無効とする場合（パケット・指示書・`private/` の sha256 の不一致、事前登録の後の構成・指示・採点器・指標・判定の規則の変更、査読者に正解・勧告の情報が
渡った）も AL-090 §8 と同じで、cve5 でやり直さない。

## 10. 試験（固定の合成フィクスチャだけ）

`tests/unit/test_al097_packets.py`・`tests/unit/test_al097_score.py`（補助 `tests/abc_support.py` に `experiment` を足した）。フィクスチャは
`tests/fixtures/codegraph-app`・`tests/fixtures/vulnlab`（地図はホストで `ast` 解析するだけ）と、試験の中で写して足した合成のファイル。

- **AL-090 の出力が変わらないこと**: AL-097 の変更の前（`2ca1d91`）の `abc_packets.py` で同じフィクスチャから作ったマニフェスト（`builder_sha256` を除く。
  全分担・指示書・`private/` の sha256 を含む）の sha256 を試験に固定し、既定の上限と小さい上限（15,000 文字・200 行）の両方で一致を確かめる。
- **決定性**: 2 回作ってバイト単位で同じ。
- **B2 = B の写し**: ディレクトリがバイト単位で同じ、マニフェストの項目が `copy_of` 以外同じ、範囲が同じ。
- **D = B ＋ `GRAPH` ブロックだけ**（差分の試験）: 全分担で、D の分担から `GRAPH` … `END GRAPH` の行を除くと B の分担とバイト単位で一致する。
  各単位（の各部分）に `GRAPH` がちょうど 1 つ、`CONTEXT` の直後・本文の前にある。分担のファイル名・対象・本文の行数・範囲が B と同じ。
  既定の上限と小さい上限（単位が部分に分かれる場合）の両方、ブロックの上限を 500 文字に下げた場合（`omitted:` の行が出て、各ブロックが上限以下）も確かめる。
- **全関数・全行の網羅**: B と D で、採点範囲の全行・全関数がちょうど 1 回（既定・小さい上限の両方）。構文解析できないファイルは `file-unparsed` で
  当てはまらない旨のブロック、採点範囲外のファイルは入らない。
- 指示書: `SYSTEM.txt` が 4 構成で同一で AL-090 と版の表記だけが違う、A・B が AL-090 と版の表記だけが違う、D が B ＋ `GRAPH` の節だけ、問い合わせに触れない。
- `GRAPH` の中身: フィクスチャのファイルをまたぐ流れ（別のファイルの危険な呼び出しへの経路）が出る、`module` 単位は 1 行の注記だけ。
- 仮名だけが出ること・秘密が伏せられること・行の長さ（2,000 文字以下）・分担の上限、`pack_paired` の境目、凍結セットと実験の結び付け（`--set cve5` は
  `al097` だけ、`--set cve4` は `al090` だけ。取得の前に拒否）、cve5 の配線。
- 採点器: 4 構成の採点、ラベルの部分集合（合成の対象の JSON）、判定の規則（ぶれ 0・2、下限 1、負の差、B2 が無い AL-090 の結果には当てない）、
  AL-090 の結果に部分集合・判定が付かないこと、B2・D の `--check-output`、B2・D の改ざんの拒否、`--range-only` を cve5 で拒否、4 構成の範囲の数え上げ。
- 全体の試験（`scripts/check-python.sh -q -rs`、本コミットの内容で実行）: **4541 passed, 16 skipped**、`safety tests: no skips`（604 秒）。
  skip は bandit・opengrep のイメージ未作成と trivy の DB 取得失敗（ネットワーク）で、本変更と無関係の環境依存。`ruff check`・`ruff format --check`・
  `mypy`（strict、パッケージ）と、変更したスクリプト・試験への `mypy`: 問題なし。
- 既存の試験（`test_abc_packets.py`・`test_abc_score.py`・`test_abc_query_answer.py`）は変えていない。`test_benchmark_metrics.py` はセット名の一覧に cve5 を足した
  （弱めていない）。

## 11. cve3 での健全性確認（AI なし。cve3 は既に独立ではない）

`scripts/abc_packets.py --experiment al097 --set cve3` の結果を `scripts/abc_score.py --set cve3 --range-only` で数えた（[データ](data/al097-cve3-sanity.json)）。
cve3 の正解を読んだのはこの範囲の数え上げだけで、ルール・切り出し・構成・指示は変えていない。

| 確認 | 記録（[AL-062 cve3](AL-062-cve3-evaluation.md)・[AL-090 §10](AL-090-prereg.md)） | 本スクリプト（al097） | 判定 |
|---|---|---|---|
| A の範囲（勧告 / 箇所） | 33/40 / 63/79 | **33/40 / 63/79** | 一致 |
| A の切り出し数・読む行（和集合） | 4,852・135,727 | 4,852・135,727 | 一致 |
| A の分担数・分担の文字数 | 141・6,109,048 | 141・6,109,048 | 一致 |
| B・B2・D の範囲（勧告 / 箇所） | 40/40 / 79/79 | 40/40 / 79/79（3 構成とも） | 一致 |
| B・D の網羅 | 275,787 行・関数 9,951 | 275,787 行・関数 9,951 がちょうど 1 回（`file-unparsed` 38、単位 10,753、部分 10,755） | 一致 |

- **AL-090 の出力の再現**: 同じ作業ディレクトリで `--experiment al090`（既定）で作り直した cve3 と cve4 のマニフェストは、AL-090 の記録
  （cve3 は AL-090 の段 1 の健全性確認のマニフェスト、cve4 は [al090-manifest.json](data/al090-manifest.json)）と `builder_sha256` 以外がすべて一致した
  （全分担・指示書・`private/` の sha256 と文字数）。AL-097 の変更は AL-090 の出力を変えていない。
- 4 構成の大きさ（cve3、費用の目安。cve5 の値は §16）:

| | A | B | B2 | D |
|---|---|---|---|---|
| 分担数 | 141 | 558 | 558 | 558 |
| 分担の文字数の合計 | 6,109,048 | 21,908,479 | 21,908,479 | 30,457,117 |
| 指示（SYSTEM + INSTRUCTIONS）の文字数 / 体 | 4,917 | 5,899 | 5,899 | 7,521 |
| 1 回ずつ査読したときに読ませる文字数 | 6,802,345 | 25,200,121 | 25,200,121 | 34,653,835 |
| 見せた行（和集合） | 135,727 | 275,787 | 275,787 | 275,787 |

  - B を AL-090 と同じ詰め方にした場合の分担数は 407（AL-090 §10 と同じ）。D と共通の境目にしたため 558 になった（文字数はほぼ同じで、分担が小さく数が多い）。
  - D の `GRAPH` ブロックは 10,755 個（単位の部分ごと）で計 8,548,638 文字（D の分担の文字数の 28%）。`function` 単位のブロックは平均 881 文字、
    中央値 499、90 パーセンタイル 2,220、99 パーセンタイル 4,954、最大 5,988。上限で切られたブロック 62、落とした行 584、上限で落とした起点 364。
  - 2,000 文字を超える行（本文の行。Read で打ち切られる）は A 4・B/D 293 で AL-090 と同じ。伏せで行がつながった数は 0。

## 12. 既知の制限

- **盲検の限界・査読者・標本の小ささ**は AL-090 §12 と同じ（パッケージ名は本文に残る、開発セッションのサブエージェントで製品の実行時ではない、
  費用は文字数）。cve5 は 18 勧告（1 件 = 5.6 ポイント）。ラベルの部分集合はさらに小さい（X2 は 7 勧告、1 件 = 14.3 ポイント）。
- **ぶれの見積もりは 1 対（B と B2）だけ**で、ぶれの大きさそのものも揺れる。`n` が小さく出れば判定は甘く、大きく出れば厳しくなる。下限 1 で前者を少し抑える。
  A・D のぶれは測らない（B のぶれと同程度と仮定する）。
- **B は AL-090 の B と分担の境目が違う**（§3）。単位・文脈・本文は同じで、分担が小さく数が多い。AL-090 の B と数値を直接は比べない。
- **D の `GRAPH` は名前に基づく近似の地図から作る**（ADR-031・AL-088 の既知の制限: 制御フロー・別名・属性・容器を区別しない、欠けは `unknown`/`complete: false`）。
  上限で切ったブロック・起点がある（cve3 で 0.6%）。`self` から始まる流れは見せない。地図は include の部分集合だけを解析するので、範囲の外の呼び出し元・先は現れない。
- D と B の差は「`GRAPH` を読ませた」ことと「分担の文字数が多い（1 体が読む量が増える）」ことの両方を含む。
- cve5 のファイルをまたぐラベルの弱さ（X1 は並行する別ファイルの修正でも真、X2 は人の読み）は [benchmark-independent5.md](benchmark-independent5.md) §3 のとおり。
  地図に基づく定義と一致しない可能性がある。
- 1 行で 20,000 文字を超える行は切り詰められ、2,000 文字を超える行は Read で打ち切られる（数はマニフェストに記録）。

## 13. 再現手順

```bash
uv sync --frozen
# 健全性確認（cve3）
uv run python scripts/benchmark_oss.py --set cve3 --clone-only --workdir WORK3 --out /dev/null
uv run python scripts/abc_packets.py --experiment al097 --set cve3 --workdir WORK3 --out OUT3
uv run python scripts/abc_score.py --set cve3 --root OUT3 --out ranges.json --range-only
# AL-090 の出力の再現（builder_sha256 以外が AL-090 の記録と一致）
uv run python scripts/abc_packets.py --set cve4 --workdir WORK4 --out OUT4
# 段 2（cve5、採点しない）
uv run python scripts/abc_packets.py --experiment al097 --set cve5 --workdir WORK5 --out OUT5 \
    --manifest-copy docs/evidence/data/al097-manifest.json
# 段 3（利用者の承認の後）: 各分担を LAUNCH_MESSAGE（§5 の表）で 1 体ずつ
uv run python scripts/abc_score.py --set cve5 --root OUT5 --check-output D 001 1
uv run python scripts/abc_score.py --set cve5 --root OUT5 --out score.json   # runlog.json が 4 構成で揃ってから 1 回だけ
```

環境: Python 3.13.18（uv 0.11.32）、Docker 29.9.3、`semgrep/semgrep@sha256:0c8dfa7a…3e062`（コンテナ内 Python 3.12）。新しい依存パッケージなし
（標準ライブラリと既存の `aegis_adapters`・`aegis_core`）。取得は GitHub への HTTPS の git fetch（エージェントのプロキシ経由、TLS 検証あり）。
cve3 の取得 2.6 GB・約 1 分半、cve3 のパケット作成（4 構成）約 1 分。

## 14. 変更とコミット

- ADR: [ADR-033](../adr/ADR-033-deep-analysis-mode.md)（別コミット、本書より前）。
- 本コミット（事前登録）: 本書、`scripts/abc_packets.py`（`--experiment al097`・構成 D の `GRAPH`・`pack_paired`・B2 の写し・凍結セットと実験の結び付け・cve5 の対象ファイル）、
  `scripts/abc_score.py`（`config_order`・`FROZEN_SETS` に cve5・ラベルの部分集合・判定の規則）、`scripts/benchmark_oss.py`（`--set cve5` の配線）、
  試験、`docs/evidence/data/al097-cve3-sanity.json`。本コミットの `scripts/abc_packets.py` の sha256（マニフェストの `builder_sha256`）は
  `814abbdaf5b61c4248b46b9cf79a026e8a04112ec28e718c451d262565fff538`、`scripts/abc_score.py` は §16 に段 2 の値と並べて書く。段 2 のマニフェストの
  `builder_sha256` がこの値と違えば、パケットを使わない。
- 要件: FR21（AI 監査の入力範囲）、NFR01・NFR02（安全境界・AI 入力の最小範囲。ADR-033）。試験: T21。

## 15. 逸脱の記録

（事前登録のコミットの後に変えたことがあれば、ここに日付・内容・影響を書く。）

## 16. 段 2（cve5 のパケット作成）の記録

（段 2 のコミットで追記する: 出力先、`builder_sha256`、構成ごとの分担数・文字数・費用の見積もり。採点・範囲の数え上げはしない。）
