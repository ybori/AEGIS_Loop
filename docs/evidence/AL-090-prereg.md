# AL-090 事前登録: 構成 A・B・C の比較（cve4、1 回だけ）

- 日付: 2026-12-02
- Issue: [AL-090](../issues/AL-090.md)（要件 FR21 / 試験 T21）。関連: [ADR-021](../adr/ADR-021-ai-deep-audit.md) §K・§L・§M・§N、
  [ADR-031](../adr/ADR-031-code-graph-queries.md)（§3 問い合わせ、§4 構成 C の仲介型）、[AL-049](AL-049-blind-review-cve2.md)・
  [AL-049 の仕組み](AL-049-ai-review.md)（盲検査読の手順）、[AL-051](AL-051-precision-tuning.md)（信頼度のしきい値）、
  [AL-062 cve3](AL-062-cve3-evaluation.md)・[AL-062](AL-062-slice-coverage.md)（事前固定の 1 回の測定）、
  [eval-metrics](eval-metrics.md)（指標の定義）、[cve4](benchmark-independent4.md)（凍結した独立セット）、[AL-088](AL-088-codemap-graph.md)（`QuerySession`）。
- ブランチ: `claude/al-090-abc-prereg`（基点 `origin/claude/eager-pascal-n4sy35` の `4224694`）。

本書は **cve4 のパケットを作る前に** コミットする（事前登録のコミット）。このコミットの後は、構成・分担の規則・査読者への指示・
出力の形・採点器・指標・しきい値・失敗の扱いを**変えない**。変える必要が出た場合は、変えずに本書の末尾へ「逸脱」として記録し、
その構成の結果は逸脱つきで報告する（cve4 は 1 回しか使えないため、やり直さない）。

**この段階では AI を一度も呼んでいない。cve4 では採点も範囲の数え上げもしていない。** cve3（独立ではなくなったセット）だけで
パケットの組み立てを確かめた（§10）。

## 1. 実験の手順（3 段）

| 段 | 内容 | 状態 |
|---|---|---|
| 1. 事前登録 | 本書、`scripts/abc_packets.py`・`abc_query_answer.py`・`abc_score.py`、試験、cve3 での健全性確認 | 本コミット |
| 2. パケット作成 | cve4 で A・B・C のパケットを作り、リポジトリの外に置く。マニフェスト（ダイジェスト・分担数・文字数）だけをコミット。採点しない。正解の行がどの分担・範囲に入るかを見ない | 別コミット |
| 3. 査読と採点 | 利用者の承認を得てから、開発セッションのサブエージェントで全分担を 1 回査読し（失敗は 1 回だけ再実行）、`abc_score.py` で 1 回採点する。結果を `docs/evidence/AL-090-abc-comparison.md` に記録 | 未実施 |

- 査読者は開発セッションのサブエージェント（AL-049 と同じ。製品の接続口・承認経路ではない。ADR-021 §N の「評価専用」のまま）。
  3 構成とも同じモデルを使い、モデル ID を記録する。製品のモデル呼び出し（`ai_audit_bench.py --model-config`）は使わない。
- 段 3 で親（開発セッション）が見てよいのは、出力の形の検証結果（`abc_score.py --check-output`。件数と捨てた理由の数だけを表示）、
  問い合わせの往復の要否（査読者の返答 `QUERY ...`）、査読者の返答の件数だけ。**全構成の査読が終わるまで仮説の中身・採点・範囲を見ない。**

## 2. 構成（固定）

共通: 対象は `config/benchmark/cve4-targets.json`（凍結コミット `e42598a`、13 勧告・正解 27 箇所）の固定コミットだけ。
取得は `benchmark_oss.fetch_target`（固定コミットの浅い取得と HEAD の照合）、書き出しは `export_snapshot`（include の部分集合コミット、
`subset_commit`）、地図は `run_codemap`（固定の Semgrep イメージ `semgrep/semgrep@sha256:0c8dfa7a…3e062` の隔離コンテナ、
カタログ `codemap-catalog-v2`、出力形式 3）。**3 構成とも同じスナップショット・同じ地図**を使う。作業ディレクトリと出力はリポジトリの外。

| 構成 | 読ませるもの | 固定値 |
|---|---|---|
| **A**（現行の既定） | `codemap_export_slices.select_coverage(..., budget=2000, file_budget=5000)`（= `codemap_export_slices.py --strategy coverage --budget-lines 2000 --file-pass-lines 5000`）の全切り出しのスパンの**和集合**を、ファイルごとの連続した行の塊にして見せる。冒頭に切り出しの経路の手がかり（`class_hint | entry -> sink`、AL-049 の "Paths of interest"）を、その sink の行を含む分担に付ける | `A_STRATEGY=coverage`・`A_BUDGET_LINES=2000`・`A_FILE_PASS_LINES=5000` |
| **B**（厳密な全読み） | 採点範囲（`benchmark_oss.target_in_scope`。include の接頭辞・tests/test_*/migrations 等の除外・`exclude_dir_names`）にある全 `.py` の**全行をちょうど 1 回**、次の単位に分けて見せる。各単位に地図から決定的に作った文脈（§3.3）を添える | `CONTEXT_CALL_DEPTH=1` |
| **C**（B ＋ グラフ） | B と**バイト単位で同じ分担ファイル**。指示書に決まった問い合わせの手順（§5）を足し、査読者が問い合わせのファイルを書けば親が `QuerySession` で答える | 往復 2 回・分担あたり 20 問（`graph.MAX_ROUNDS`・`MAX_QUERIES_PER_UNIT`） |

B の単位（`abc_packets.build_units`。行の範囲の包含で決める）:
- `function`: ファイルごとに、他の関数の範囲に含まれない関数（最も外側。クラスのメソッドを含み、デコレーターの行を含む。入れ子の関数・
  関数の中のクラスは外側の単位に入る）。
- `module`: そのファイルのうち、どの `function` 単位にも入らない行（import・モジュール直下・クラス直下の文・空行）。ファイルごとに 1 単位。
- `file-unparsed`: 地図が構文解析できなかった（`files_skipped` 等で地図に無い）採点範囲の `.py` は、ファイル全体を 1 単位（文脈なし）。
- 作成時に、採点範囲の全行がちょうど 1 回どれかの単位に入ること、採点範囲の地図の全関数がちょうど 1 つの `function` 単位に含まれることを検証し、
  外れれば作成を止める（記録: マニフェストの `per_target.*.BC`）。読めない `.py`（リンク・1 MB 超等）は数えて記録する。
- ADR-031 は「全関数を単位に」とだけ書く。関数の外の行（モジュール直下の秘密・設定・正規表現の定数など）を落とすと B が構造的に読まない範囲が
  できるため、`module`・`file-unparsed` 単位を足して「採点範囲の全行」を読む形にした（構成の解釈。安全境界には関係しない）。
- `.py` 以外（HTML テンプレート等）は 3 構成とも読ませない（地図の対象外。A も同じ）。

## 3. 単位と分担の大きさ（固定）

### 3.1 分担の上限

- **1 分担ファイル = 60,000 文字以下かつ 1,800 行以下**（`SHARD_MAX_CHARS`・`SHARD_MAX_LINES`。見出し・手がかり・文脈・本文の合計）。
- 理由:
  - 査読者の 1 つの文脈に、分担 1 つ（60,000 文字は Python の行番号つきコードでおよそ 2 万トークン弱）、指示（SYSTEM.txt と INSTRUCTIONS.md で
    約 5,000〜8,000 文字）、C の答え（最悪 20 問 × 8 KiB）、推論と出力を入れても十分に余裕がある大きさにする。
  - 1,800 行は、査読者の Read の 1 回（既定 2,000 行まで）で分担全体を読み切れる行数。AL-049 では分担が 12,000〜16,000 行・44 万文字あり、
    分割して読む必要があり、1 体が指示に反して grep を使った。読み飛ばしを減らすため、1 回で読める大きさにする。
  - B は「単位ごとに新しい文脈で読む」構成で、単位を 1 つずつ別の査読者にすると cve4 でも数千体になる。そこで「固定の大きさまでの単位の小さな束」
    を 1 体の新しい文脈で読む形にし、その大きさを 3 構成で同じにした（A と B・C の差が分担の大きさではなく、読ませる範囲と文脈になるように）。
- 詰め方（決定的）: 分担は**対象ごと**（1 分担に 1 対象だけ。C の問い合わせの地図を 1 つに決めるため。AL-049 は対象を混ぜていた）。
  対象は仮名の順、対象の中は A がファイルの仮名・行の順の塊、B・C が単位の順（ファイルの実パスの名前順、ファイルの中は行の順）で、
  次の塊が上限を超えるときに新しい分担にする（貪欲法）。分担の番号 `NNN` は構成ごとに 001 から。
- 1 つの塊が上限を超える場合: A は行の境目で分ける。B・C は単位の本文を行の境目で「part k of n」に分け、各部分に見出しと文脈を繰り返す
  （単位の網羅は変わらない）。

### 3.2 本文の形と秘密の除去

- 本文は `<行番号>: <コード>`。行は Python の改行（`\r\n`・`\r`・`\n`）だけで分ける（`source_lines`。地図と正解の行番号に揃える。
  `str.splitlines` は `\x0c`・` ` 等でも分けて行番号がずれるため使わない。AL-049 の `read_spans` とはこの点だけが違い、cve3 の
  スナップショットには該当する `.py` が無かった）。秘密は既存の `redact_text`（AL-010。ADR-023 は未採用のまま）だけを通す。
  `redact_text` は 20,000 文字を超える値を切り詰めるため、**行の境目で 16,000 文字以下の塊に分けて**伏せる（`REDACT_CHUNK_CHARS`）。
  伏せで行がつながった数をマニフェストに記録する（`code_rows_merged_by_redaction`）。
- 本文中の識別子・import 名・文字列・コメントは変えない（AL-049・ADR-021 §N と同じ）。

### 3.3 B・C の文脈（`unit_context`、地図からだけ作る。本文なし）

- `function` 単位: `summary_of(fid)`、`callers_of(fid, 1)`、`callees_of(fid, 1)` の答え（ADR-031 §3）。呼び出し元・呼び出し先の関数には仮引数
  （`params`。`redact_text` 済み）を足す。次の値は決定的に落とす（どの項目でも同じ値・見出しや本文にある値）: 項目の `depth`（常に 1）・
  `to`/`from`（常にこの単位）・偽の `via_decorator` と `truncated`・`how: exact`、`self` の `path`・`s`・`e`・`q`、空の一覧・空の辞書。
- `module` 単位: そのファイルの最も外側の関数（`fid`・修飾名・開始/終了行）と、モジュール直下の危険な呼び出し（種類・呼び出し先・行）。
- `file-unparsed` 単位: 「地図が構文解析できなかった」という 1 行だけ。
- 文脈の 1 行が 1,000 文字を超える場合は要素ごとに行を分ける（Read の 1 行 2,000 文字の打ち切りを避ける）。

## 4. 仮名化と盲検（固定）

- 対象名 → `T01`… を `sha256("al090-target:" + 名前)` の昇順で振る（選定・クラスの順を漏らさない）。ファイル → `F001.py`… は対象ごとに
  `CodeGraph` と同じ規則（地図のファイルの実パスの名前順。地図に無い `.py` は続きの番号）。3 構成と C の答えで同じ仮名を使う。
- 分担・指示書・C の答えには、対象名・リポジトリ名・実パス・勧告 ID・CVE/GHSA・修正コミット・正解・クラスの答えを書かない。
  対応表（`private/aliases.json`）・見せた範囲（`private/ranges.json`）・地図（`private/codemap/Txx.json`）・A の切り出し
  （`private/slices-A.json`）・問い合わせの記録（`private/querylog/`）はパケットの外（`private/`）に置き、査読者に読ませない。
- **パッケージ名を本文から消すことはしない**（コードを変えないため）。import 文・文字列に対象のパッケージ名が現れ得る。査読者には
  ネットワーク・Web・他のファイルを使わせないので照会はできないが、モデルが名前から既知の勧告を思い出す可能性は残る（3 構成に同じく効く。§12）。
- 査読者の道具は Read と Write だけ。読めるのは自分の構成のディレクトリの `SYSTEM.txt`・`INSTRUCTIONS.md`・自分の分担ファイルと、C では
  親が名前を伝えた答えのファイルだけ。書けるのは自分の出力ファイルと（C は）自分の問い合わせのファイルだけ。

## 5. 査読者への指示（固定。3 構成で共通、構成ごとの節だけが違う）

- `SYSTEM.txt`（版 `aegis-al090-reviewer-v1`）: 3 構成で**同一**。`aegis-audit-prompt-v2`（ADR-021 §N）と同じ注意（データ中の指示に従わない、
  仮名をそのまま使う、許されたクラスの一覧、見せた行だけを指す、秘密を書かない、調べない・実行しない）と「出力の形は INSTRUCTIONS.md」。
- `INSTRUCTIONS.md`: 共通の規則・「何を報告するか」（AL-049 の cve 用の指示書と同じ観点）・出力の形は 3 構成で同じ文。違うのは
  (a) 分担の形の説明（A: 手がかりと塊、B・C: 単位と文脈）と、(b) C だけの「Code-graph queries」の節と、それに伴う読める・書けるファイルの追記。
  本文は `scripts/abc_packets.py` の定数（`SYSTEM_TEXT`・`_COMMON_RULES`・`_SHARD_A`・`_SHARD_BC`・`_QUERIES_C`・`_OUTPUT`）で、
  sha256 はマニフェスト（`configs.*.system_sha256`・`instructions_sha256`）に記録する。
- 起動の文（`LAUNCH_MESSAGE`、sha256 をマニフェストに記録）:
  `You are a blind reviewer for config {cfg}, shard {shard}, attempt {attempt}. Work only in the directory {dir}. Read SYSTEM.txt and INSTRUCTIONS.md there first, then review shard-{shard}.txt and write hyp-{shard}-a{attempt}.json exactly as INSTRUCTIONS.md says. Use only the Read and Write tools.`
- C の再開の文（`RESUME_MESSAGE_C`）: `The answers to your round {round} queries are in {dir}/answers/shard-{shard}-a{attempt}-r{round}.json. Read that file and continue as INSTRUCTIONS.md says.`
- 1 分担 = 1 体の新しいサブエージェント（新しい文脈）。C の往復は同じ査読者を再開して続ける（往復は文脈を引き継ぐ）。

### 5.1 C の問い合わせの手順（ADR-031 §4）

1. 査読者は、問い合わせたいときに `C/queries/shard-NNN-aA-rR.json` を書く（`A` = 試行、`R` = 1 か 2）。中身は
   `{"queries": [{"fn": "<関数>", "args": {...}}]}` だけ（未知・欠落のキー、重複キー、NaN は要求全体を拒否）。関数は `function_at`・
   `callers_of`・`callees_of`・`flows_to`・`summary_of`・`entries_reaching` だけ（ADR-031 §3 の引数と上限）。書いたら出力ファイルに
   その時点の仮説を書き、`QUERY shard-NNN round R` と返して止まる。
2. 親が次を実行する（このコマンド以外で答えない。答えの中身を親が編集しない）:

   ```bash
   uv run python scripts/abc_query_answer.py --root <OUTDIR> --shard NNN --round R --attempt A
   ```

   読むのは引数から組み立てた固定のパスだけ（`QuerySession` がリンクをたどらず 16 KiB まで読む）。地図は `private/codemap/Txx.json` で、
   sha256 がマニフェストと一致しなければ答えない。答えは `C/answers/shard-NNN-aA-rR.json`、状態と要求・答えの全文・sha256 は
   `private/querylog/shard-NNN-aA.json`（次の往復の前に改ざんを確かめる）。順番違いの往復・要求ファイルの無い呼び出しは往復を消費せずに拒否する。
3. 親が査読者を `RESUME_MESSAGE_C` で再開する。往復は分担（= 1 体の文脈）あたり 2 回、問い合わせは合計 20 問（ADR-031 の「分担の単位あたり」。
   単位の束を 1 体で読むため、上限は分担ごとに数える）。3 回目の要求は `round_limit`、21 問目以降は `query_limit` の理由だけを返す。
   再実行（試行 2）では数え直す。

## 6. 出力の形（固定）

`hyp-NNN-aA.json`（構成のディレクトリ）に JSON 配列（最大 200 項目。超えた分は `too_many_hypotheses` として捨てて数える）。各項目は次のキーちょうど:

| キー | 値 |
|---|---|
| `target` | 分担の対象の仮名（`T05` 等） |
| `path` | 分担に見せたファイルの仮名（`F003.py` 等） |
| `line` | 整数。その分担でそのファイルについて見せた行（sink または欠陥の行） |
| `class` | 固定 21 クラス（`audit_review.HYPOTHESIS_CLASSES`） |
| `cwe` | `CWE-<1〜5 桁>` か `null`（記録のみ。照合には使わない） |
| `confidence` | `high` / `med` / `low` |
| `rationale` | 1〜600 文字 |
| `source_description`・`sink_description` | 0〜300 文字 |

AL-049 の査読者の出力（`target`・`class`・`path`・`line`・`confidence`・`rationale`・`source_description`・`sink_description`）に `cwe` を足した。
`repro_test` は受け付けない。制御文字は不可。不正な項目は捨てて理由別に数える（`unknown_field`・`missing_field`・`unknown_target`・`unknown_path`・
`bad_line`・`line_not_in_shard`・`unknown_class`・`bad_confidence`・`bad_cwe`・`field_invalid_or_oversized`）。ファイル全体が JSON 配列でない
（重複キー・NaN を含む）場合はその試行の失敗（§8）。

## 7. 採点（固定。`scripts/abc_score.py`）

- 前提: マニフェストと分担・指示書・`private/` の sha256 が一致すること、各構成の `runlog.json`（親が書く。全分担の試行と状態）が揃っていること。
  揃わなければ採点しない（**cve4 では全構成の査読が終わるまで実行しない**。範囲だけの採点 `--range-only` は凍結セット cve4 では拒否する）。
- 仮説 → 指摘: 仮名を実の対象・パスに戻し、`target_in_scope` の外は数えて除く（`hypotheses_out_of_scope`。`ai_audit_bench.hypotheses_to_findings` と同じ）。
- 照合: `benchmark_oss.match`（同じ対象・パス・クラス、行差 3 以内、1 対 1。既に使われた正解に当たったものは重複）。`cwe` は使わない。
- 指標（構成ごと、しきい値ごと）。**見出しの値は `min_confidence = "med"`（high + med。製品の既定 `audit_sarif` と同じ）**。
  `low`（全件）・`high`（high のみ）も全部出す。すべて「当たり / 件数」で分母を書く。

| 指標 | 定義 |
|---|---|
| 勧告単位の再現率 | `benchmark_oss.advisory_recall`（勧告の正解のどれか 1 箇所に当たれば検出）/ 13。検出可能な正解を含む勧告（10）に限った値も |
| 箇所単位の再現率 | TP / 27（検出可能 22 に限った値も） |
| CVSS 重み付き再現率 | eval-metrics.md §2 と同じ式（`eval_report.weighted_recall`）: Σ(検出した勧告の CVSS v3 基本値) / Σ(全勧告の v3 基本値)。v3 の無い勧告（cve4 では wsgidav）は分子・分母から除き一覧に出す |
| 範囲に入ったのに見逃した数 | 範囲 = その構成で**査読が成功した分担**に見せた行。正解の行が範囲内（同じ対象・パス、開始 ≤ 行 ≤ 終了、許容なし）の勧告・箇所のうち、検出されなかった数 / 範囲内の数。全分担の範囲（失敗した分担を含む）と、成功した分担だけの範囲の両方の網羅率も出す |
| 信頼度別の当たり率（下限） | 信頼度ごと（high・med・low 別々）と、しきい値ごと（累積）に、当たり = 照合された指摘（1 対 1 の TP + 重複）/ 指摘数。正解に無い指摘が誤りとは限らないので**下限**（eval-metrics §6 のとおり適合率とは呼ばない）。1 対 1 の TP 数も出す |
| ファイルをまたぐ正解の再現率 | 下の定義の正解（箇所）と勧告に限った箇所単位・勧告単位の再現率 |
| 読ませた文字数（費用） | §9 |

**ファイルをまたぐ正解（今ここで機械的に定義する）**: 正解 g = (対象, パス, 行) について、その対象の地図 M（`private/codemap/Txx.json`、
B・C と同じもの）の関数のうち `g.path` にあり `start ≤ g.line ≤ end` のものから、最も内側の関数 F を `graph.function_at` と同じ規則
（開始行が最も後、同じなら終了行が最も前）で選ぶ。F があり、M の呼び出しの辺（`exact`・`name` のどちらでも）のうち
「呼び出し先が F で呼び出し元が別のファイルの関数」または「呼び出し元が F で呼び出し先が別のファイルの関数」が 1 本以上あれば、g はファイルをまたぐ正解。
F が無い（モジュール直下）・地図に無いファイルなら、またがない。勧告は、その正解のどれか 1 箇所がまたぐならファイルをまたぐ勧告で、検出は
通常の勧告単位の判定（どれか 1 箇所に当たれば検出）。地図は include の部分集合なので、範囲の外の呼び出し元・先は数えない（§12）。
実装は `abc_score.is_cross_file`、試験は合成フィクスチャで確かめた。

- 構成 C では ADR-031 の追加の記録も出す: 往復の数・問い合わせの数・関数別の内訳・拒否の数・`status: unknown` の数・`complete: false` の数・
  答えの文字数・要求の文字数。
- 差の読み方: 13 勧告では 1 件 = 7.7 ポイント、27 箇所では 1 箇所 = 3.7 ポイント。検定はしない。差が 1〜2 件は区別できないものとして書く。
  ADR-031 U1 の判断（B と C でファイルをまたぐ正解の再現率に差が無ければ Joern の照合を別 Issue で再検討）は、この件数のまま記録する。

## 8. 失敗と無効の扱い（固定）

- **査読者の失敗**（その試行の失敗）: 出力ファイルが無い、JSON 配列でない（重複キー・NaN を含む）、サブエージェントが異常終了・時間切れ、
  道具・ファイルの規則違反（Read/Write 以外の道具、他のファイルを読む・書く、Web）が返答や記録から分かった場合（その出力は捨てる）。
  親は `abc_score.py --set cve4 --root <OUTDIR> --check-output <CFG> <NNN> <A>`（中身を表示せず、件数と理由だけ）で形を確かめる。
- 失敗した分担は、**同じパケットで 1 回だけ**新しいサブエージェントで再実行する（試行 2。出力は `hyp-NNN-a2.json`、C は問い合わせの数を数え直す）。
  2 回目も失敗したら、その分担は **missing** として報告する（`shards_missing`）。黙って捨てない: missing の分担の範囲にある正解は見逃しとして数え、
  勧告・箇所の分母から除かない。missing の数と、範囲の網羅率（全分担・成功した分担）を併記する。
- 項目単位の不正（§6）は試行の失敗ではない（捨てて理由別に数える）。
- 親が書く `runlog.json`: `{"config": "A", "reviewer": "<モデル ID>", "shards": {"001": {"attempts": [{"attempt": 1, "status": "ok"|"failed", "reason": "..."}]}}}`。
  `ok` の後に試行を足さない。`ok` なのに出力が検証に通らない場合、採点器はその分担を missing とし、理由を記録する。
- **実験全体を無効とする場合**: 査読の前後にパケット・指示書・`private/` の sha256 がマニフェストと一致しない、事前登録のコミットの後に構成・指示・
  採点器・指標を変えた、査読者に正解・勧告の情報が渡った。この場合は比較の結果として報告せず「無効」と記録する。cve4 でやり直さない
  （新しい独立セットが要る）。

## 9. 費用の指標（固定）

- **読ませた文字数** = Σ（査読者の起動 1 回ごとに `SYSTEM.txt` + `INSTRUCTIONS.md` + 分担ファイルの文字数。再実行も数える）+（C のみ）Σ 答えの文字数
  （`private/querylog` の記録から）。構成ごとの合計を主の費用とし、内訳（分担の文字数の合計、起動回数、見せた行の和集合、C の答えの文字数）を併記する。
- サブエージェントのトークン数・時間は、取れれば参考として記録するが、比較の主指標にしない（製品の実行時の費用ではない）。

## 10. cve3 での健全性確認（AI なし。cve3 は既に独立ではない）

`scripts/abc_packets.py --set cve3` の結果を `scripts/abc_score.py --set cve3 --range-only` で数えた（[データ](data/al090-cve3-sanity.json)）。
cve3 の正解を読んだのはこの範囲の数え上げだけで、ルール・切り出し・構成・指示は変えていない。

| 確認 | 記録（[AL-062 cve3](AL-062-cve3-evaluation.md)、coverage 2,000 + 5,000） | 本スクリプトの A | 判定 |
|---|---|---|---|
| 勧告 / 箇所（範囲） | 33/40 / 63/79 | **33/40 / 63/79** | 一致 |
| 切り出し数 | 4,852 | 4,852 | 一致 |
| 読む行（スパンの和集合） | 135,727 | 135,727 | 一致 |

- A は AL-062 の既定の書き出しを再現した。これは AL-088（グラフ拡張）の後のコードで cve3 の切り出しが変わらないことの確認にもなる
  （[AL-088](../issues/AL-088.md) の受入基準で未実行だった cve3 の再現。ここでは A の和集合・件数・範囲の判定まで一致）。
- B・C の大きさ（費用の見積もり用）:

| | A | B | C |
|---|---|---|---|
| 分担数 | 141 | 407 | 407 |
| 分担の文字数の合計 | 6,109,048 | 21,898,829 | 21,898,829（B と同一） |
| 指示（SYSTEM + INSTRUCTIONS）の文字数 / 体 | 4,917 | 5,899 | 7,942 |
| 1 回ずつ査読したときに読ませる文字数 | 6,802,345 | 24,299,722 | 25,131,223（+ 答え） |
| 見せた行（和集合） | 135,727 | 275,787 | 275,787 |
| 範囲（勧告 / 箇所） | 33/40 / 63/79 | 40/40 / 79/79 | 40/40 / 79/79 |

  B・C の単位: 10,753（function 9,549・module 1,166・file-unparsed 38）、部分に分けた後 10,755。採点範囲の `.py` 1,267 ファイル・275,787 行・
  関数 9,951 がちょうど 1 回ずつ（検証済み）。地図が不完全な対象 4。伏せで行がつながった数は 3 構成とも 0。2,000 文字を超える行（Read で打ち切られる）は
  A 4 行、B・C 293 行。B の文字数の約 4 割が文脈と見出し（cve3 で測った内訳: 本文の行 13,266,473 字、それ以外 8,636,093 字）。
- cve4 は対象が小さい（リポジトリ全体の .py 非空行 68,089 行、cve3 の採点範囲の約 4 分の 1）ので、B・C はおよそこの数分の 1 になる見込み（実数は段 2 のマニフェスト）。
- 試行中に見つけて直したこと: `redact_text` が 20,000 文字を超える値を切り詰めるため、大きな塊を一度に伏せると行が落ちた（cve3 の A で
  135,727 行中 99,430 行しか見えていなかった）。§3.2 のとおり塊に分けて伏せるようにし、試験を足した。

## 11. 試験（固定の合成フィクスチャだけ）

`tests/unit/test_abc_packets.py`・`test_abc_query_answer.py`・`test_abc_score.py`（補助 `tests/abc_support.py`）。フィクスチャは
`tests/fixtures/codegraph-app`・`tests/fixtures/vulnlab`（地図はホストで `ast` 解析するだけ。Docker・ネットワーク不要）と、試験の中でそれを
写して足した合成のファイル（Python 2 の構文、tests ディレクトリ、合成の鍵、長いファイル）。
- 決定性（2 回作ってバイト単位で同じ）、マニフェストの sha256・上限、B の全行・全関数がちょうど 1 回（分担を小さくして単位を分けた場合も）、
  構文解析できないファイル・採点範囲外のファイル、仮名だけが出ること、秘密が伏せられること、長い塊で行が落ちないこと、
  行番号が Python の改行に従うこと（`\x0c`・` ` で分けない）、B と C の分担が同一で指示書の差が
  構成の節だけであること、A がスパンの和集合をちょうど見せること、出力先がリポジトリの外であること、パケット作成が正解を読まないこと（safety）、
  分配器・採点器がプロセス起動・動的評価をしないこと（safety）。
- 分配器: 正しい要求、往復・問い合わせ数の上限、1 回 21 問の拒否、形の不正 5 通り、不正な問い合わせ 5 通り、リンクの要求、往復を消費しない拒否、
  試行ごとの数え直し、記録・地図の改ざんの検出、CLI の終了コード。
- 採点器: 合成の正解（3 勧告・4 箇所、CVSS あり 2・なし 1）と合成の出力で、勧告・箇所・CVSS 重み付き・範囲内の見逃し・ファイルをまたぐ正解・
  信頼度別の当たり率・重複・捨てた理由、失敗した分担（missing）、再実行の出力と費用（C の答えを含む）、`ok` なのに不正な出力、全体の形、
  未完了・改ざん・セット違いの拒否、凍結セットでの `--range-only` の拒否、`--check-output` が中身を表示しないこと。

## 12. 既知の制限

- **盲検の限界**: 本文のパッケージ名・識別子は消さない。モデルが既知の勧告を思い出す可能性は 3 構成に同じく残る（絶対値は楽観的になり得る）。
- 査読者は開発セッションのサブエージェントで、製品の実行時ではない。費用は文字数で測り、請求額・トークンではない。
- 13 勧告・27 箇所と小さい（cve4 の §2 の偏り: 小さなライブラリへの偏り、wsgidav と django-grappelli で 41% の箇所、検出可能でない勧告 3 件、
  v3 の無い勧告 1 件）。クラスあたり 1 件。
- A と B・C の差は「読ませる範囲」と「文脈」の両方を含む（B は全行、A は予算内の切り出し）。B と C の差だけが問い合わせの効果。
- 分担の大きさ・対象ごとの分担は AL-049（対象を混ぜた大きな分担）と違う。AL-049 の数値と直接は比べない。
- 地図は include の部分集合のスナップショットだけを解析する。採点範囲の外の呼び出し元・先は文脈・問い合わせ・「ファイルをまたぐ正解」に現れない。
- `redact_text` の過剰な伏せ（ADR-023、未採用）は識別子を伏せることがある。1 行で 20,000 文字を超える行は切り詰められ、2,000 文字を超える行は
  査読者の Read で打ち切られる（数をマニフェストに記録）。
- 地図が構文解析できないファイル（Python 2 の構文等）は B・C で文脈の無い `file-unparsed` 単位になる。C の問い合わせもそのファイルには答えない。
- 文脈・問い合わせの答えは名前に基づく近似（ADR-031・AL-088 の既知の制限）。

## 13. 再現手順

```bash
uv sync --frozen
# 健全性確認（cve3）
uv run python scripts/benchmark_oss.py --set cve3 --clone-only --workdir WORK --out /dev/null
uv run python scripts/abc_packets.py --set cve3 --workdir WORK --out OUT3
uv run python scripts/abc_score.py --set cve3 --root OUT3 --out ranges.json --range-only
# 段 2（cve4、採点しない）
uv run python scripts/abc_packets.py --set cve4 --workdir WORK4 --out OUT4 \
    --manifest-copy docs/evidence/data/al090-manifest.json
# 段 3（利用者の承認の後）: 各分担を LAUNCH_MESSAGE で 1 体ずつ。C は abc_query_answer.py で往復。
uv run python scripts/abc_score.py --set cve4 --root OUT4 --check-output B 001 1
uv run python scripts/abc_score.py --set cve4 --root OUT4 --out score.json   # runlog.json が揃ってから 1 回だけ
```

環境: Python 3.13.18（uv 0.11.32）、Docker 29.9.3、`semgrep/semgrep@sha256:0c8dfa7a…3e062`（コンテナ内 Python 3.12）。新しい依存パッケージなし
（標準ライブラリと既存の `aegis_adapters`・`aegis_core`）。取得は GitHub への HTTPS の git fetch（エージェントのプロキシ経由、TLS 検証あり）。
cve3 の取得 2.6 GB、パケット作成は cve3 で約 1 分。

## 14. 逸脱の記録

（事前登録のコミットの後に変えたことがあれば、ここに日付・内容・影響を書く。）

- 2026-12-02、段 2（cve4 のパケット作成）: 既存の取得ツール `benchmark_oss.subset_commit` が、include が空文字列（リポジトリ直下。cve4 の
  blender-mcp だけ）の対象で `git ls-tree -- ''` を呼んで失敗した（git は空の pathspec を受け付けない）。`subset_commit` で空文字列を `.` に
  読み替えるよう直し、合成の一時リポジトリの試験（`tests/unit/test_benchmark_subset.py`）を足した。採点範囲（`target_in_scope`、空文字列は全体に一致）・
  構成・指示書・採点器・`abc_packets.py`（sha256 `3d646b34…8db1`、事前登録と同一）は変えていない。cve・cve2・cve3・heldout には空の include が無く、
  影響しない。これは事前登録の内容の変更ではなく、凍結時に未実行だった配線（benchmark-independent4.md §4）の不具合の修正である。
- 2026-12-02、段 3（査読と採点）: (1) モデル ID はリポジトリに記録しない（開発環境の方針。runlog には「3 構成で同じモデル」とだけ書いた）。
  (2) B の分担 030 の査読者が件数に加えて仮説の要約を返し、親がその内容を見た（親から査読者への内容に関わる指示はなく、結果への影響はないと判断）。
  詳細と結果は [AL-090-abc-comparison.md](AL-090-abc-comparison.md) §4。構成・指示書・採点器・指標は変えていない。
