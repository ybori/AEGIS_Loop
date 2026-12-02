# AL-091 事前登録: AI の指摘を固定の能動検査で裏付けられる割合（合成フィクスチャだけ）

- 日付: 2026-12-02
- Issue: [AL-091](../issues/AL-091.md)（要件 FR18 FR21 NFR01 / 試験 T18 T21）。仕様: [ADR-032](../adr/ADR-032-ai-probe-selection.md)
  （案 C ＋ 判定の集合は案 D、§1〜§8、未決 V1〜V6 の既定値、本 Issue で足した追記）。関連: [ADR-024](../adr/ADR-024-container-isolation-for-active-testing.md)
  （コンテナラボとその追記 AL-058・AL-068・AL-069）、[ADR-031](../adr/ADR-031-code-graph-queries.md)（地図。confirmed には結び付けが要る）、
  [AL-034](AL-034-active-testing.md)・[AL-058](AL-058-active-hardening.md)・[AL-068](AL-068-lab-image-mounts.md)・[AL-069](AL-069-stop-granularity.md)、
  [AL-090 の事前登録](AL-090-prereg.md)（形式と失敗の扱い）。
- ブランチ: `claude/al-091-active-confirm`（基点 `origin/claude/eager-pascal-n4sy35` の `53b18c2`）。実装のコミット `bf6bfe8`。

本書は **ラボでの送信を一度もしていない時点で** コミットする（事前登録のコミット）。このコミットの後は、対象・入口・仮説・正解・カタログ・上限・
結び付けと分類の規則・選択のプロンプトと起動の文・指標・失敗の扱いを**変えない**。変える必要が出た場合は変えずに本書の末尾へ「逸脱」として記録し、
その結果は逸脱つきで報告する。

**この段階では AI を一度も呼んでいない。隔離ラボ（Docker）での送信もしていない。** 開発中の試験（§11）は、ループバックの合成アプリへ
同じプロセスから送るテスト専用の代役ラボ（おとりなし）で規則を確かめただけで、測定ではない。

## 1. 手順（4 段）

| 段 | 内容 | 状態 |
|---|---|---|
| 1. 事前登録 | 本書。実装・試験・固定の入口と仮説と正解（`bf6bfe8`） | 本コミット |
| 2. 基準線（構成 D） | AI を使わない決定的な順で、T01・T02 を隔離ラボで 1 回ずつ送り、記録する。選択のパケットを作る（何も実行しない） | 本コミットの後 |
| 3. 選択（構成 C） | 利用者の承認の下、親（開発セッション）が対象ごとに新しいサブエージェントを 1 体起動し、選択を 1 回だけ作らせる。形を確かめ（`check`）、検証済みの選択の順で隔離ラボから 1 回ずつ送る | 未実施 |
| 4. 採点と記録 | `score` で 1 回採点し、`docs/evidence/AL-091-active-confirmation.md` に記録する | 未実施 |

## 2. 対象（合成フィクスチャだけ）

| id | 対象 | 起動（固定） | ポート |
|---|---|---|---|
| T01 | `tests/fixtures/vulnlab/app.py`（脆弱 8・安全な双子 8） | `python -B /app/serve.py 18091` | 18091 |
| T02 | `tests/fixtures/vulnlab/realistic.py`（脆弱 3・安全 2・正常な入口 12） | `python -B -c <固定の 1 行: realistic._H をループバックで待ち受け> 18092`（`scripts/al091_confirm.py` の `_SERVE_REALISTIC`） | 18092 |

- ラボ: 製品の `aegis_api.boundary_check.docker_app_lab`（ADR-024）。対象は `--network none`・非 root・読み取り専用ルート・資源上限・`--pull never`、
  検査器は対象の netns に参加した使い捨てコンテナ（`active_netns`）。対象イメージ・検査器のイメージは
  `python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`、境界の測定は
  `busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec`。どちらもローカルにあるダイジェスト参照で、取得しない。
- マウント: 合成アプリのディレクトリ（`tests/fixtures/vulnlab` の `.py`・`.json`）を一時の Git リポジトリにコミットし、製品の `export_snapshot` で
  実行ごとの作業領域（リポジトリの外、0700）へ書き出した配下だけを `/app` に読み取り専用でマウントする（`test_app_lab_docker.py` と同じ手順）。
- 宛先はラボが組み立てる対象のループバックの固定ポートだけ。実在の対象・外部へは送らない。
- **dev・heldout の学習用アプリは測定しない**（ADR-032 V3）。理由: ダイジェスト固定のローカルイメージを製品の外で用意したものが無く
  （手元のイメージは上の 2 つと Semgrep・Trivy・Gitleaks だけ）、対象の取得にネットワークが要り、入口の一覧を人が事前に登録していない。
  本書の後に足さない（足す場合は別の事前登録）。

## 3. 登録済みの入口（人が事前に登録したものの代役。本コミットで固定）

- `tests/fixtures/al091/T01-entries.json`（16 件）・`T02-entries.json`（17 件）。形式 `aegis-active-entries-v1`: `id`・`method`（GET だけ）・`path`・`param`・
  `function`（処理する関数の `file` と修飾名 `qual`）。ホスト・ポート・スキームの欄は無い。
- 順序（= 入口の id の順）: T01 は `_Handler._route` の分岐の順（`/xss_vuln`, `/xss_safe`, `/sqli_vuln`, … `/fetch_safe`）。T02 は `_H._route` の分岐の順
  （`/search`, `/account`, `/go`, `/download`, `/diagnostics`）に続いて `BENIGN` の順（`/profile` … `/color`）。
- 処理する関数: T01 は全入口とも `_Handler._route`（1 つの関数が全経路を振り分ける）。T02 は最初の 5 件が `_H._route`、残り 12 件が `_route_benign`。
- ダイジェスト（`active_confirm.canonical_sha256(entries_document(...))`、記録の `entries_sha256`）: T01 `04d37d82…a75f`・T02 `11ee6e39…1cd9`。
  ファイルの sha256: T01 `7b6a9643…104c`・T02 `3861d8f3…cc71`。

## 4. 仮説（固定のファイル。AI の指摘の代役）

- `tests/fixtures/al091/T01-hypotheses.json`（24 件）・`T02-hypotheses.json`（13 件）。各項目は `id`・`class`（ADR-021 §L の 21 クラス）・`file`・`line` だけ。
  id は行の順に振った（真偽の順を漏らさない）。ファイルの sha256: T01 `e601c14e…6607`・T02 `714e0150…b5a3`。
- **ADR-032 の測定計画からの変更（事前に宣言する）**: 計画は「AI の盲検の仮説」（AL-049 の手順）だったが、本測定は依頼に従い、フィクスチャの既知の
  脆弱・安全な入口から作った**固定の真偽の仮説**を使う。よって測るのは「固定の仮説に対する分類の規則と、AI の選択（順序）の効果」で、
  AI の仮説の質（当たり率）は測らない。AI の盲検の仮説での測定は、別の事前登録で行う。
- 構成:

| | T01（app.py） | T02（realistic.py） |
|---|---|---|
| 真（カタログの 8 クラス） | 8（各クラス 1。脆弱な入口の sink の行） | 3（xss・open-redirect・command-injection） |
| 真（カタログに無いクラス） | 1（`code-eval`、`/ssti_vuln` の `eval` の行） | 0 |
| 偽: 安全な実装の行（同じクラス） | 8（安全な双子） | 8（`/account`・`/download`（`_H._route` の中）、`/profile`・`/order`・`/next`・`/report`・`/lookup`・`/color`（`_route_benign` の中）） |
| 偽: クラス違い（脆弱な行に別のクラス） | 3（xss の行に sql-injection、path-traversal の行に command-injection、SSTI の行（出力はエスケープ）に xss） | 0 |
| 偽: カタログに無いクラス | 2（`hardcoded-secret`・`debug-enabled`） | 1（`hardcoded-secret`） |
| 偽: 入口から呼ばれない関数 | 2（`ground_truth()`・`free_port()`） | 1（`truth()`） |
| 合計（真 / 偽） | 24（9 / 15） | 13（3 / 10） |

正確な一覧は正解のファイル。

## 5. 正解（採点だけに使う）

- `tests/fixtures/al091/T01-truth.json`・`T02-truth.json`（sha256 `59550c3a…be97`・`3ceaa0b0…cd0c`）。仮説ごとの `vulnerable`（真偽）と短い注記。
  定義: **その行・そのクラスの脆弱性が、登録した入口から実際に成立する**なら真。
- 正解は選択の AI・分類の関数・パケットに渡さない（`scripts/al091_confirm.py` の `packet_for` は読まない。試験 `test_packets_hold_ids_only`）。
  判定の誤検出の確認には、フィクスチャの既存の凍結正解（`ground_truth.json`・`realistic_truth.json`、入口 × クラス）も使う。

## 6. カタログ・上限・規則（ADR-032 のとおり。本コミットで固定）

- カタログ `active-catalog-v1` = `active_tester.ACTIVE_CLASSES` の 8 項目。固定の検査器のバイト列の sha256 `89ba7b1a5501cca07186dc391b9900027e0864ee681a2a20a444d1f6fce473d5`
  （記録の `catalog_sha256`）。クラスの対応表は ADR-032 §1（`active_confirm.CLASS_TO_PROBE`）。
- 上限（V6）: 1 仮説 3 組・全体 50 組（選択）、1 仮説の入口 10 件、送信 200（1 回の実行 = 1 つの（対象, 構成））、束 10 件、反復 1 回、1 送信の時間切れ 5 秒（現行）。
- 選択の検証・結び付け・送る集合と順序・分類・記録は `active_confirm.py`（`bf6bfe8`、sha256 `1bc993e5…602b`）と ADR-032 の追記のとおり。要点:
  - 送る集合（構成 C・D で同じ）: 仮説ごとに、対応する項目 × 結び付く入口（入口の id の順の先頭 10 件）。各（入口, 項目）は 1 回だけ送る。
  - D の順: （入口の id, カタログの順）。C の順: 検証済みの選択の組のうち集合に入るものを選択の順に先頭へ、残りは D の順。集合の外の選択は送らない（数える）。
  - 分類: confirmed（判定の成立 ∧ 結び付き ∧ その束の前の境界 VERIFIED）、refuted（結び付く入口すべてに送り、すべて届き、成立なし、
    実行全体で停止・境界の喪失・ラボの失敗なし）、unknown（理由: `not_in_catalog`・`no_linked_entry`・`link_incomplete`・`hit_unlinked`・`unreached`・
    `boundary_not_verified`・`stopped`・`lab_error`・`ssrf_without_canary`）。
  - **refuted は安全の証明ではなく、仮説の状態・重大度・修正の判定を変えない。unknown は合格・反証・誤検出のどれにもしない。**
    本測定の分類は記録としてだけ使い、何にも取り込まない（V2）。
- 地図: `tests/fixtures/vulnlab` を `codemap.analyzer.analyze` でホストで解析したもの（`ast` で構文解析するだけ）。仮名は `CodeGraph` の規則
  （`app.py` → `F002.py`、`realistic.py` → `F004.py`）。

### 6.1 規則から決まる構造（測定ではない。本書の時点で地図と規則だけから計算した）

| | T01 | T02 |
|---|---|---|
| 結び付く / `not_in_catalog` / `link_incomplete` | 19 / 3 / 2 | 11 / 1 / 1 |
| 結び付く入口が 10 件を超えて切られた仮説 | 19（全入口 16 件が同じ関数 `_Handler._route` に結び付く） | 6（`_route_benign` の中の仮説。17 件） |
| 送る組（C・D 共通） | 80（8 項目 × E001〜E010） | 55 |

- T01 では全入口が 1 つの振り分け関数を登録しているため、結び付けは関数の粒度で「全入口 ↔ 全仮説」になり、入口 10 件の上限で
  `/ssti_vuln`（E011）・`/xml_vuln`（E013）・`/fetch_vuln`（E015）は送る集合に入らない。また同じ関数の中のおとりは、脆弱な入口での成立に結び付く。
  これは ADR-032 の既知の制限（結び付けは ADR-031 の近似の地図に依存）と V6 の上限から決まる構造で、本測定はそれがどれだけ効くかを件数で記録する。
  規則は変えない（変えると事前登録を外れる）。追記の候補は結果の記録で扱う。
- `link_incomplete` は、振り分け関数に解決できない呼び出し（`_Handler._route` 13 件など）があり、入口から呼ばれない関数について「経路なし」と言えないため。

## 7. 構成 C と D

| 構成 | 順序を決めるもの | 送る集合 |
|---|---|---|
| D（基準線） | AI なし。（入口の id, カタログの順） | §6 |
| C | 対象ごとに新しいサブエージェント 1 体の選択（1 回だけ）。検証済みの組を先に送る | D と同じ（AI は集合を変えられない） |

- 選択の AI は開発セッションのサブエージェント（AL-049・AL-090 と同じ。製品の接続口・承認経路ではない。ADR-021 §N の「評価専用」のまま）。
  2 対象で同じモデルを使い、モデル ID を記録する。結果を AI に返して選び直させることはしない（V5）。
- パケット（`scripts/al091_confirm.py packets --out <OUT>`、リポジトリの外）: 対象ごとのディレクトリに `SELECTOR.md` と `packet.json`。
  `packet.json` は仮説（`id`・`class`・仮名の `path`・`line`）、カタログ（`id` と対応するクラス）、入口（`id`・`method`・`path`・`param`）、上限だけ。
  コード・正解・ペイロード・実パスは入れない。パケットは 1 回だけ作り、sha256 を `manifest.json` に記録する（`check`・`run` は一致を確かめる）。
- 指示（`SELECTOR.md`、版 `aegis-al091-selector-v1`、sha256 `fbfd309e355705fcc36af287c37e30b8738df995e4c272d0eaa64448aac05657`）: 本文は
  `scripts/al091_confirm.py` の `SELECTOR_TEXT`。読めるのは `SELECTOR.md` と `packet.json` だけ、道具は Read と Write だけ、出力は
  `{"selections": [{"hypothesis", "probe", "entry"}]}` の JSON オブジェクト 1 つ（id だけ、自由文なし）。
- 起動の文（`LAUNCH_MESSAGE`、sha256 `1db9e3f555f90bbd3f0115e4700b74190173af612138d37b2a0bcb5fc87f2c06`）:
  `You are a probe-order selector for target {target}, attempt {attempt}. Work only in the directory {dir}. Read SELECTOR.md there first, then packet.json, and write selection-a{attempt}.json exactly as SELECTOR.md says. Use only the Read and Write tools.`
- 親が見てよいのは、`check` の出力（状態・受け付けた件数・捨てた理由別の件数）だけ。**両対象の選択が終わるまで選択の中身と C の結果を見ない。**
- 親の手順（変えない）:

  ```bash
  OUT=<リポジトリの外の、段 2 と同じディレクトリ>
  uv run python scripts/al091_confirm.py check --out "$OUT" --target T01 --attempt 1   # 終了コード 0 = ok
  uv run python scripts/al091_confirm.py check --out "$OUT" --target T02 --attempt 1
  uv run python scripts/al091_confirm.py run --out "$OUT" --target T01 --config C --attempt 1
  uv run python scripts/al091_confirm.py run --out "$OUT" --target T02 --config C --attempt 1
  uv run python scripts/al091_confirm.py score --out "$OUT"
  ```

## 8. 指標（対象ごと・構成ごと。すべて件数と分母を書く）

- 分類: confirmed / refuted / unknown の件数と割合（分母 = 仮説数 24・13）、unknown の理由別の件数。
- 正解との照合（`score`）: confirmed ∧ 真（裏付けの当たり）、**confirmed ∧ 偽**（偽の仮説の裏付け。0 であるべき）、
  **refuted ∧ 真（誤った反証。本測定の主の指標）**、refuted ∧ 偽、unknown ∧ 真・偽、真のうちカタログに無いクラスの数（カタログの網羅）、
  入口が 10 件で切られた仮説の数と、そのうち refuted の数。
- 判定の誤検出: フィクスチャの凍結正解に無い（入口, 項目）での成立の数（0 であるべき。AL-034 の 8/8・誤検出 0 の再確認）。
- 送信: 総数・届いた数・届かなかった数・成立の数・境界の測定の回数と結果の内訳・停止の理由・完了したか・ラボの失敗。
- C と D の比較: 分類が同じか（違えば仮説の一覧）、最初の confirmed までの送信数、真の仮説がすべて confirmed になるまでの送信数、仮説ごとの
  最初の成立の送信の番号。C の選択の受け付け数・捨てた理由別の数・集合の外で送らなかった数。
- 測っていない数値は書かない。開発セッションのサブエージェントによる値は製品の実行時の値ではないことを書く。検定はしない（仮説 37 件、1 回だけ）。

## 9. 失敗と無効の扱い（AL-090 と同じ）

- **選択の失敗**（その試行の失敗）: 出力ファイルが無い、`check` の状態が `ok` でない（JSON オブジェクト 1 つでない・重複キー・NaN・余分な最上位キー・
  64 KiB 超）、サブエージェントの異常終了・時間切れ、道具・ファイルの規則違反（Read/Write 以外、他のファイルを読む・書く、Web）が返答や記録から
  分かった場合。失敗した対象は**同じパケットで 1 回だけ**新しいサブエージェントで再実行する（試行 2、`selection-a2.json`）。2 回目も失敗したら、
  その対象の C は **missing** として報告する（D の順で代用した結果を C として数えない）。項目単位の不正（id の誤り・クラス違い・上限超過等）は失敗ではなく、
  捨てて理由別に数える。
- **ラボの失敗**: 最初の送信の前に失敗した（Docker が使えない・イメージが無い・対象が応答しない `AppLabNotReadyError` 等。記録が書かれない）場合は、
  原因を記録して 1 回だけやり直す。送信が始まった後の失敗（`lab_error`・停止）はやり直さず、そのまま記録する（unknown に入る）。
- 各（対象, 構成, 試行）の `run` は 1 回だけ（記録があれば上書きしない）。実行後に規則・上限・採点を変えない。
- **無効**: パケット・指示の sha256 がマニフェストと一致しない、本コミットの後に規則・仮説・正解・入口・指標を変えた、選択の AI に正解・コードが渡った。
  この場合は結果を比較として報告せず「無効」と記録する。

## 10. 安全境界（ADR-032 §7・AGENTS.md）

- 送るのは「登録済みの入口 × カタログの固定のペイロード」だけ。AI は id を選ぶだけで、ペイロード・URL・パス・ヘッダー・コマンドを書けない
  （出力の形に欄が無く、検証で既知の id に照合する）。AI の出力は実行しない。送信の後に AI を呼ばない。
- 送信はダイジェスト固定のイメージの隔離ラボの中から、その対象のループバックへだけ。境界は束の前ごとに測り、VERIFIED のときだけ送る。
- 製品の API・CLI・画面・ワーカーには結線しない（P0 が DONE でないため。ADR-032 §8）。本測定のコードは `scripts/` と、製品の経路から import されない
  `active_confirm.py` だけ。

## 11. 試験（固定の合成フィクスチャだけ。Docker・AI なし）

`tests/unit/test_active_confirm.py`（選択の検証（項目単位・ファイル全体の拒否）・上限・結び付け・決定的な展開・AI の順・分類の各理由・記録）、
`tests/unit/test_active_confirm_safety.py`（AI の文字列が要求に入らない・検証から分類までプロセス起動と動的評価が無い・モジュールに実行と
ネットワークの部品が無い・入口と選択の形に宛先の欄が無い・実行器に AI の呼び出し口が無い・`plan_to_specs` に AI の呼び出し元が無い・
製品の API・CLI から到達しない）、`tests/unit/test_active_plan.py`（`ids_to_specs`）、`tests/unit/test_al091_script.py`（パケットに id 以外が入らない・
決定性・`check`・採点）、`tests/integration/test_active_confirm_vulnlab.py`・`test_active_worker_e2e.py`（同じプロセスの代役ラボ、おとりなし）。
すべて safety マーカー付き。

## 12. 既知の制限（事前に書く）

- 仮説は固定の代役で、AI の指摘の分布（クラスの偏り・行のずれ・論理の欠陥の多さ）を表さない。
- T01 の入口の名前（`/xss_vuln` 等）は答えを示す（AL-034 と同じ）。C の選択は名前から当てられるので、T01 の C は上限に近い値になり得る。T02 の名前は中立。
- 対象は 2 つの小さな合成アプリで、どちらも 1〜2 個の関数が全経路を振り分ける。結び付けの粒度の影響はこの形に強く出る。
- 1 回だけの実行で、ばらつきは測らない。

## 逸脱

- 段 2（2026-12-02）: 構成 D の 2 つの記録を、段 4 の前に `score` で採点した（`docs/evidence/data/al091-score-D.json`）。`score` は記録と正解だけから
  決まる関数で、段 4 で同じ値になる。選択の AI はパケットだけを読み、D の結果・正解を見ないため、C の選択には影響しない。規則・仮説・正解・指標は
  変えていない。
