# AL-088 証跡: codemap のグラフ拡張（データの流れ・関数の要約・欠け・決まった問い合わせ）（2026-12-02）

設計は [ADR-031](../adr/ADR-031-code-graph-queries.md)（採用済み。未決事項は既定値のまま: U1 Joern は使わない、U2 永続化しない、
U3 製品に結線しない、U4 印を切り出しの選び方に使わない、U5 源・印の一覧は代表的なものだけ、U6 精度は上げない）。
安全境界は [ADR-021 §K](../adr/ADR-021-ai-deep-audit.md) のまま（隔離コンテナでの `ast` 解析・ホスト側の厳格な検証）。
ここに書く数値はすべて本環境での実測。**AI モデルは使っていない**。cve・cve2・cve3・cve4 の対象は取得・解析していない。

要件: FR21 NFR01 / 試験: T21。ブランチ `claude/al-088-codemap-graph`（基点 `ef083e5`）。

## 変更点
### 1. 解析器（`packages/adapters/src/aegis_adapters/codemap/analyzer.py`、コンテナ内、標準ライブラリだけ・単独ファイル）
既存の結果（関数・入口・危険な呼び出し・呼び出しの辺・`unresolved`）を**計算し終えた後に読むだけ**で、変えない。
`build_graph()` が次を追加で出す。コードの本文は出さない（位置・識別子・番号・固定の語だけ）。

- 出力形式の版 `FORMAT_VERSION` を 1 → **3** に上げた（ADR-031 §1）。2 を飛ばしたのは、AL-048 の固定の安全試験
  （`tests/security/test_codemap_untrusted.py`）が「format 2 は未知の版として拒否する」ことを確かめており、既存の試験を変えないため。
  危険な呼び出し・入口の規則は変えていないので `CATALOG_VERSION`（`codemap-catalog-v2`、記憶の再利用判定に使う）は上げていない。
  源と印の一覧には別の版 `codemap-sources-v1`・`codemap-markers-v1` を付けた（出力に含め、ホストが一致を確かめる）。
- 関数ごと: `params`（位置専用・通常・キーワード専用の仮引数の名前、最大 64。識別子でない名前は `_`）、`dec`（振る舞いを変え得る
  デコレーターがある。`staticmethod`・`classmethod`・`property`・`wraps` 等の固定の一覧以外は真）、`marks`（`auth_check`・
  `input_validation`）、`ret`（戻り値へ流れる仮引数の位置）。
- `sources`（入口の関数だけ）: 入口の仮引数（`http-route`・`url-pattern`・`class-view`・`request-handler`・`graphql-resolver`・
  `task`・`cli`・`llm-tool`・`wsgi-asgi` の入口。`self`・`request`・`info` 等は除く）と、要求の値の取り出し
  （`request.args`/`form`/`json`/`get_json`/`cookies`/`headers`/`files`、Django の `GET`/`POST`/`body`/`FILES`/`META`、DRF の
  `query_params`、Starlette/aiohttp の `query`/`path_params`/`match_info` 等、`sys.argv`）。種類は固定の 8 語。キー名
  （`request.args["q"]`・`.get("q")` の `q`）は識別子のときだけ出す。
- `flows`: `(関数 id, 行, to, t, a, from, o)`。`from` は `param`（仮引数の位置 `o`）か `source`（源の id `o`）、`to` は
  `call`（呼び出し先の関数 id `t` の仮引数の位置 `a`）・`sink`（危険な呼び出しの番号 `t` の実引数の位置 `a`、キーワード等は `null`）・
  `gap`（欠けの番号 `t`）。
- `gaps`: 解決できなかった呼び出しの位置ごとの理由（ADR-031 の固定の 8 語: `dynamic-getattr`・`call-of-call`・`unknown-receiver`・
  `subscript-dispatch`・`dynamic-import`・`star-args`・`kwargs-unmapped`・`other`）。`x = getattr(...)`・`x = importlib.import_module(...)`・
  `x = d[k]` で得た名前の呼び出しも理由付きで欠けにする（既存の解決では「外部」になるもの）。既存の `unresolved`（関数ごとの数）は
  そのまま残した。
- データの流れの近似（ADR-031 U6 のとおり上げない）: 関数内の名前（`a`・`a.b`・`d[k]` は `d`）の代入を、制御フローを見ずに
  不動点までたどる。解決した呼び出し先の戻り値は、その関数の `ret`（全関数の不動点）で引き継ぐ。外部・解決できない・危険な呼び出し・
  デコレーター付きの呼び出しの結果は、実引数と受け手のラベルをすべて引き継ぐ（流れを失わない側）。キーワード引数は呼び出し先の
  仮引数名で位置に直し、直せないものは `kwargs-unmapped`、`*args`・`**kwargs`・可変長引数の位置は `star-args`。メソッド呼び出しの
  受け手は位置 0（`self`）に結ぶ（`Cls.m(obj, x)` は 0 にずらさない）。
- 受け手の分からないメソッド呼び出し（既存の `unresolved`）のうち、**同じ名前の関数・メソッドがプロジェクトに 1 つも無いもの**は欠けにしない
  （プロジェクトのコードに入らないため。外部の呼び出しと同じく結果のラベルは引き継ぐ）。
- 新しい上限: 源 100,000（1 関数 32）、流れ 1,000,000、欠け 1,000,000、関数内の代入の繰り返し 64 回。超えれば `truncated` に
  `source_limit`・`flow_limit`・`gap_limit` を出す（既存と同じく地図は「完全」としない）。時間の上限 240 秒は全体で共有。

### 2. ホスト側の検証（`model.py`）
既存の項目と同じ流儀（`_obj`・`_int`・`_ident`・`_enum`、1 項目でも不正なら全体を拒否）で、追加の項目を全件検証する:
未知・欠落のキー、版の文字列、固定の語以外（源の種類・印・欠けの理由・流れの `to`/`from`）、範囲外の id（関数・危険な呼び出し・欠け・源）、
関数の範囲外の行、仮引数の数を超える位置（`ret`・`call` の流れ・`param` の源。上限 0〜63）、危険な呼び出し・欠けと流れの行・関数の不一致、
対応する呼び出しの辺が無い `call` の流れ、他の関数の源からの流れ、重複（流れ・欠け・印・`ret`）、`dec` の真偽値以外、識別子でないキー名、
件数の上限超過。全体の大きさの上限（256 MiB）は変えていない。

### 3. 決まった問い合わせ（`graph.py`、新規）
`CodeGraph(cm)` が検証済みの地図から実行ごとにメモリ上で索引を作る（永続化なし）。問い合わせ言語は無く、`query(fn, args)` は固定の対応表で
6 つの関数（`function_at`・`callers_of`・`callees_of`・`flows_to`・`summary_of`・`entries_reaching`）だけを引く。

- 引数の検証: 辞書以外（`bad_args`）、未知・欠落のキー（`unknown_argument`・`missing_argument`）、真偽値・文字列・小数（`bad_type`）、
  範囲外（`out_of_range`: depth 1〜3、max_depth 1〜6、param 0〜63 かつ仮引数の数未満、行 1〜行数）、存在しない id（`unknown_id`）、
  未知の種類（`unknown_sink_kind`）、仮名でない・未知のパス（`unknown_path`）。不正なら結果を返さず理由だけ（未知の関数名は名前も返さない）。
- 上限: `function_at`・`summary_of` 1 件、`callers_of`・`callees_of`・`entries_reaching` 50 件、`flows_to` 20 経路・1 経路 12 段、
  探索の状態 10,000。1 回の結果は 8 KiB 以下（超えれば件数で切る）。切ったら `truncated: true`・`complete: false`。
- 欠けの扱い: `flows_to` は、追っている値が欠けに流れた・デコレーター付きの呼び出し先に入った（`via-decorator`）・深さの上限で
  その先に流れがあった・上限で止めた・地図が打ち切り／除外ありのとき `complete: false`。経路が無いときは、これらに触れていなければ
  `none`、触れていれば `unknown`。`callers_of`・`entries_reaching` は、地図のどこかに解決できなかった呼び出しがあれば
  `complete: false`（呼び出し元は名前で解決できないため）で、入口が見つからなければ `unknown`。`callees_of`・`summary_of`（`reaches_sink`、
  深さ 4）は、たどった関数に欠け・未解決・デコレーター付きの呼び出し先・深さの打ち切りがあれば `complete: false`。
- 結果に含めるのは、仮名のパス（`F001.py` 形式。送った仮名の対応表を渡せばそれを優先し、残りは名前順の続き番号）・行・修飾名と
  キー名と呼び出し先名（`redact_text` を通す）・固定の語・番号だけ。本文を返す関数は無い。
- 仲介の分配器 `QuerySession`（AL-090 の構成 C 用）: 要求のファイルをリンクをたどらずに（`O_NOFOLLOW`、通常のファイルだけ）16 KiB まで読み、
  厳格な JSON（重複キー・NaN/Infinity を拒否）で `{"queries": [{"fn", "args"}]}` 以外の形を要求全体ごと拒否する。往復は 2 回、
  単位あたり 20 問（1 回の要求に 21 問以上は拒否、残りを超えた分は `query_limit`）。不正な問い合わせには理由だけを返す。
  要求と答えの全文と sha256 を `log` に残す。値は固定の関数名と各関数が検証する引数としてだけ使う。

### 4. 合成フィクスチャ（`tests/fixtures/codegraph-app/`）
入口 `shop/web.py`（Flask のルート）→ 補助 `shop/helpers.py` → 危険な呼び出し `shop/storage/runner.py` のファイルをまたぐ流れ、無害化を挟んだ双子、
おとり（定数の引数にしか流れない・束縛変数の SQL・危険な呼び出しに届かない）、デコレーター付きの呼び出し先、動的な呼び出し 5 種、認証の印。
ADR-031 の試験計画は `fixtures/interfile-cases` への追加を挙げていたが、そこは opengrep の記録済み出力（`fixtures/expected/opengrep-*-interfile-cases.json`）
の固定の期待値に使われているため、変えずに新しいフィクスチャを置いた（ruff の対象外に追加）。

## 切り出しの結果が変わらないこと（受入基準 3）
変更前（`ef083e5`）のソースを `git archive` で作業ディレクトリの外に固定し、同じ入力に対して変更前と変更後のコードで
`build_slices`（既定の `SliceConfig`）・`relevance_slices`・`coverage_order`/`legacy_order`・`coverage_metrics`・`coverage_document`・
地図の既存の項目を作り、正規化した JSON の sha256 を比べた。**全項目が一致した**（下は sha256 の先頭 16 桁）。

| 対象（`ef083e5` のソース） | 切り出し数 | 切り出し | 並べ方 | 網羅の指標 | 網羅の文書 | 地図の既存項目 |
|---|---|---|---|---|---|---|
| fixtures/codemap-cases | 48 | 2b67d6f654fe37ed | 07347926952dd8b8 | 7b8501c4ff94a53d | ce1f3e8641af71e5 | 4c684b8a9e984304 |
| fixtures/interfile-cases | 43 | dbbce5179cd05c2f | 15b0508b22259715 | f2dc83385ce33431 | 5c0582f6a8eee75e | d78289e5d4d09f22 |
| fixtures/synthetic-app | 3 | 0bcf3d870d24d2cb | 7f571f97d1119516 | 43575d808d4db0eb | 0abf9aec4a82de50 | 906da0166d2cc0f9 |
| fixtures/semgrep-cases | 114 | 0f31c6a729868cd3 | 2c32375fe36f29e8 | d9fb948f5c47c415 | c2d8db3da49caed1 | 44c987d5a71ee2f6 |
| tests/fixtures/vulnlab | 24 | 692a588a6bf1d973 | 1f86f271189b6e26 | 4f60a354aba54369 | 8b2d053569e7620d | 4e7cb7d1d4d762e5 |
| packages（本リポジトリ） | 34 | 49ab6da51605c946 | 2709d00cddf9df41 | 04690fa77354396a | 1913a579ce07fa21 | 5b4669d06e813cdd |
| apps（本リポジトリ） | 157 | f618fdb732e81d41 | 89a32b4d1d5234f9 | 7edc5e83622bfbe0 | 10e9f328d1a73753 | 64dbaf736f128cb6 |
| scripts（本リポジトリ） | 47 | 3b76ec73bafa1531 | 9682a5ee89bb75c3 | cddf098c02c54b6f | 527c8bfd811bffc8 | 8383fb63127d4122 |

- 「地図の既存項目」は AL-048 の項目（関数は `fid`〜`unresolved` の 9 項目）だけを比べた（`Function` に足した 4 項目は除外）。
- 別に、変更前と変更後の `analyzer.analyze` の生の出力を、追加したキーを除いて `sort_keys` の JSON で比べ、上の 8 対象すべてで一致した。
- `slicer.py`・`budget.py`・`coverage.py`・`scripts/codemap_export_slices.py` は変更していない。既定の予算も変えていない。
- **cve3 の再現は実行していない**: 対象の取得（ネットワーク）と解析が必要で、手元にキャッシュが無く安価ではない（指示により cve・cve2・cve3・cve4 は
  解析していない）。上の一致（既存の地図の項目と切り出しの計算が変わらない）から、cve3 の切り出しも変わらないと考えるが、cve3 そのもので
  確かめた値ではない。

## 測定（本環境、`ef083e5` のソースを入力にした開発用の補助で計測。1 回の実行）
| 対象 | 解析時間 変更前 → 変更後 | 出力の大きさ（バイト）| 呼び出し exact / name | 欠け（理由別） | 源 | 流れ | `flows_to`（全源、`all`、深さ 6）found / none / unknown |
|---|---|---|---|---|---|---|---|
| fixtures/codemap-cases | 0.02 → 0.03 秒 | 19,579 → 28,917 | 20 / 1 | dynamic-getattr 1, other 1, unknown-receiver 2 | 25 | 59 | 15 / 9 / 1 |
| fixtures/interfile-cases | 0.01 → 0.02 秒 | 13,994 → 24,452 | 34 / 0 | unknown-receiver 1 | 30 | 87 | 28 / 2 / 0 |
| packages | 0.52 → 0.97 秒 | 178,002 → 361,289 | 883 / 30 | subscript-dispatch 16, other 8, star-args 2, kwargs-unmapped 2, unknown-receiver 261 | 11 | 1,961 | 4 / 2 / 5 |
| apps | 0.52 → 0.85 秒 | 174,415 → 383,201 | 789 / 8 | call-of-call 3, dynamic-getattr 2, other 8, star-args 6, subscript-dispatch 5, unknown-receiver 24 | 149 | 2,490 | 19 / 79 / 51 |
| scripts | 0.16 → 0.36 秒 | 39,284 → 87,728 | 222 / 2 | call-of-call 1, dynamic-import 1, other 3, star-args 12, subscript-dispatch 6, unknown-receiver 15 | 15 | 570 | 5 / 3 / 7 |
| tests/fixtures/codegraph-app | — | — | 14 / 0 | 6 種 各 1（dynamic-getattr・dynamic-import・kwargs-unmapped・star-args・subscript-dispatch・unknown-receiver） | 7 | 23 | 4 / 1 / 2 |

- 索引の組み立て（`CodeGraph(cm)`）は最大 2 ms、1 回の問い合わせ（全源の `flows_to`、全関数の `callers_of` depth 3・`summary_of`）の最大は
  3 ms（apps）。答えの最大は 7,845 バイト（apps、8 KiB の上限内）。
- 解析の時間は本リポジトリの 3 対象で 1.6〜2.3 倍、出力は 1.5〜2.2 倍になった（同じ 240 秒・256 MiB の上限を共有する）。
- ADR-031 の試験計画 7 の dev・heldout での解決の割合は**測っていない**（対象の取得にネットワークが必要。上は手元の固定データだけ）。
  精度（流れの正しさ）の主張はしない。

## 試験
- 失敗する試験を先に書いた（コミット `8deb5a6`: `graph` が無く収集エラー、追加項目の検証 42 件が失敗）。
- `tests/unit/test_codegraph.py`（71 件）: 追加の項目、ファイルをまたぐ流れを `flows_to` で得られること（3 ファイル・仮名のパス）、
  無害化の双子でも経路が返り `input_validation` が付くこと、おとりは欠けに触れずに `none`、動的な呼び出し・デコレーター・深さの上限で
  `unknown`／`complete: false`（「経路なし」にならない）、`function_at`・`callers_of`・`callees_of`・`summary_of`・`entries_reaching`、
  決定性、引数の検証 25 通り、件数の上限（50 件）・大きさの上限（8 KiB）・経路の上限（20）、打ち切られた地図で `none` を返さないこと、
  名前のマスク、分配器（往復・問い合わせ数の上限、不正な要求 10 通り、リンクの拒否、記録のダイジェスト）、解析器が Python 3.12 の文法で読め
  標準ライブラリだけを import する単独ファイルであること、出力に本文が無いこと（safety）。
- `tests/security/test_codegraph_untrusted.py`（56 件、safety）: 追加の項目の不正（49 通り）・件数の上限で地図全体を拒否、新しい打ち切りの理由、
  解析器の新しい上限の報告、問い合わせのモジュールにプロセス起動・動的評価・動的 import・SQL・`getattr` が無いこと（静的試験）。
- `tests/integration/test_codegraph_docker.py`（1 件）: 固定イメージ（`semgrep/semgrep@sha256:0c8dfa7a…`、コンテナ内 Python 3.12.16、
  `--pull never`・既存の隔離テンプレート）で解析した地図がホスト（Python 3.13.18）の結果と一致し、ファイルをまたぐ流れが得られること。
- 既存の試験は変更していない。
- 全体の試験（`scripts/check-python.sh -q -rs`）: **3330 passed, 16 skipped**、`safety tests: no skips`（513 秒）。skip の内訳は
  bandit・opengrep のイメージ未作成（15 件）と trivy の DB 取得失敗（1 件、ネットワーク）で、いずれも本変更と無関係の環境依存。
  その後に解析器へ入れた変更（深い入れ子の式での `RecursionError` を `flow_limit` として報告する防御と注釈）の後は、
  codemap・グラフ関連の試験（Docker を含む）を再実行して通過を確認した。
- `ruff check`・`ruff format --check`・`mypy`（strict）: 問題なし。

## 名前ベースの流れの精度の限界（既知の制限）
- **「流れがある」は可能性**: 制御フロー・条件・別名・容器の要素・属性の中身を区別しない。`d[k] = v` は `d` 全体に流れ、`x.strip()` の結果は
  `x` から流れる。無害化（`shlex.quote` 等）を通しても流れは消えない（印 `input_validation` を付けるだけ）。束縛変数の SQL
  （`execute("... ?", (v,))`）も「位置 1 への流れ」として返る（おとりの `label` → `log_label` の例）。
- **「流れが無い（`none`）」は欠けに触れない範囲での近似**: 関数をまたぐ流れは、実引数 → 仮引数と戻り値だけ。属性（`self.x` を別のメソッドで読む）・
  グローバル変数・クロージャ・容器に入れて別の関数で取り出す・ジェネレーターの送り値・例外・外部ライブラリからの呼び戻し（コールバック）は
  追わない。これらは欠けとしても数えないため、`none` でも実際には流れがあり得る。
- 源は入口の関数の中だけ（Flask の `request` を入口でない補助関数で読む場合は源にならない）。入口・源・印・危険な呼び出しの判定は名前に基づく
  （§K.9 と同じ）。独自の仕組みは「源なし」「印なし」になる。印は手掛かりで、安全の証明ではない（U4: 切り出し・優先度には使っていない）。
- 欠けの分類: 受け手の分からないメソッドは、同じ名前の関数・メソッドがプロジェクトにあれば欠け、無ければ外部として扱う（`setattr` や
  動的に作ったクラスでプロジェクトの関数を別名で呼ぶ場合は漏れる）。同じ行・同じ理由の欠けは 1 件にまとめる。理由の分類にも漏れはあり得る（`other`）。
- デコレーターは名前の固定の一覧で「振る舞いを変えない」と判定する。それ以外のデコレーター（ルートの登録を含む）の付いた呼び出し先に入る流れは
  `complete: false`（`via-decorator`）。
- `callers_of`・`entries_reaching` は、地図のどこかに解決できなかった呼び出しがあると常に `complete: false` になる（実在のコードではほぼ常に）。
- 解析の時間・出力の大きさが増えたため、変更前に 240 秒・256 MiB の上限の近くで終わっていた大きな対象は、変更後に打ち切り（地図が「完全」でない）
  になり得る（未実測）。打ち切りは切り出しを変えないが、`complete` は偽になる（検査不能を合格にしない側）。
- 分配器は API だけで、AL-090 の実行用のスクリプト・指示書は作っていない（AL-090 で固定する）。製品の API・画面には結線していない。
- 問い合わせの効果（AI の精度への寄与）は未測定（AL-090 で測る）。

## 依存・ライセンス
新しい依存パッケージ・イメージは無い（標準ライブラリと既存の `aegis_core.redaction` だけ）。uv 0.11.32、Python 3.13.18（ホスト）、
Docker 29.9.3、pytest 9.2.0、ruff 0.17.6、mypy 1.20.2。
