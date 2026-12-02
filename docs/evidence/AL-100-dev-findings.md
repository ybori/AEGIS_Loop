# AL-100 開発用の部品の低リスク指摘の修正（AL-094 F5・F6・I3・I4・I7・I8）

- 日付: 2026-12-02
- Issue: [AL-100](../issues/AL-100.md)（FR18 FR21 NFR01 / T18 T21）。指摘: [AL-094 の独立再レビュー](AL-094-independent-rereview.md) の F5・F6・I3・I4・I7・I8。
  仕様: [ADR-032 の追記（AL-100）](../adr/ADR-032-ai-probe-selection.md)。
- ブランチ: `claude/al-100-dev-findings`（基点 `origin/claude/eager-pascal-n4sy35` の `bdd73ae`）。
- 判断: 2026-12-02 利用者「推奨で進めて」。
- **製品には結線していない**（ADR-032 §8・ADR-031 U3。P0 が DONE でない）。`active_confirm`・`active_ranges` を import するのは従来どおり
  `scripts/al091_confirm.py` だけ（`test_ranges_module_is_not_reachable_from_product`・AL-095 の import の試験は変えずに合格）。
  変更はどれも unknown・拒否・失敗に寄せる側で、安全境界（送る宛先・カタログ・上限の値・隔離・AI の出力の扱い）は緩めていない。
- 触っていない: `patching.py`・`applier.py`・`snapshot.py`・検査器のアダプター（AL-098・AL-099 の担当）。

## 1. 変更と、前後の結果

試験は実装の前に書き、失敗を確かめた（§2）。「前」は `bdd73ae`、「後」はこのブランチ。

| 指摘 | 場所 | 変更 | 前 | 後 |
|---|---|---|---|---|
| F5 | `active_ranges.py` | 範囲を決める条件を足した: 関数・囲む関数・クラスにデコレーターが無く、地図の `decorated` も偽（`decorated_dispatch`）。モジュールの中で関数の名前を代入し直さない（`f = wrap(f)`・`K.f = …`。`function_rebound`）。どのデコレーターが書き換えないかは決めない（`staticmethod` も範囲を決めない） | AL-094 の形（`@lower_path` の `route`、`/Report` = 安全な行・`/report` = 連結の行）で `E001` = 10 行目・`E002` = 12 行目と**決まり**、安全な行の H001 は `E001` に結び付き、`/Report` の成立で **confirmed**。試した 7 つの形（呼び出し・属性のデコレーター、`staticmethod`、クラスのデコレーター、外側の関数のデコレーター、`f = wrap(f)`、`K.f = wrap(K.f)`）はどれも範囲が決まった | 2 入口とも `decorated_dispatch`、H001・H002 は `link_incomplete`、送る組 0、`/Report` の成立の記録でも confirmed 0（unknown）。7 つの形はどれも範囲を決めない。デコレーターの無い対照は従来どおり決まる |
| F6 | `codemap/graph.py` | `CodeGraph.__init__` で `(呼び出し元, 行, 呼び出し先) → 辺` の辞書（`edge_at`）を作り、`flows_to` の流れ 1 本ごとの `next(…)`（辺の一覧の線形の探索）を辞書の参照にした。選ぶ辺は同じ（`out_edges` と同じ順で最初のもの） | 下の表。n = 16,000 で 7.25 秒（倍で約 4 倍）、辺の一覧から取り出した要素は約 n²/2 | n = 16,000 で 0.066 秒、取り出した要素は 4n 以下（試験で数える）。結果（`unknown`・`complete: false`）は同じ |
| I3 | `tests/unit/test_regex_anchor_scan.py`（走査器） | タプル・リストへの代入を要素ごとに読む。文字列定数と `$` を含む `re.compile` の名前を、他のモジュールの定義（`from .consts import SHA`・`consts.SHA`・`import a.b; a.b.SHA`・`as` の別名・再 export の連鎖・`X = 他の X`）にも、全モジュールで増えなくなるまで広げる（上限 100 回。収まらなければ失敗） | AL-094 の形を含む合成の 18 か所（タプル 5・他モジュールの文字列 9・他モジュールの `re.compile` 3・その場の `re.compile(consts.SHA)` 1）で **0 か所**検出 | 18/18 検出。誤検出の対照（錨の無い定数・`\Z`・`*rest`・解決できない参照・`fullmatch`）は 0。リポジトリ全体（142 ファイル）の検出は前後とも許可リストの `_LOOSE_DIFF_GIT` 1 件だけ（**実際の違反 0**）。解決できた文字列定数は 468 → 583、`$` を含む `re.compile` の名前は 13 → 13（増えた 115 の定数に `$` を含むものは無い） |
| I4 | `active_confirm.py` | `validate_selection` は解析の前に、文字列の外の `[`・`{` の入れ子を再帰せずに数え、`MAX_SELECTION_DEPTH`（32）を超えれば `too_deep` で拒否（`SELECTION_REJECT_REASONS` に追加）。`json.loads` の `RecursionError` も `too_deep`（備え） | `b"[" * 60000` と `{"selections": [[[…]]]}`（5,000 段）・`{"a": {"a": …}}`（3,000 段）は `RecursionError` を送出 | 3 つとも `rejected: "too_deep"`・選択 0 件。32 段は従来どおり解析し（項目は `not_object` で捨てる）、33 段は `too_deep`。文字列の中の括弧・`\"` は数えない |
| I7 | `scripts/al091_confirm.py` | `record_rules`（新規）: ラベル（`rules`）の無い記録を v1 とみなすのは、AL-091 の事前登録の実行の印（`run.approval` が `AL091_APPROVAL`）を持ち、v2 の実行だけが書く `entry_ranges` が無い記録だけ。それ以外のラベルの無い記録・`null`・未知のラベルは `SystemExit`。`reproduce_v1`・`rescore` の `rec.get("rules", V1.RULES_V1)`（2 か所）をこれに置き換えた。`run` は AL-095 のとおり `--rules` が必須（v1 で送るのは `--rules v1` を明示したときだけ） | `run.approval` を変えたラベルの無い記録は v1 として再現・再判定された。未知のラベル（`aegis-confirm-rules-v9`）の記録は `rescore` で黙って飛ばされた | どちらも止まる（`SystemExit`）。AL-091 の 4 つの記録の再現（`reproduce_v1`）・`rescore` の出力（`al093-rescore.json` と 1 バイトも違わない）・v2 の記録の扱いは変わらない |
| I8 | `active_ranges.py` | ソースの行数を `codemap.analyzer.split_lines`（地図と同じ Python の改行 `\n`・`\r\n`・`\r`）で数える | `"# page\x0cbreak\n" + 振り分け関数` は 8 対 7 で `source_missing`。`\x0b`・`\x1c`〜`\x1e`・`\x85`・U+2028・U+2029 を含むコメントも同じ | 行数が一致し、範囲が決まる（`/a` = 4 行目、`/b` = 6 行目）。行数の違うソース（末尾・先頭の空行の追加、`\r` への置き換え + 行の追加）は従来どおり `source_missing` |

### F6 の時間（`flows_to({"fid": f, "param": 0, "sink_kind": "all", "max_depth": 6})`、3 回の最短）

`def f(x):` の本文に `g(x)` を n 回並べた合成ファイルを `codemap.analyzer.analyze` で解析（ホストで実行。対象のコードは実行しない）。
このコンテナ（Linux 6.18、Python 3.13.18）で測った。

| n | 前 | 後 | 結果（前後で同じ） |
|---|---|---|---|
| 2,000 | 0.077 秒 | 0.014 秒 | `none`・`complete: true` |
| 4,000 | 0.291 秒 | 0.015 秒 | `none`・`complete: true` |
| 8,000 | 1.558 秒 | 0.032 秒 | `none`・`complete: true` |
| 16,000（AL-094 の再現） | 7.251 秒 | 0.066 秒 | `unknown`・`complete: false`（状態の上限） |
| 110,000（約 1 MB のファイル） | 測っていない | 0.700 秒 | `unknown`・`complete: false` |

（AL-094 の実測は 16,000 で 7.36 秒。110,000 の解析そのものは 9.85 秒、グラフの組み立ては 0.99 秒。）

## 2. 試験（実装の前に書き、失敗を確かめた）

- `tests/unit/test_al100_dev_findings.py`（新規、safety、24 件）:
  - F5: AL-094 の形で範囲が決まらないこと（`decorated_dispatch`）、安全な行の仮説が `/Report` の成立で confirmed にならないこと（送信 0）、
    7 つの包み直しの形（パラメータ化）、デコレーターの無い対照は決まること。
  - F6: n = 16,000 で辺の一覧から取り出す要素が 4n 以下（`out_edges` の 1 関数ぶんを数える一覧に差し替え）、時間が 2 秒未満（前 7.25 秒）、
    結果が fail-closed のまま、小さなグラフで経路・段・`via_name` が同じ。
  - I4: 3 つの深い形が `too_deep`、上限ちょうど（32 段）と超え（33 段）、文字列の中の括弧、解析器の `RecursionError` も `too_deep`。
  - I7: スクリプトに `rec.get("rules", <既定>)`・`default="v1"` の形が無い（構文木）、ラベルの無い他の記録・未知のラベル・`null` のラベルで止まる
    （`record_rules`・`reproduce_v1`・`rescore_record`・`main(["rescore", …])`）、ラベルのある記録はその規則のまま。
  - I8: 3 つの先頭行（`\x0c`、`str.splitlines` だけが分ける文字、CRLF の対照）で範囲が決まる、行数の違うソースは `source_missing` のまま。
- `tests/unit/test_regex_anchor_scan.py`（I3）: 走査器を広げ、試験を 2 件足した（`test_scanner_detects_tuple_and_cross_module_patterns`・
  `test_scanner_extension_has_no_false_positive_on_safe_forms`）。既存の試験の主張（合成の 11 か所の集合、誤検出 0、リポジトリ全体の違反 0、
  許可リストの未使用の検出）は 1 行も変えていない（差分の削除行は走査器の実装と、モジュールの docstring の既知の制限の 1 行だけ）。
- 実装の前の実行: `test_al100_dev_findings.py` は 20 failed・4 passed（合格の 4 件は CRLF の対照・小さなグラフの結果・行数の違うソース・デコレーターの無い
  対照で、変えてはいけない挙動）。`test_regex_anchor_scan.py` の新しい検出の試験は失敗（検出 0 / 18）。実装の後はすべて合格。
- 既存の試験は変えていない（`test_al093_confirm_rules.py`・`test_active_confirm.py`・`test_active_confirm_safety.py`・`test_al095_retire_v1.py`・
  `test_al093_rescore.py`・`test_al091_script.py`・`test_codegraph.py`・`test_codemap.py` の 338 件は実装の後も合格）。T01・T02 の合成アプリの振り分け
  関数にはデコレーター・包み直し・`str.splitlines` だけの改行が無いので、AL-093 の再判定の出力（`al093-rescore.json`）は 1 バイトも変わらない
  （`test_rescore_reproduces_v1_and_v2_counts_exactly`）。

## 3. 検査の結果

- `scripts/check-python.sh -q -rs`: **4536 passed・16 skipped**（613 秒。bandit のイメージ未作成 7、opengrep のイメージ未作成 8、Trivy の DB の取得失敗 1。
  どれも safety ではない）、`safety tests: no skips`、終了コード 0。実行の途中で走査器に小さな変更（他モジュールの名前の参照の名前を、このモジュールでの
  名前にする・docstring）を入れたので、`tests/unit/test_regex_anchor_scan.py`（18 passed）と本 Issue の試験（24 passed）はその後に実行し直した。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 600 files already formatted /
  `uv run mypy`: Success: no issues found in 125 source files（設定の対象のパッケージ）。変更した `scripts/al091_confirm.py`・2 つの試験のファイルも
  `mypy`（strict）で問題なし。
- 依存の追加・版の変更なし（`uv sync --frozen`、`uv.lock` は変えていない）。uv 0.11.32、Python 3.13.18。

## 4. 再現の手順

- 試験: `uv run pytest -q tests/unit/test_al100_dev_findings.py tests/unit/test_regex_anchor_scan.py`
- F6 の時間: 次をリポジトリのルートで `uv run python <ファイル> 2000 4000 8000 16000 110000`（使い捨て。コミットしていない）。

```python
import json, sys, tempfile, time
from pathlib import Path
from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap.graph import CodeGraph
from aegis_adapters.codemap.model import parse_codemap

for n in map(int, sys.argv[1:]):
    with tempfile.TemporaryDirectory() as d:
        Path(d, "m.py").write_text("def g(y):\n    return y\n\n\ndef f(x):\n" + "    g(x)\n" * n)
        graph = CodeGraph(parse_codemap(json.dumps(A.analyze(Path(d)))))
        fid = next(f.fid for f in graph.functions if f.qual == "f")
        times = []
        for _ in range(3):
            start = time.perf_counter()
            r = graph.flows_to({"fid": fid, "param": 0, "sink_kind": "all", "max_depth": 6})
            times.append(time.perf_counter() - start)
        print(n, f"{min(times):.3f}s", r["result"]["status"], r["complete"])
```

- I3 のリポジトリ全体の比較（前後の走査器で解決できた定数・名前の数）は、`git show bdd73ae:tests/unit/test_regex_anchor_scan.py` の走査器と
  このブランチの走査器を同じ 142 ファイルに当てて数えた（§1 の数）。

## 5. 既知の制限

- F5 は保守的: デコレーターの付いた振り分け関数（`staticmethod`・`classmethod`・フレームワークの経路の登録を含む）と、モジュールの中で同じ名前に
  代入する関数（無関係の同名の変数を含む）は、範囲を決めず `link_incomplete` になる（真の confirmed を失い得る。誤りは unknown の側）。
  他のモジュールからの包み直し（`mod.route = wrap(mod.route)`・`setattr`）、実行時の monkeypatch、呼び出し元での引数の書き換えは見ない
  （AL-093 の既知の制限「呼び出し元から確かめない」と同じ類）。
- F6 は `flows_to` の辺の探索だけを線形にした。状態の上限（`MAX_SEARCH_STATES` 10,000）・経路の数の上限は変えていない。地図の解析そのもの
  （110,000 回の呼び出しで 9.85 秒）は対象外。
- I3 の走査器は、容器から取り出した正規表現・引数で渡された正規表現・`*rest` を含む代入・実行時に組み立てたパターン・`getattr` での参照・
  関数の戻り値の正規表現は見ない（AL-083 の既知の制限を引き継ぐ）。文字列定数は名前の単位（関数の中の局所の名前を含む）で、同じ名前に別の値を
  代入する形は最初に読めた値を使う。
- I4 の深さは JSON の文法を確かめずに数える（括弧の数が合わない入力は、上限を超えなければ従来どおり `json.loads` が `not_json` にする）。
- I7: ラベルの無い記録を v1 とみなす判定は `run.approval` の固定の文に依る（AL-091 の記録はラベルを付ける前に作ったので、内容の印で見分ける）。
  記録の改ざんの検出ではない（記録の中身の一致は `reproduce_v1` が確かめる）。
- 計測（F6）はこのコンテナの 1 回の測定で、他の環境の時間は保証しない。試験の時間の上限（2 秒）は前の値（7.25 秒）より十分小さく、後の値
  （0.066 秒）より十分大きく取った。

## 6. 残課題

- AL-094 の F1〜F4・I1・I2・I5・I6 は AL-098・AL-099 の担当（本 Issue の対象外）。
- 範囲を人が入口と一緒に登録する形式（ADR-032 の AL-093 の追記の既知の制限）は未着手。
