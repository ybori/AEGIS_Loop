# 関数・ファイルをまたぐ追跡（interprocedural）の候補評価と試作（2026-11-30）

[ADR-018](../adr/ADR-018-interprocedural-analysis.md) の根拠。ここには**この環境で実測・確認した事実だけ**を書く。
未実行のものは「未実行」と明記する。

## 0. 問題

固定 Semgrep ルール（Semgrep CE 1.187.0）は関数・ファイルの内側しか見ない。DVGA（`dolevf/Damn-Vulnerable-GraphQL-Application`
@ `a961308c02d1fb462b192681c336b0739e432da7`）の `core/views.py:211/345/352` は、GraphQL リゾルバーの引数を
別ファイルの `core/helpers.py` の `run_cmd(cmd)`（`os.popen(cmd)`）へ渡しており、開発セットの正解で
command-injection の検出可能な見逃し 3 件として残っていた（[benchmark-detection.md](benchmark-detection.md) §5, §7）。

## 1. 環境

- linux/amd64、Docker 29.9.3、ホスト Python 3.13.18、uv。
- 第三者コードはスクラッチ領域（リポジトリ外）に取得し、リポジトリには置いていない。
- 隔離条件（全候補共通）: `--network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --user 65534:65534`、
  対象は読み取り専用マウント。

## 2. 候補の一次情報（取得日 2026-11-30）

| 候補 | 確認した一次情報 | 内容 |
|---|---|---|
| Semgrep CE 1.187.0 | 公式ドキュメント taint mode overview、固定イメージの `semgrep scan --help` | 「Interprocedural taint analysis is a Semgrep Pro feature.」。`--pro`/`--pro-intrafile` は「Requires Semgrep Pro Engine」。実測: `semgrep scan --pro ...` は `This is a proprietary extension of semgrep. You must log in with semgrep login to access this extension.` で停止 |
| Opengrep | GitHub README（LGPL-2.1、「Cross-function and cross-file taint tracking」）、Releases ページ、2.1.0 バイナリの `--help` | 2.0.0 の新機能に「Interfile taint analysis」、「a rule runs interfile only under --enable-interfile」。`--taint-intrafile`（Python を含む言語で関数間）、`--enable-interfile`（`interfile`/`taint_interfile` オプション付きルールでファイル間）、`--interfile-depth`（既定 3）、`--interfile-dedup-by={sink,source-sink}`。`--metrics` オプションは存在しない（`unknown option '--metrics'`） |
| Pysa（pyre-check） | pyre-check.org Pysa basics / installation、PyPI メタデータ | pyre-check 0.10.0（MIT、Python 3.9〜3.14 の分類子）。依存に pyrefly 1.5.0（MIT、wheel 同梱 LICENSE）。typeshed と taint モデル（`core_privacy_security`）を同梱。0.10.0 では `--use-pyre1` が `The Pyre1 backend has been removed. Pyrefly is now the only supported type provider for Pysa` で拒否される |
| CodeQL CLI | `github/codeql-cli-binaries` の LICENSE.md | オープンソースでないコードベースへの使用、OSS 以外の CI での自動解析、再配布・ホスティング提供を禁止（GitHub Advanced Security 契約がある場合を除く） |
| Bearer CLI | GitHub README | Elastic License 2.0。README ではファイル間・関数間の完全な解析は商用の Bearer Pro と記載 |
| Joern | GitHub README | Apache-2.0、Python を含む多言語、JDK 21 |
| PyT | GitHub README | 「This project is no longer maintained.」、GPL-2.0、Python 3.6/3.7 |
| Scalpel | GitHub README | Apache-2.0。呼び出しグラフ・SSA 等の部品ライブラリで、既製の脆弱性 taint 解析は無い |

## 3. 実測

### 3.1 Opengrep 2.1.0

- 取得: `https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86`（静的リンク ELF、161,695,104 バイト、
  sha256 `d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974`）。リリースの署名（cosign）検証は**未実施**。
- 実行: `busybox:1.37.0` に読み取り専用でマウントし、上記の隔離条件で `opengrep scan --json ...`。ネットワークなしで動作した。
- 試作ルール（スクラッチのみ。リポジトリには入れていない）: taint モード、`options: {taint_intrafile: true, interfile: true}`。

| 実験 | 結果 |
|---|---|
| 合成 2 ファイル（`views.py` の関数引数 → `helpers.run_cmd` → `os.popen`、2 段の `run_twice`、定数だけの呼び出し）、ソース=`info` 引数を持つ関数の他の引数 | 既定・`--taint-intrafile`: 0 件。`--enable-interfile`: 既定の重複除去（sink）で 1 件。`--interfile-dedup-by=source-sink` で 3 件（1 段・1 段・2 段）、定数呼び出しは 0。指摘の位置は**シンク**（`helpers.py:4`）で、呼び出し元は `dataflow_trace` の `sink_in_call` に入る |
| 同上、ソース=全関数の全引数 | どのモードでも `helpers.py:4` の 1 件のみ（関数内で完結する経路として報告） |
| DVGA、ソース=GraphQL リゾルバー引数（`info` の後の引数） | `--enable-interfile --interfile-dedup-by=source-sink` で `core/views.py:211`（`core/security.py` の関数を経由）、`:345`、`:352` からの 3 経路を検出（結果 6 件 = 211 は `host/port/path/scheme` の 4 ソース分）。`:367`（定数）は出ない。実行 0.7 秒 |
| Web 入力ソース（`request.$A`、`flask.request.$A`、`self.request.$A`、リゾルバー引数）× コマンド・eval シンクのルールを、開発 4 本＋保留 4 本に実行し、`sink_in_call`（無ければシンク）を報告位置として正解と照合 | command-injection/code-eval の正解 13 件中 7 件に一致（DVGA 3、PyGoat 2、lets-be-bad-guys 2）。正解に無い位置は 0。各対象 0.5〜1.1 秒。見逃し 6 件は、ソースの定義（独自 HTTP ハンドラー等）に当たらなかったもの |

### 3.2 Pysa（pyre-check 0.10.0）

- 導入: ホストで `uv pip install pyre-check==0.10.0` を venv に入れ、`python:3.13-slim` コンテナへ読み取り専用でマウントして
  上記の隔離条件で `pyre --noninteractive analyze` を実行。pyrefly がカレントディレクトリを型検査するため、スナップショットを
  コンテナ内の tmpfs へコピーして実行した。
- 同梱モデルをそのまま使うと `Found 119 model verification errors!`（django・requests・yaml 等のスタブが無い）。`--no-verify` で続行。
- DVGA: リゾルバー（`resolve_*`/`mutate`）の引数をソースにする ModelQuery で 19 モデルを生成したが、`Found 0 issues`（解析 8 秒）。
- 切り分け（合成）: 明示モデルのソース関数 → `os.popen`: 2 件検出。**注釈のない引数** `def h(host)` に明示ソース → `os.popen(host)`: 0 件。
  `def k(host: str)` に明示ソース: 1 件。
- 結論（測定した範囲）: この版では型注釈のない引数からの流れを検出できず、注釈のない DVGA 型のコードでは結果が出なかった。
  第三者ライブラリのスタブ整備とモデル保守も必要。原因の深掘り（設定で解決できるか）は未実施。

### 3.3 採用した近似: ラッパー推定 + 生成規則（`aegis_adapters/wrapper_sinks.py`）

- 方法: 同じ固定 Semgrep イメージの `python3`（3.12.16）で `python3 -I -B /aegis/wrapper_sinks.py /input` を同じ隔離条件で実行し、
  `ast` の構文解析だけで「引数を加工なしで既知シンクへ渡す関数」を固定点（深さ 3）まで求める。結果 JSON をホストで厳格に検証し、
  呼び出し箇所ごとの Semgrep 規則（`aegis.python.wrapped-sink.command` / `.code-eval`、文字列リテラルだけの呼び出しは除外）を
  一時ファイルに書いて固定ルールと同時に実行する。
- 推定したラッパー（コンテナ内で実行）:

| 対象 | 解析ファイル | 除外 | ラッパー | 呼び出し形 |
|---|---|---|---|---|
| DVGA | 35 | 0 | 3（`core/helpers.py:run_cmd`、`Query.resolve_system_debug`、`Query.resolve_system_diagnostics`） | 2（`helpers.run_cmd`、同一ファイル内 `run_cmd`） |
| PyGoat / vulpy / DVPWA | 116 / 57 / 21 | 0 | 0 | 0 |
| DSVW / Tiredful / lets-be-bad-guys / skf（11 ラボ） | 6 / 48 / 9 / 38 | 0 | 0 | 0 |

- ベンチマーク（`uv run python scripts/benchmark_oss.py [--set heldout] --wrapper-sinks {off,default}`、正解は変更なし）:

| | TP | FP | FN | 適合率 | 再現率 | 再現率（検出可能） | 実行時間（4 対象、Gitleaks 含む） |
|---|---|---|---|---|---|---|---|
| 開発セット・推定なし | 104 | 19 | 73 | 0.846 | 0.588 | 0.743 | 22.1 秒 |
| 開発セット・推定あり | **107** | **19** | 70 | 0.849 | 0.605 | **0.764** | 24.1 秒 |
| 保留データ・推定なし | 40 | 1 | 46 | 0.976 | 0.465 | 0.565 | 24.6 秒 |
| 保留データ・推定あり | 40 | 1 | 46 | 0.976 | 0.465 | 0.565 | 26.7 秒 |

  - 増えた TP は DVGA `core/views.py:211/345/352`（`aegis.python.wrapped-sink.command`）の 3 件。増えた FP は 0、失った TP は 0。
  - DVGA: TP 7→10、再現率 0.318→0.455（検出可能 0.500→0.714）。開発セットの command-injection（検出可能）は 2/5→5/5。
  - 保留データでは 4 本ともラッパーが 0 件で、結果は変わらない（**汎化は未測定**）。
  - 推定ありの開発セットを 2 回実行し、TP 一覧が一致。実行時間は各 1 回の計測。
- 合成コードでの実 Docker 試験（`tests/integration/test_wrapper_sinks_docker.py`）: 別ファイルのラッパー（`.format` 連結）、
  別名 import + キーワード引数の eval ラッパーを検出。定数だけの呼び出し、`shlex.quote` を通すラッパー、無関係な
  `cursor.run_cmd(q)` は指摘しない。

## 4. 制限（測定・確認した範囲）

- 近似である: 対象はコマンド実行と eval/exec の 2 クラスだけ。引数を他の関数（`shlex.quote`、`.strip()` 等）に通す・再代入する・
  属性や添字を取ると追跡を切る（取りこぼし側）。メソッドは同じクラス内の `self.m()` だけ。インスタンス経由（`obj.m()`）、
  高階関数、動的 import は追わない。
- 入口（Web 入力か）を見ない: 非リテラルの値を渡せば指摘する（既存の固定ルールと同じ考え方）。信頼できる設定値を渡す呼び出しは FP になりうる。
  今回の 8 本では FP は出ていないが、ラッパーがあったのは DVGA だけで、FP 率の根拠としては弱い。
- 解析は固定イメージの Python 3.12 で行う。3.13 で追加された構文や Python 2 の構文のファイルは推定から外れ、
  `wrapper pre-pass skipped N files` と注記する（固定ルールの検査は Semgrep 側で別に行われるため status は変えない）。
- Opengrep・Pysa の試作ルール／モデルは評価用でスクラッチにのみ置いた。Opengrep のバイナリ署名検証、Joern の実行は未実施。

## 5. 再現手順

```
uv run python scripts/benchmark_oss.py --out /tmp/dev-off.json --wrapper-sinks off
uv run python scripts/benchmark_oss.py --out /tmp/dev-on.json  --wrapper-sinks on
uv run python scripts/benchmark_oss.py --set heldout --out /tmp/ho-off.json --wrapper-sinks off
uv run python scripts/benchmark_oss.py --set heldout --out /tmp/ho-on.json  --wrapper-sinks on
uv run pytest tests/unit/test_wrapper_sinks.py tests/contract/test_semgrep_wrapper_sinks.py tests/integration/test_wrapper_sinks_docker.py
```
