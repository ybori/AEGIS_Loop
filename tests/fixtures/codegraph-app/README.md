# codegraph-app（AL-088 / ADR-031）

コードのグラフ（データの流れ・関数の要約・解決できなかった呼び出し）と決まった問い合わせの単体試験用の合成コード。
実行しない（`ast` で構文解析するだけ）。各ファイルの `# MARK:<name>` が試験で参照する行の目印。
フレームワーク・ライブラリは import するだけで、この環境に入っている必要はない。

- ファイルをまたぐ流れ: `shop/web.py` の入口 `report`（要求パラメータ）→ `shop/helpers.py` の `build_command`（戻り値）・
  `run_report` → `shop/storage/runner.py` の危険な呼び出し（`subprocess.check_output`）
- 無害化を挟んだ双子: `report_quoted`（`shlex.quote`。経路は返り、`input_validation` の印が付く）
- 偽の経路（おとり）: `label` → `run_fixed`（危険な呼び出しへの呼び出しの辺はあるが、値は定数の引数にしか流れない。
  SQL へは束縛変数として流れる＝名前ベースの流れでは区別できない例）、`greet`（危険な呼び出しに届かない）
- デコレーターで包んだ呼び出し先: `lookup_view` → `helpers.lookup`（`@cached`）
- 動的な呼び出し（欠け）: `shop/plugins/dispatch.py`（`getattr`・`handlers[k](...)`・`importlib.import_module`・
  `*args`/`**kwargs` の転送・対応しないキーワード引数）
- 認証の印: `admin`（`@login_required`・`is_authenticated`）
