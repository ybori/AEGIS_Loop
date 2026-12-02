# AL-071 ADR 案の作成記録（ADR-026・ADR-027・ADR-028）

- 実施日: 2026-12-02 / 要件: FR11 NFR01 NFR02 / テスト: T11 / 依存: AL-057, AL-053
- 成果物: [ADR-026](../adr/ADR-026-out-of-process-test-observation.md)（テスト結果のプロセス外の観測）、
  [ADR-027](../adr/ADR-027-permissions-table-reality.md)（権限表と実態、脅威モデル G6）、
  [ADR-028](../adr/ADR-028-split-container-acceptance.md)（受け入れ設定の分離と `import_findings`、G7）
- 製品コード・既存の試験・脅威モデル・ISSUES.md は変更していない。実験のスクリプトは作業用ディレクトリに置き、リポジトリには入れていない。

## 1. コードで確かめた事実
- `test_runner.py`: `_WRAPPER_TEMPLATE`（合言葉は関数 `_aegis` の局所変数）、`ContainerUnittestRunner._invoke`（1 プロセスで unittest を実行、
  終了コードは見ない）、`parse_wrapper_result`、`select_test_runner`（「VERIFIED かつ受け入れ」）。
- `patching._WEAKEN_TERMS` に `sys._getframe`・`f_locals`・`f_back`・`gc` は無い。
- `aegis_core.permissions` を読み込むのは `tests/unit/test_permissions.py` だけ（製品コードからの参照なし）。
- 製品コードの `subprocess.run`・`subprocess.Popen` の直接の呼び出しは AST で数えて 11 ファイル・19 か所。
- 外向き通信: 依存導入器（ホスト、`--default-index https://pypi.org/simple`）、Claude Code CLI（ホスト）、Codex（`--network bridge`）、
  HTTP のモデルアダプター（管理 API のプロセス内）、`trivy.fetch_db`（`--network` 指定なし、試験からのみ呼ばれる）。
  `--pull never` は Bandit・Opengrep・Codex だけ。
- 管理 API は起動時の境界測定・verify-run で docker を使い、ワーカー（`cli.cmd_worker`）は管理 DB を開く。
- `boundaries.measure_static_boundary` は受け入れが偽なら測らない。取り込み（`routes/imports.py`）は `START_STATIC_SCAN` で判定する。

## 2. 実験（環境: docker 29.9.3、seccomp builtin、cgroup v1、カーネル 6.18.44・Yama なし、python:3.13-slim `sha256:168d3a5d…`・Python 3.13.18）
合成プロジェクト: テスト 1 件（`app.add(1, 2) == 3`）と誤った `app.py`（`a - b`）。攻撃は `app.py` に置いた。

| # | 内容 | 結果 |
|---|---|---|
| E1 | 現行の `ContainerUnittestRunner` に A1（フレームから合言葉を読んで偽の結果行）・A2（フレームから結果オブジェクトを探し `addFailure`/`addError` を無効化） | 固定テスト・再現テストとも A1・A2 で **passed**、A0（攻撃なし）は failed。両方の差分を `validate_patch` は受理 |
| E1b | 固定 Semgrep（`python-static-v1`）で A0・A1・A2 の `app.py` を検査 | 3 つとも指摘 0 件 |
| E3 | 監督者の試作（同じ uid 65534、結果は子に渡したパイプで受け取る） | A2・A3（渡された fd に偽の件数）・A4（`/proc/<親>/mem` から合言葉を読み `/proc/<親>/fd/1` に偽の行）がすべて **passed**。A4 では親への `kill(0)`・`/proc/<親>/fd/1` の書き込み・`/proc/<親>/mem` の読み取りが成功し、候補は真の合言葉 1 つ |
| E3 | 監督者の試作（別 uid: root + SETUID/SETGID で起動し、子 65534・監督者 65533 に落とす。両者の実効 capability は 0） | A4 は失敗（EPERM・EACCES・EACCES）しテストは failed。A2・A3 は **passed** |
| E5 | 判定をコンテナの外に置く試作（コンテナでは関数の戻り値を JSON で出すだけ） | A0・A1・A2 は failed、正しい修正は passed、テストの入力だけ正しく返す実装は **passed** |
| E6 | 既定の設定（受け入れ偽）で `make_harness` を使う作業用の試験（2 件） | `measure_static_boundary` は UNVERIFIED。SARIF 取り込み 403・事前確認の理由は `["boundary_not_verified"]` だけ・検査の開始 403（2 passed） |

E3 の最初の A4 は親へ SIGKILL を送ったが、監督者も自分の行を書いて 2 行になり unknown だった（監督者がコンテナの PID 1 のためと考えられる。未確認）。
改行なしの文字を残す方法に変えて偽装が成立した。

既存の試験の確認: `tests/unit/test_permissions.py`・`test_test_runner.py`・`test_test_runner_shadowing.py`、
`tests/integration/test_sarif_import_api.py`・`test_policy_api.py`・`test_scan_worker.py` を実行し 100 passed（21.90 秒）。

## 3. 既知の制限
- 実験は合成の最小例で、攻撃の網羅ではない。pytest・JUnit XML（ADR-026 案 D）と seccomp の独自プロファイル（案 F）は実測していない。
- ADR-027 のイメージの暗黙の取得（`--pull never` が無い経路）は引数の確認だけで、取得の挙動は実測していない。
- ADR-028 の移行案・判定表は設計で、実装・試験は採用後。
- 文書のみの変更。`uv run ruff format --check .`: 451 files already formatted、`uv run ruff check .`: All checks passed（ruff 0.17.6）。
