# AL-117 run の寿命（再起動時の終端化・残留環境の清掃・実行時間の上限・取消の停止）の記録

- 実施日: 2026-12-03 / 優先度: P0 / 要件: NFR03 NFR04 NFR12 / テスト: T17 T24
- 起点: AL-101（ADR-034 の AI レビュー）G2 の G2-F4・G2-F5・G2-F6（medium）、G2-F7・G2-F8・G2-F9（low）、
  G3 の AL-066 の指摘 G3-F4・G3-F5（medium）・G3-F6（low）
- ベース: `claude/al-114-registration-boundary`（a182e41。AL-114 が検査ワーカーに足した必須の `allowed_roots` はそのまま）
- 依存の追加: なし（標準ライブラリの `fcntl`・`contextvars` と既存の SQLAlchemy / Alembic だけ）
- 実装:
  - `apps/api/src/aegis_api/migrations/versions/0009_run_worker_lease.py`（新規）・`db/models.py`（`RunLease`）。
    番号 0007（AL-116）・0008（AL-119）は他の Issue が使うので 0009 にした。この枝の土台には 0007・0008 が無いため
    `down_revision` は "0006" のまま。統合時に "0008" へ付け替える
  - `packages/core/src/aegis_core/components.py`（起動箇所の台帳。新しい `stop_container` の呼び出しを登録し、置き換えた `subprocess.run` を外した）
  - `apps/api/src/aegis_api/runs.py`（比較交換の `transition`、印を見る `reap_orphans`、`heartbeat`、取消のやり直し）
  - `apps/api/src/aegis_api/lifecycle.py`（新規。`workspace`・`startup_cleanup`・`RunWatch`）
  - `apps/api/src/aegis_api/scan_worker.py`・`verify_worker.py`・`main.py`・`cli.py`・`routes/repairs.py`
  - `packages/adapters/src/aegis_adapters/containers.py`（`scope`・`ContainerScope`・`list_aegis_containers`、`stop_container(env=)`）
  - `packages/adapters/src/aegis_adapters/model_agent_cli.py`（`run_cli` の中断時の後始末、Codex の停止の確認）
  - `apps/api/src/aegis_api/boundary_check.py`（ラボの対象の停止の確認）

## 1. 指摘ごとの確認と修正

指摘はすべてコードで確かめてから直した（修正前のコードでの確かめ方を併記）。

| 指摘 | 修正前（コードで確認） | 修正後 |
|---|---|---|
| G2-F5 孤児清掃は serve の起動時だけ・queued も倒す・生きているワーカーの run も倒す | `main._reap_orphans_on_start` → `runs.reap_orphans` が `ACTIVE`（queued を含む）を全部 failed。`cli.cmd_worker` は清掃しない（docstring で明記）。`test_reap_is_idempotent_and_skips_terminal` は作ったばかりの queued が倒されることを前提にしていた | 表 `run_leases`（`run_id`・`worker_id`・`heartbeat_at`）。取り出し（`claim_run`）と同じトランザクションで印を作り、実行中は `RunWatch` が 10 秒（`runs.HEARTBEAT_INTERVAL`）ごとに更新。`reap_orphans` は policy_check・running・normalizing で印が 120 秒（`runs.LEASE_TTL`）より古い・無い run だけを、比較交換（状態が同じで、新しい印が無いときだけ）で failed にする。serve とワーカーの起動時（`lifecycle.startup_cleanup`）とワーカーの巡回ごとに呼ぶ |
| G2-F4・G3-F5 再起動時に残留環境を記録・停止・清掃しない | 作業ディレクトリは `finally` の `rmtree` だけ（SIGKILL・停電で残る）。起動時にコンテナも作業ディレクトリも見ない | `lifecycle.workspace` が作業ディレクトリを作る前に `<名前>.lock` に `flock` を取り、終わるまで持つ。起動時の清掃は、ロックを取れた作業ディレクトリ（持ち主のプロセスが居ない）を見つけ、そのディレクトリをマウントしている `aegis-` のコンテナ（`list_aegis_containers` で `ps` と `inspect` のマウント元）を `stop_container`（kill → rm -f → 確認）で止め、ディレクトリとロックを消す。それぞれ `runtime.container_cleanup`・`runtime.workspace_cleanup`（対象の run / repair の ID）として監査に残す。docker が使えなければ `runtime.container_cleanup`（error、`docker_unavailable`）を残し、ディレクトリ（対象のソースの写し）は消す |
| G2-F6 `max_runtime_sec` と実行中の停止条件が効かない | `stop_reasons` は `campaign.py` だけが使う。検査器はそれぞれ固定の 300〜900 秒 | 静的検査は検査器の前ごとと最後の検査器の後に `_stop_check`（`safety.stop_reasons` で実行時間の上限・ポリシーの失効や取消・境界・登録を再評価し、run に紐付いた版の取消・プロジェクトの無効化・対象パスのすり替えも見る）。該当すれば次の検査器を動かさず、結果を取り込まずに failed（`max_runtime_exceeded` / `stopped_by_policy`）、理由は監査 `run.stop`（denied）。上限は run の版と最新の版の短い方。各コンテナの時間切れは `containers.scope(deadline=...)` で固定の上限と残り時間の短い方（尽きていれば起動しない）。再検証も検査器の前ごと・固定テスト・再現テスト・判定の前に確かめ、止めたら判定を記録せず `RepairError("verify_stopped")`（API 422）、run は failed（検査中）/ blocked（未開始） |
| G2-F7 取消が検査器を止めない | `_scan_all` は全検査器を最後まで動かし、取消は normalizing の比較交換で初めて気づく | 検査器の前ごとに状態を読み直し（`expire_all` して最新を読む）、canceled なら止める（監査 `run.stop`、`cancel_requested`）。`RunWatch` が取消・他者による終端化を見つけると、その run の範囲（`ContainerScope`）で動いているコンテナを `stop_all` で止め、以後の起動を拒む |
| G2-F8 `runs.transition` が比較交換でない | ORM の値を書き換えるだけ（`WHERE status` なし）。読み込み後に終端化されると終端不変トリガーで 500 | `UPDATE runs ... WHERE id=:id AND status=:src` と件数の確認。負けたら `RunConflict`（監査も書かない）。`cancel` は読み直して最大 3 回やり直し、終端済みなら `RunConflict` → API 409 `run_terminal` |
| G2-F9 ワーカーの run は `ended_at == started_at` | `process_queued` が 1 回だけ `clock()` を読み、全遷移に使う | 遷移・停止条件ごとに `clock()` を読む（`execute_run` は `clock` を受け取れる。渡さなければ従来どおり `now` に固定）。終端の `ended_at` は `max(now, started_at)`（CHECK 制約 `time_order` を保つ） |
| G3-F4 Codex のコンテナが中断で残る | `run_cli` は時間切れと出力超過でだけプロセスグループを止め `on_abort`（`docker kill` だけ、確認なし） | `run_cli` は `try/finally`: 時間切れ・出力超過以外で抜ける（KeyboardInterrupt 等）ときもプロセスグループを止め `on_abort` を呼び、元の例外を送出（後始末の失敗で隠さない）。Codex の `on_abort` は `stop_container(runtime, name, env=scrubbed)`（kill → rm -f → 確認、失敗は警告） |
| G3-F6 ラボの対象は `rm -f` だけ | `finally` で `rm -f`（結果を見ない。`TimeoutExpired` が元の例外を隠しうる） | `_remove_lab_target` → `stop_container`（例外を出さない）。確かめられなければ警告 |

### 作業ディレクトリの持ち主をロックで決める理由
- コンテナには名前（`aegis-<用途>-<uuid>`）しかなく、ラベルは無い。名前の接頭辞だけで消すと、同じデーモンを使う別のデータディレクトリ
  （別の利用者・並行する試験）や、生きている別のプロセス（serve の再起動中に検査しているワーカー）のコンテナまで止めてしまう。
  起動の argv にラベルを足すと、既存の safety 試験（「argv は従来の固定テンプレートに `--name` が加わるだけ」）を変えることになるので避けた。
- 検査器・固定テスト・再現テストのコンテナは必ず作業ディレクトリをマウントするので、マウント元で持ち主の作業ディレクトリが分かる。
- 作業ディレクトリが生きているかは DB の印ではなく `flock` で決める。持ち主のプロセスが落ちればカーネルがロックを外すので、時計や期限に
  依らず、serve で動く再検証（DB に実行中の run を確定しない）にも同じ仕組みが効く。ロックは作業ディレクトリより先に取り、清掃はディレクトリが
  あるものだけを見る（ディレクトリの無いロックファイルは 1 時間より古いものだけ消す）。ロックファイルのシンボリックリンクは辿らない（`O_NOFOLLOW`。
  確かめられないものは消さない）。

## 2. 試験

新しい試験はすべて `pytestmark = pytest.mark.safety`（実 Docker の 1 件も AL-115 に合わせて付ける）。合成リポジトリ・決定的な
検査器・docker の代役（`tests/lifecycle_support.py`。`run` は PID を書いて眠り、`kill` はその PID を止める）だけを使う。

| ファイル | 内容 | 件数 |
|---|---|---|
| `tests/integration/test_run_lifecycle.py`（新規） | T24: 印の切れた run だけを倒す（ワーカーの起動・期限の前後・serve の再起動中の検査・実行中の印の更新・queued を倒さない）、残った作業ディレクトリと「そのディレクトリをマウントしているコンテナだけ」の停止と監査、docker が無いとき、静かな起動では何も書かない、検査中の作業ディレクトリは消さない、ロックのリンクを辿らない。T17: 上限・最後の検査器での時間切れ・失効・取消（ポリシー）・取消（run）で次の検査器の前に止める、コンテナの時間切れは残り時間まで、取消で動いているコンテナを止める。比較交換・競合に負けた取消は 409・遷移ごとの時刻・取り出し時の印 | 22 |
| `tests/integration/test_verify_worker_lifecycle.py`（新規） | 再検証の上限・失効で止め、判定を残さない（run は failed / blocked）。上限の内側なら従来どおり verified | 3 |
| `tests/unit/test_run_lifecycle_containers.py`（新規） | 残り時間で時間切れ・固定の上限は超えない・残りが無ければ起動しない・`stop_all` で止めて以後は拒む・範囲の外は不変。`run_cli` の中断でプロセスグループを止めて `on_abort`、Codex の中断・時間切れで kill → rm -f → 確認。ラボの対象の確認の失敗は警告し元の例外を保つ | 10 |
| `tests/integration/test_run_lifecycle_docker.py`（新規、実 Docker） | 残った作業ディレクトリをマウントした busybox（固定ダイジェスト）のコンテナを起動時の清掃が止めて消し、生きている作業ディレクトリのコンテナは残す | 1（safety。この環境で実行し passed、skip なし。docker 29.9.3） |

### 既存の試験の変更（古い誤った動作を前提にしていた箇所だけ）
- `tests/integration/test_runs_api.py::test_reap_is_idempotent_and_skips_terminal`: 作ったばかりの **queued** の run が倒されることを
  確かめていた（G2-F5 の 3 つ目の誤り）。T24 が求めるのは孤児の終端化で、順番待ちの run の破棄ではない。queued・印の新しい実行中・終端済みは
  倒さず、印の無い実行中だけを倒し、2 回目は何もしない（冪等）ことを確かめるように直した（確かめる範囲は増えた）。
- `tests/integration/test_backup.py::test_b16_restore_in_separate_process_then_serve`: 「queued のまま復元された run は起動時に清掃される」
  （`run.reap` が監査にある）を確かめていた。同じ理由で、queued の run は倒されず queued のまま残り、`run.reap` が無いことを確かめるように
  直した（ADR-025 T20-B16 の「起動時の検査（孤児 run 清掃を含む）を通る」はそのまま満たす）。
- `tests/unit/test_container_timeout_kill.py::test_lab_target_start_timeout_still_removes_target`: 後始末が `rm -f` **だけ**であることを
  確かめていた（G3-F6 の誤り）。kill → rm -f → 残っていないことの確認（`assert_cleaned`）まで呼ぶことを確かめるように強めた。
- `tests/unit/test_opengrep_wiring.py::test_scan_worker_drops_opengrep_duplicates_of_semgrep`: `_scan_all` の戻り値が
  （結果, 停止の理由）になったので、呼び出しを分解に合わせた（停止の確認を渡さないので理由は空であることを足した。重複除去の確認は不変）。
- 起動箇所の台帳（`aegis_core.components`、`tests/unit/test_components.py` が製品コードと突き合わせる）: 試験は変えず、台帳を製品コードに
  合わせた。`docker_client` に `ContainerScope.stop_all`・`lifecycle._remove_containers` の `stop_container` を足し、ラボの対象の
  `rm -f`（`docker_container_lab`・`docker_app_lab` の 2 つ目の `subprocess.run`）を `_remove_lab_target` の `stop_container`
  （`lab_target_fixed` に登録、`app_lab_target` と共用）に、Codex の `_kill_container` の `subprocess.run` を `stop_container` に置き換えた。
  コンテナの起動の argv（`docker run` の固定テンプレート 14 件）は変えていない。
- `tests/agent_cli_support.py`（試験部品）: 偽の docker が `rm` と `container inspect` に答える（Codex の停止の確認がすぐ終わる。
  既存の `kills()` の記録は変えない）。

### 結果（この環境）
2026-12-03、この worktree で実行（全体の試験は他の作業と機械を共有するため回していない）。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 628 files already formatted /
  `uv run mypy`: Success: no issues found in 128 source files
- 関連する試験（変更したモジュールを読み込む試験ファイル、Docker を使わないもの）: 1407 件中 1404 passed・3 failed。
  失敗は `test_b16`（上の変更前）、`test_opengrep_wiring`（戻り値の分解）、`test_components`（台帳の登録）で、上のとおり直した。
- 直した後の再実行: `test_run_lifecycle`・`test_run_lifecycle_docker`・`test_verify_worker_lifecycle`・`test_run_lifecycle_containers`・
  `test_runs_api`・`test_backup`・`test_components`・`test_opengrep_wiring`・`test_db_migrations`・`test_backup_schema_exact`・
  `test_backup_schema_unicode_ws`: 226 passed。`test_container_timeout_kill`・`test_model_agent_cli` を含む AL-117 の試験: 125 passed
- 実 Docker（docker 29.9.3）: `test_container_timeout_kill_docker`・`test_codex_container_docker`・`test_boundary_docker`: 15 passed、
  `test_run_lifecycle_docker`: 1 passed（skip なし）

## 3. 既知の制限
- 起動時の清掃の対象は、作業ディレクトリをマウントしているコンテナだけ。境界プローブ（60 秒）・Codex（中断・時間切れで止める）・
  ラボの対象（製品に未配線）は、プロセスが SIGKILL された場合に残りうる（それぞれの時間切れで終わる。ラボの対象は `sleep` 系の固定コマンド
  ではないので残りうる）。
- 生存の印の期限（120 秒）の間は、落ちたワーカーの run は実行中に見える（期限の後の巡回・起動で倒す）。作業ディレクトリとコンテナは
  ロックで判断するので再起動時にすぐ消す。
- 監視スレッドの印の更新が期限より長く止まった（DB の長い待ちなど）ワーカーの run は孤児として倒され、ワーカーの次の比較交換が失敗して
  結果は捨てられる（fail-closed。誤って合格にはならない）。
- 再検証は API の要求の中の 1 トランザクションで動く（G2 Q2）。その間は他の書き込みが待つので、途中のポリシーの取消は確定できない
  （失効と時間の上限は効く）。再検証の取消 API は無い。再検証の run の遷移の時刻は従来どおり開始時刻に固定（G2-F9 は静的検査ワーカーの指摘）。
- SIGTERM を例外に変える処理（G3-F5 の任意の提案）は入れていない。止められたプロセスの後始末は次の起動時の清掃で行う。
- ロックは `fcntl.flock`（POSIX）。作業ディレクトリをネットワークファイルシステムに置く構成は想定しない。
