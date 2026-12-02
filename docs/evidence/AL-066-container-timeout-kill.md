# AL-066 時間切れ時に実行中のコンテナを確実に止める の記録

- 実施日: 2026-12-02 / 優先度: P0 / 要件: FR11 NFR01 NFR03 / テスト: T11 T17
- 起点: [脅威モデル改訂案 v2 §8 G13](../security/threat-model.md)（TH16 の「一部」）
- ベース: `claude/eager-pascal-n4sy35`（039832e）
- 関連: AL-038（固定テストの隔離実行）、AL-045（再現テスト）、AL-034 / ADR-024（能動検査ラボ）、AL-050（Codex の `docker kill`）
- 実装:
  - 共通部品: `packages/adapters/src/aegis_adapters/containers.py`（新規。`container_name`・`run_container`・`stop_container`・`cleanup_failure`）
  - 固定テスト・再現テスト: `apps/api/src/aegis_api/test_runner.py`（`ContainerUnittestRunner._invoke`）
  - netns 検査器: `apps/api/src/aegis_api/active_netns.py`（`run_active_probes_in_netns`。`run_active_tester_in_netns` はこれを呼ぶ）
  - 境界プローブ・ラボ: `apps/api/src/aegis_api/boundary_check.py`（`DockerRunner.run`・`DockerLabRunner.probe`・`docker_container_lab`・`docker_app_lab`）
  - スキャナー: `packages/adapters/src/aegis_adapters/{semgrep,bandit,opengrep,gitleaks,trivy}.py`（各 Docker ランナーと `trivy.fetch_db`。コードの地図 `codemap/runner.py` は `semgrep.DockerRunner` を使うため同じ修正が及ぶ）

## 1. 欠陥
製品は使い捨てコンテナを `subprocess.run([docker, "run", "--rm", ...], timeout=...)` で起動していた。時間切れのとき
`subprocess.run` が止めるのは docker クライアント（CLI のプロセス、SIGKILL）だけで、デーモン側のコンテナは動き続ける。
`--rm` はコンテナが終了したときに削除するだけなので、眠り続ける・無限ループする対象コードは残り、資源上限（CPU 1・メモリ 1g 等）を
占有し続ける。時間切れの結果は unknown / 失敗のままで判定には影響しないが、TH16（異常終了で環境が残る）の対策が欠けていた。

脅威モデル §8 G13 が挙げた 2 経路（固定テスト実行・netns 検査器）に加え、同じ書き方の経路を製品コード全体で探した
（`docker` / `"run"` / `subprocess.run` を grep）。

| 経路 | 時間切れ | 修正前 | 修正後 |
|---|---|---|---|
| `test_runner.ContainerUnittestRunner._invoke`（固定テスト・再現テスト） | 600 秒 | 名前なし・止めない | 名前付き・止める |
| `active_netns.run_active_probes_in_netns`（netns 検査器） | 300 秒 | 名前なし・止めない | 名前付き・止める |
| `boundary_check.DockerRunner.run`（静的境界プローブ） | 60 秒 | 名前なし・止めない | 名前付き・止める |
| `boundary_check.DockerLabRunner.probe`（ラボの検査器プローブ） | 30 秒 | 名前なし・止めない | 名前付き・止める |
| `boundary_check.docker_container_lab` / `docker_app_lab` の対象起動（`run -d`） | 30 秒 | 名前付き。起動が時間切れだと `try` の外で送出され `rm -f` されない | 起動を `try` に入れ、`finally` の `rm -f` が必ず走る |
| `semgrep.DockerRunner`（Semgrep・ラッパー推定・コードの地図） | 300 秒 | 名前なし・止めない | 名前付き・止める |
| `bandit.BanditDockerRunner` / `opengrep.OpengrepDockerRunner` | 300 / 900 秒 | 名前なし・止めない | 名前付き・止める |
| `gitleaks.GitleaksDockerRunner` / `trivy.DockerTrivyRunner` | 300 秒 | 名前なし・止めない | 名前付き・止める |
| `trivy.fetch_db`（DB 取得。管理工程） | 600 秒 | 名前なし・止めない | 名前付き・止める |
| `model_agent_cli.CodexCliModel`（参考にした経路） | 設定値 | 名前付き・時間切れと出力超過で `docker kill`（`--rm` で削除） | 変更なし |
| `test_deps.UvInstaller`（依存導入） | — | コンテナではなくホストの uv | 対象外 |

## 2. 修正前の再現（この環境、docker 29.9.3）
### 2.1 手動の観察
`time.sleep(120)` するテスト 1 件の合成スナップショットを、ベースのコードの `ContainerUnittestRunner(timeout=4).run()` で実行し、
マウント元がそのスナップショットのコンテナを `docker ps -a` と `docker container inspect` で数えた。

```text
修正前  outcome unknown elapsed 4.0
        after return: [('/wonderful_saha', 'running')]
        after 20s:    [('/wonderful_saha', 'running')]     ← 呼び出しが戻ったあとも動き続ける（手で rm -f して片付けた）
修正後  outcome unknown elapsed 4.5
        after return: []
        after 20s:    []
```

結果（unknown）は修正前後で同じ。修正後は停止処理の分（約 0.5 秒）だけ戻りが遅い。

### 2.2 実 Docker の試験（修正前に書いてベースのコードで実行）
`tests/integration/test_container_timeout_kill_docker.py` の 9 件を、製品コードを変える前に実行した: **9 failed**（42.39 秒）。
いずれも「呼び出しが戻った直後に、その呼び出しが起動したコンテナが残っている」（例: `assert ['clever_mclean'] == []`、
Docker が自動で付けた名前のコンテナが残る）。対象は固定テスト・再現テスト・netns 検査器・ラボの検査器プローブ・
Semgrep / Bandit / Opengrep / Gitleaks のランナー・静的境界プローブ。修正後: **9 passed**（43.73 秒）。

時間切れ以外の例外の確認として、同じファイルに 1 件を後から加えた（`test_test_runner_interrupt_leaves_no_container`）。
実際の `docker run` を起動し、4 秒後に docker クライアントを止めて KeyboardInterrupt を送出する（中断された `subprocess.run` と同じ状態）。
固定テスト実行（`test_runner.py`）だけをベースに戻して実行すると **failed**（`assert ['hardcore_mestorf'] == []`）、修正後は passed。

コンテナの見分け方は試験ごとに一意で、修正前後で同じ: マウント元が試験の一時ディレクトリの下にあるもの、または
試験が起動した対象の netns に参加している（`HostConfig.NetworkMode` が `container:<対象の名前または ID>`）もの。
同じデーモンを使う他の処理のコンテナとは混ざらない。試験の後片付けで残ったものを `rm -f` する（修正前の再現で漏らさないため）。

### 2.3 Docker 非依存の試験
`tests/unit/test_container_timeout_kill.py`（35 件、safety）を、新しい共通部品だけを置いて製品コード 8 ファイルをベースに戻した状態で実行した:
**29 failed / 6 passed**。合格した 6 件は共通部品だけを試す件（名前の形式 1 件、`--name` の無い argv を拒む 4 件、docker が無いとき
unknown のまま待たない 1 件）。修正後: 35 passed。

## 3. 変更
### 3.1 共通部品（`aegis_adapters/containers.py`）
- `container_name(purpose)`: `aegis-<用途>-<uuid4 の 16 進 32 桁>`。用途は `[a-z][a-z0-9-]{0,31}` の固定語だけ（製品では
  `test`・`tester`・`probe`・`lab-probe`・`semgrep`・`bandit`・`opengrep`・`gitleaks`・`trivy`・`trivy-db`）。対象リポジトリ・AI 出力から作らない。
- `run_container(argv, name, *, timeout, input=None, check=False)`: argv が `<runtime> run ... --name <name> ...` であることを確かめて
  （違えば ValueError、何も起動しない）、従来と同じ `subprocess.run(argv, input=..., capture_output=True, text=True, timeout=..., check=...)`
  を実行する。**時間切れ・その他の例外（中断を含む `BaseException`）のときだけ** `stop_container` を呼び、元の例外をそのまま送出する。
  正常に戻った場合は何も追加で呼ばない。
- `stop_container(binary, name)`: `docker kill <name>` → `docker rm -f <name>` → `docker container inspect <name>` で
  「No such container」になったことを確かめる。`--rm` の自動削除と重なって削除中の間は残って見えるため、`CLEANUP_TIMEOUT`（15 秒）まで
  0.2 秒おきに `rm -f` と確認を繰り返す。docker 呼び出しはそれぞれ 15 秒まで（全体でおよそ 1 分まで）。docker を実行できない・確認が
  別のエラーになる場合は待たずに理由を返す。存在しない名前は成功扱い（`kill` の失敗は無視し、確認で判断する）。
- 停止を確かめられなかったとき: 理由（`still_present:<状態>`・`inspect_failed`・`docker_error:<例外名>`）を元の例外に注記し
  （`cleanup_failure(exc)` で読める）、ロガー `aegis.containers` に WARNING で記録する。**時間切れ・例外の扱いは呼び出し側のまま**で、
  停止の成否によって合格になる経路は無い。

### 3.2 各経路
- argv は従来の固定テンプレートの `--rm` の直後に `--name <名前>` を加えただけ（`--rm` は残す）。他の引数・順序は変えていない。
- 呼び出し側の結果の扱いは変えていない:
  - テスト実行: 時間切れ・OSError は従来どおり `None` → unknown（停止の失敗はログ）。
  - netns 検査器: 時間切れは従来どおり `NetnsTesterError("tester timed out")`。停止を確かめられなければ
    `"tester timed out; container cleanup failed: <理由>"`（所見なしとは扱わない）。
  - 境界プローブ: 時間切れは従来どおり不合格（`probe timed out` / `timeout`）。停止を確かめられなければ詳細に `; container cleanup failed: <理由>` を添える。
  - スキャナー・DB 取得: 従来どおり `TimeoutExpired` を送出し、各アダプターが従来の失敗結果（`timeout` 等）にする。
- ラボの対象（`docker run -d --rm --name aegis-lab-target-…` / `aegis-app-target-…`）は元から名前付き。起動の `subprocess.run` を
  `try` の中へ移し、起動が時間切れ・失敗でも `finally` の `docker rm -f <名前>` が走るようにした（例外の型・送出は従来どおり）。
- Codex の経路（`model_agent_cli`）は変更していない（既に名前付きで `docker kill` し、`--rm` で削除される）。既存の試験
  `test_codex_timeout_kills_container` が `kill` 1 回だけを確かめているため、共通部品への置き換えは別 Issue で扱う。

### 3.3 既存の試験への影響
既存の試験は 1 件も変更していない。argv を完全一致で確かめる既存の試験（`test_model_agent_cli.py` の Codex の argv）は変更のない経路で、
テスト実行・検査器の argv を確かめる既存の試験（`test_test_runner_shadowing.py`、`test_repro_runner.py`、`test_test_deps.py`、
`test_image_pinning.py`）は「イメージ以降が一致」「特定の引数を含む」の形のため、`--name` の追加でそのまま合格した。

## 4. 試験
| ファイル | 件数 | マーカー | 内容 |
|---|---|---|---|
| tests/unit/test_container_timeout_kill.py | 35 | safety | docker の代役（呼び出しを記録するシェル）で: 名前の一意性・形式・用途の検証、`--name` の無い argv の拒否、固定テスト・再現テスト・検査器・静的境界プローブ・ラボのプローブ・5 種のスキャナー・DB 取得の時間切れで同じ名前の `kill`→`rm -f`→`inspect` だけが呼ばれること、時間切れの結果が従来どおり（unknown・NetnsTesterError・不合格・TimeoutExpired）、中断（KeyboardInterrupt）でも止めて例外を送出、停止を確かめられないとき（残る・確認が失敗）に unknown のままログ・例外・詳細に理由、正常終了の argv が従来の固定テンプレートに `--name` を加えただけで停止処理を呼ばないこと、ラボの対象の起動が時間切れでも `rm -f` |
| tests/integration/test_container_timeout_kill_docker.py | 10 | なし（Docker 必須。既存の実コンテナ試験と同じ扱い） | 実 Docker で、時間切れ（4 秒）より長く眠るコンテナを製品の経路で起動し、呼び出しが戻った直後にそのコンテナが残っていないこと: 固定テスト・再現テスト（python 固定イメージ）、netns 検査器（応答しない対象の netns に参加）、ラボの検査器プローブ、Semgrep / Bandit / Opengrep / Gitleaks のランナーと静的境界プローブ（busybox 固定イメージで `sleep`）。加えて固定テスト実行の中断（KeyboardInterrupt）でも残らないこと |

Trivy の検査ランナーと DB 取得は、固定の引数がイメージの後ろに付くため実 Docker で眠らせられず、代役の試験だけで確かめた。

## 5. 全体の結果
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 447 files already formatted / `uv run mypy`: Success（117 ファイル）
- `scripts/check-python.sh -q -rs`: 下記 §5.1。
- 版: Python 3.13.18、ruff 0.17.6、mypy 1.20.2、docker 29.9.3。新しい依存の追加なし（標準ライブラリの `uuid`・`logging` のみ）。

### 5.1 check-python.sh
- **2028 passed / 16 skipped**、"safety tests: no skips"（311.96 秒）。新しい試験 45 件（代役 35 件・実 Docker 10 件）を含む。
- skip の内訳: Bandit のイメージ未構築 7 件、Opengrep のイメージ未構築 8 件、Trivy の DB 取得失敗 1 件（この環境のプロキシ。
  TLS 検証は無効化していない）。いずれも safety マーカーではなく、ベースと同じ。
- 途中の全体実行で、停止の失敗をログで確かめる代役の試験 2 件が、他の試験が先にログのマスク処理（`logging_redaction`）を
  有効にした順序でだけ失敗した（コンテナ名が `[REDACTED:high_entropy]` に置き換わり、試験が名前の一致を求めていたため）。
  試験をログの理由（`not confirmed removed after TimeoutExpired: <理由>`）で確かめる形に直した（製品コード・マスク処理は変更なし）。

## 6. 既知の制限
- 停止は `docker kill` / `rm -f` / `container inspect` で行うため、デーモンが応答しない・docker を実行できない場合は止められない。
  その場合も判定は unknown / 失敗のまま（合格にしない）で、理由をログ（と検査器・境界プローブでは結果の詳細）に残す。
- ログのマスク処理（`logging_redaction`）は 16 進 32 桁を含むコンテナ名を高エントロピーの値として伏せる（実測:
  `container [REDACTED:high_entropy] not confirmed removed after TimeoutExpired: still_present:running`）。ログから停止できなかった
  コンテナの名前は分からない（`docker ps --filter name=aegis-` で探せる）。マスク処理は弱めていない。
- `subprocess.run` の時間切れ・例外より前（起動の作成要求の途中）に docker クライアントが止まった場合、デーモンが作成だけを終えて
  起動されないコンテナ（Created 状態）が理論上残りうる。停止処理は名前で `rm -f` するため、確認の時点で作成済みなら消える。
  確認より後に作成が完了する競合は試験で再現していない。
- プロセスが SIGKILL 等で停止処理の前に終わった場合（API・ワーカーの強制終了）は、この変更では止められない。起動時の孤児の
  清掃（TH16 の既存対策）は run を failed にするだけで、名前付きコンテナの掃除はしない（`aegis-` で始まる名前で探すことはできる）。
- 停止処理は時間切れのあと最大でおよそ 1 分かかりうる（docker 呼び出し 1 回 15 秒まで）。
- Codex の経路は従来どおり `docker kill` だけ（`--rm` による削除と、残っていないことの確認はしていない）。
