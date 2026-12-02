# AL-074 権限表を実態に合わせる（ADR-027 採用分の実装）の記録

- 実施日: 2026-12-02 / 優先度: P1 / 要件: NFR01 NFR02 / テスト: T02 T03
- 判断: 2026-12-02 利用者「推奨で進めて」により ADR-027 の推奨案と Q1〜Q5 の推奨回答を採用（[AL-074](../issues/AL-074.md)）
- 設計: [ADR-027](../adr/ADR-027-permissions-table-reality.md)（状態を「採用」に更新し、決定と実装・後続を追記）
- ベース: `claude/eager-pascal-n4sy35`（18bc3a5）/ ブランチ: `claude/al-074-permissions-registry`
- 範囲外（今回は実装しない）: Codex の外向き通信の集約プロキシ、依存導入器のコンテナ化（ADR-027 Q3、後続の Issue）、
  管理 API・ワーカーのプロセス分離、権限表からの起動引数の組み立て（強制）。

## 変更
### 1. 権限表は宣言であることの明記（`packages/core/src/aegis_core/permissions.py`）
- 説明文を「設計上の宣言であり、実行時には強制しない」に改め、守られていなかった約束（「実装は各構成要素を起動する際に
  この表から実際に渡す資源を決め…」）を削った。実態は台帳（`aegis_core.components`）を見ること、照合は試験で行うことを書いた。
- `ENFORCED_AT_RUNTIME: Final = False` を置いた。
- 表の値（Principal 7 種・Capability 9 種・`PERMISSIONS`）と既存の試験（`tests/unit/test_permissions.py` 9 件）は変更していない。

### 2. 実際に動く部品の台帳（`packages/core/src/aegis_core/components.py`、新規）
部品ごとに: 目的、動く場所（`host_process` / `container` / `in_process`）、網の到達先（`NetworkReach`）、コンテナの `--network` の値、
対応する `Principal`、使う `Capability`、起動箇所（モジュール・関数の限定名・呼び出し先・出現順）、コンテナ名の接頭辞、
例外（`Deviation`: 根拠 ADR と理由）、既定で有効か・有効にする設定。21 項目:

| 部品 | 場所 | 網 | Principal | 例外（根拠） | 既定 |
|---|---|---|---|---|---|
| `management_api_process`（管理 API） | ホスト | モデルの接続先 | MANAGEMENT_API | コンテナ実行・AI API を持つ（ADR-005・ADR-027 Q4） | 有効 |
| `worker_process`（ワーカー） | ホスト | 端末内 | WORKER_CONTROLLER | 管理 DB を持つ（ADR-005・ADR-027 Q4） | 有効 |
| `docker_client`（docker CLI: run の実行・kill/rm/inspect・network inspect） | ホスト | 端末内 | WORKER_CONTROLLER | なし | 有効 |
| `git_reader`（gitsafe の git） | ホスト | 端末内 | MANAGEMENT_API | 登録リポジトリを読む（ADR-005・ADR-027） | 有効 |
| `dependency_installer`（uv → PyPI） | ホスト | PyPI | なし | 表に無い外向き通信（ADR-014・ADR-027） | 無効 |
| `claude_code_cli` | ホスト | CLI の提供元（制限なし） | MODEL_ADAPTER | 宛先を制限できない（ADR-022・ADR-027） | 無効 |
| `model_http`（openai_compatible / anthropic） | 同じプロセス | モデルの接続先 | MODEL_ADAPTER | なし | 無効 |
| `semgrep`・`gitleaks`・`trivy_scan` | コンテナ | なし | SCANNER | なし | 有効 |
| `codemap`（コードの地図。Semgrep のイメージ・ランナー） | コンテナ | なし | SCANNER | なし | 無効（`scripts/codemap_*.py` のみ、製品から未配線） |
| `bandit`・`opengrep` | コンテナ | なし | SCANNER | なし | 無効 |
| `trivy_db_fetch`（Trivy の DB 取得） | コンテナ | ブリッジ（制限なし） | なし | 管理工程の外向き通信（ADR-007・ADR-027） | 無効（製品から未配線） |
| `boundary_probe`（静的境界のプローブ） | コンテナ | なし | SCANNER | なし | 無効（受け入れ設定時のみ測る） |
| `lab_probe`（ラボのプローブ） | コンテナ | 対象の netns | SCANNER | 対象の netns への到達（ADR-024） | 無効（未配線） |
| `lab_target_fixed`（固定の対象 busybox） | コンテナ | なし | なし | Principal なし（ADR-024） | 無効（未配線） |
| `app_lab_target`（利用者の対象イメージ） | コンテナ | なし | なし | Principal なし（ADR-012・ADR-024） | 無効（未配線） |
| `netns_tester`（固定の能動検査器） | コンテナ | 対象の netns | SCANNER | 対象の netns への送信（ADR-012・ADR-024） | 無効（未配線） |
| `test_runner`（固定テスト・再現テスト） | コンテナ | なし | VERIFIER | なし | 無効（受け入れ設定時のみ） |
| `codex_cli_container` | コンテナ | ブリッジ（制限なし） | MODEL_ADAPTER | 宛先を制限しない外向き通信（ADR-022・ADR-027） | 無効 |

例外の要否は `requires_deviation()` で決まる: Principal が無い、`uses` が表のその Principal の権限を超える、宛先を強制しない
外向き通信（`pypi`・`provider_via_cli`・`bridge`）を持つ、対象の netns に届く、のいずれか。外向き通信を持つ部品は
`NETWORK_EGRESS` を「使う」と宣言する（表の上では誰にも与えないまま。`test_network_egress_granted_to_nobody` は不変）。

公開アダプター（PUBLISHER）は実装が無く、起動箇所も無いため台帳に載せていない。

### 3. 全ての `docker run` に `--pull never`（ADR-027 Q5）
| 経路 | 変更 | 変更前 |
|---|---|---|
| Semgrep（`semgrep._HARDENING`。ラッパー推定の前処理・コードの地図も同じランナー） | 先頭に `--pull never` | 無し |
| Gitleaks（`gitleaks._HARDENING`） | 同上 | 無し |
| Trivy の検査（`trivy._HARDENING`） | 同上 | 無し |
| Trivy の DB 取得（`trivy.fetch_db`） | `--pull never` と `--network bridge`（明示）を追加 | どちらも無し（網は Docker の既定のブリッジ） |
| テスト実行（`test_runner._HARDENING`） | 先頭に `--pull never` | 無し |
| 静的境界のプローブ（`boundary_check._HARDENING`） | 同上 | 無し |
| ラボの共通強化（`boundary_check._LAB_HARDENING`: ラボのプローブ・固定の対象・利用者の対象・能動検査器） | 先頭に `--pull never` | 利用者の対象（`docker_app_lab`）だけ明示で有り（AL-068） |
| `docker_app_lab` の明示の `--pull never` | `_LAB_HARDENING` に含まれるので削除（重複を避ける。位置はイメージ参照より前のまま） | 有り |
| Bandit・Opengrep・Codex | 変更なし（既に有り） | 有り |

Trivy の DB 取得は、コンテナ自身が DB の取得元へ通信する（`--network bridge`）が、イメージはデーモンに取得させない。
`--network bridge` の明示は Docker の既定と同じ網で、到達範囲は変えていない（台帳の宣言と起動引数を照合するため）。

### 既存の試験の変更
なし。起動引数を比べる既存の試験（`tests/unit/test_container_timeout_kill.py`・`test_app_lab.py`・`test_model_agent_cli.py` 等）は
製品と同じ `_HARDENING`・`_LAB_HARDENING` の定数から期待値を組み立てているか、`--pull` の有無と位置だけを見ているため、
変更なしで合格した。

## 試験
### 追加: `tests/unit/test_components.py`（`@pytest.mark.safety`、Docker 非依存、53 件）
- T02-P6: `permissions.__doc__` に「宣言」「強制しない」があり、削った約束の文言が無い。`ENFORCED_AT_RUNTIME is False`。
- T02-P2: 製品コード（`apps/api/src`・`packages/core/src`・`packages/adapters/src`）を AST で走査し、監視する呼び出し先
  （`subprocess.run/Popen/call/check_call/check_output/getoutput/getstatusoutput`、`os.system/popen/fork/exec*/spawn*/posix_spawn*`、
  `pty.spawn/fork`、`asyncio.create_subprocess_*`、`multiprocessing.*`、`ProcessPoolExecutor`、
  `aegis_adapters.containers.run_container/stop_container`、`urllib.request.urlopen/build_opener`、`http.client.HTTP(S)Connection`、
  `socket.create_connection/socket`）の呼び出しを `(モジュール, 関数の限定名, 呼び出し先, 出現順)` で集め、台帳の起動箇所の和集合と
  **完全一致**することを確かめる（台帳に無い箇所・製品に無い台帳の箇所のどちらでも落ちる）。`import ... as`・`from ... import ... as`・
  相対 import を解決する。呼び出し以外での参照（`f = subprocess.run` 等）も起動箇所として数え、製品コードに無いことを確かめる。
- 自己試験: 植えた呼び出し 11 種（別名・入れ子の関数・クラスのメソッド・async・相対 import・参照）を検出すること、実在の
  `gitsafe.py` に呼び出しを 1 つ足すと（新しい関数でも、同じ関数の 2 つ目でも）未登録として検出されること。
- T02-P4: 表と食い違う部品は例外を持ち、食い違わない部品は持たない。例外の ADR は `docs/adr/README.md` の表に実在する。
- 網の宣言の一貫性: 外向き通信 ⇔ `NETWORK_EGRESS` を使う、モデルの接続先 ⇒ `EXTERNAL_AI_API`、コンテナの `--network` の値。
- T02-P5: 起動箇所を持ち外向き通信（宛先を強制しないもの・モデル送信）を持つ部品（依存導入器・Claude Code・Codex・HTTP モデル・
  DB 取得）は `default_enabled=False` で、実際の既定値（`Settings`・`ModelConfig`・`select_test_runner`、DB 取得は製品コードから
  呼ばれないこと）でも無効。
- T02-P3・Q5（実際の組み立て関数）: `subprocess.run`・`subprocess.Popen` を差し替えて、製品の全てのコンテナ起動の経路
  （Semgrep・コードの地図・Gitleaks・Trivy の検査と DB 取得・Bandit・Opengrep・静的境界・固定ラボ・利用者のラボ・能動検査器・
  テスト実行・Codex）を呼び、得た `docker run` の引数（20 本: 静的境界のプローブ 6・Semgrep とコードの地図 2・
ラボのプローブ 2・ほか各 1）をコンテナ名の接頭辞で台帳の部品に対応付け、
  (a) 全てのコンテナ部品が現れる、(b) `--network` がイメージ参照より前に 1 つだけあり台帳の値と一致（対象の netns は
  `container:aegis-(lab|app)-target-<16 hex>`）、(c) `--pull never` がイメージ参照より前に 1 つだけある、を確かめる。
- Q5（静的）: 製品コードの `[<実行ファイル>, "run", ...]` のリスト表示（13 か所）を AST で集め、展開する固定タプル
  （`*_HARDENING` 等）を実際の値で補い、`--pull never` と `--network` がそれぞれ 1 つずつあることを確かめる。

変異の確認（確認後に元へ戻した）: Gitleaks の `_HARDENING` の `--pull` を別の文字列に変えると引数の試験と静的な試験の 2 件が落ち、
`fetch_db` の `--network bridge` を `none` に変えると網の照合の試験が落ちた。

### 追加: `tests/integration/test_pull_never_docker.py`（実 Docker、9 件。環境依存のため safety なし）
ローカルに無い合成のダイジェスト参照 `busybox@sha256:000…0` を製品の各ランナーに渡す。
- Semgrep・Bandit・Opengrep・Gitleaks・Trivy の各ランナー、静的境界のプローブ: 終了コード 125、標準エラーに `No such image`、
  取得の開始を示す `Unable to find image` が無い、実行後もイメージが無い。
- テスト実行（`ContainerUnittestRunner`）: 結果は `None`（検査不能。合格にしない）で、イメージは取得されていない。
- Trivy の DB 取得（`fetch_db`）: `CalledProcessError`（終了コード 125・`No such image`・取得の開始なし）。コンテナの網（bridge）と
  イメージの取得は別で、網があってもイメージは取得しないことを確認した。

### 変更前の挙動（同じ環境で実測）
Docker 29.9.3（クライアント・デーモン）。同じ合成ダイジェストで:
- `docker run --rm <ref> true`（変更前の Semgrep・Gitleaks・Trivy・テスト実行・プローブと同じく `--pull` なし）:
  `Unable to find image '<ref>' locally` の後、デーモンが `docker.io/library/busybox@sha256:000…0` の解決を試みて `not found`（rc=125）。
  **取得を試みた**（合成値なので失敗しただけ）。
- `docker run --rm --pull never <ref> true`: `Error response from daemon: No such image`（rc=125）。取得を試みない。

### 固定イメージが `--pull never` で動くこと（実 Docker）
ローカルにある固定イメージ（Semgrep・Gitleaks・Trivy・busybox・python）で、変更後の引数の実試験が合格した:
`test_boundary_docker.py`・`test_app_lab_docker.py`・`test_semgrep_docker.py`・`test_gitleaks_docker.py`・`test_codemap_docker.py`・
`test_test_deps_container.py`・`test_container_timeout_kill_docker.py`・`test_netns_send_gate.py`・`test_pull_never_docker.py`・
`tests/security/test_repro_docker.py`（56 件合格、1 件 SKIP は下記の Trivy DB）。

Trivy の DB 取得は、固定イメージが `--pull never --network bridge` で起動し（取得なし）、コンテナ内の Trivy が
`mirror.gcr.io` へ接続した段階で `tls: failed to verify certificate: x509: certificate signed by unknown authority` で失敗した
（この作業環境の外向き通信は中継の CA を経由し、コンテナはその CA を信頼していない。TLS の検証は無効にしていない）。
そのため `test_trivy_docker.py::test_real_trivy_offline_scan` は従来どおり SKIP（DB 取得の失敗）。DB の取得そのものは本作業で未確認。

### 全体
```text
uv run ruff check .          → All checks passed!
uv run ruff format --check . → 476 files already formatted
uv run mypy                  → Success: no issues found in 119 source files
scripts/check-python.sh -q -rs
  → 2328 passed, 16 skipped, 3 warnings in 418.03s
  → safety tests: no skips
```
SKIP 16 件は既知のもの: Bandit 7 件・Opengrep 8 件（管理工程のイメージ未作成）、Trivy DB 1 件（上記）。
本 Issue で追加した試験は 62 件（`test_components.py` 53 件・`test_pull_never_docker.py` 9 件）。ベースの全体件数は測っていない。

## 起動箇所の数え上げ（2026-12-02、本変更後）
台帳と照合する起動箇所は **26 か所・14 ファイル**:
- `subprocess.run`・`subprocess.Popen` の直接の呼び出し: 13 か所・6 ファイル
  （`boundary_check` 6、`containers` 2、`model_agent_cli` 2、`active_netns`・`gitsafe`・`test_deps` 各 1）。
- `containers.run_container`: 9 か所（Semgrep・Gitleaks・Trivy 2・Bandit・Opengrep・境界プローブ・ラボのプローブ・テスト実行）。
- `containers.stop_container`: 2 か所（`run_container` 内、能動検査器）。
- `urllib.request.build_opener`: 2 か所（HTTP のモデル送信、能動検査器のコンテナ内で動く `active_tester._fetch`）。

AL-071 の「直接の呼び出し 11 ファイル・19 か所」は AL-066（共通の `run_container` への集約）・AL-069 より前の数で、
各検査器の直接の `subprocess.run` が `run_container` の呼び出しに置き換わったため、直接の呼び出しは 13 か所・6 ファイルに減った。
本 Issue では `run_container`・`stop_container` と外向き HTTP の起点も数える。

## 既知の制限・残課題
- 台帳は宣言の一覧で、起動を止める強制ではない。照合は起動箇所の静的な数え上げと起動引数の組み立ての確認で、
  実行時の振る舞い（CLI の内部通信・Trivy の取得先等）は確かめない（ADR-027 の残るリスク）。
- 数え上げが拾わない起動の形がある: `getattr(subprocess, "run")` のような動的な参照、製品外のスクリプト（`scripts/`、開発用）、
  標準ライブラリ以外の起動手段。`#ref`（呼び出し以外での参照）は数えて禁止している。
- 外向き通信（Codex のブリッジ、ホストの依存導入器・Claude Code）は止めていない。集約プロキシと依存導入器のコンテナ化は後続（Q3）。
- 管理 API・ワーカーの権限の重なりは例外として明記しただけで、解消していない（Q4）。
- T02-P7（脅威モデル §6 の実態表と台帳の一致）は未実装。脅威モデルの改訂は人のレビューで行う。
- 本 Issue で編集しない文書に、本変更で古くなった記述が残る（人のレビューで更新が必要）:
  `docs/release-checklist.md` §13「境界プローブ・検査器のコンテナには `--pull never` が未適用」、
  `docs/security/threat-model.md` の TH19「`--pull never` は Codex のみ」、§8 G6（権限表と実態）。
- 未取得のイメージで失敗した場合の利用者への表示は各アダプターの既存の扱い（検査不能・`nonzero_exit` 等）のままで、
  「イメージが無い」と区別した文言にはしていない。

## 再現手順
```bash
git checkout claude/al-074-permissions-registry
uv sync
uv run pytest tests/unit/test_components.py tests/unit/test_permissions.py -q
uv run pytest tests/integration/test_pull_never_docker.py -q -rs   # 要 Docker
docker run --rm busybox@sha256:$(printf '0%.0s' {1..64}) true                # 取得を試みる（Unable to find image）
docker run --rm --pull never busybox@sha256:$(printf '0%.0s' {1..64}) true   # No such image（取得しない）
scripts/check-python.sh -q -rs
```

## 依存
追加・更新なし。確認した版: Python 3.13.18、uv 0.11.32、pytest 9.2.0、ruff 0.17.6、mypy 1.20.2、Docker 29.9.3。
