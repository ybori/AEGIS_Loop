# ADR-009 静的検査の実行隔離と対応 OS

- 状態: 修正つきで採用（2026-12-03、ADR-034 の AI レビュー）
- 注記（2026-12-02）: 決定 4「動的検査は専用 VM の境界検証が合格するまで常に拒否」は、採用済みの ADR-024（コンテナラボによる能動検査の隔離）で一部置き換えられた。動的・能動検査は `dynamic_vm` または `dynamic_container` の境界が VERIFIED のときだけ許可される（脅威モデル v2）。本 ADR の他の決定は変更しない。
- 日付: 2026-11-30
- 関連: AL-001, AL-003, AL-009, FR03, NFR01, NFR02, NFR04, ADR-005

## 背景
02-design は「実行ワーカーに管理 DB・Docker ソケット・資格情報を渡さない」「VM 境界が準備できない環境では動的機能を無効化」を要求する。対応 OS/VM 方式は未決だった。

## 決定
1. 初期の対応環境は Linux x86_64 + Docker Engine のみ（実測済みはこの組合せだけ）。他は「未検証」と表示する。
2. 静的検査（Semgrep / Trivy / Gitleaks）は、スキャナーごとの使い捨てコンテナで次の条件を必須とする。1 つでも満たせなければ実行しない。
   - `--network none`、`--read-only`、`--tmpfs /tmp`、`--cap-drop ALL`、`--security-opt no-new-privileges`
   - 資源上限 `--cpus 2 --memory 4g`（NFR04 初期値）、時間上限はジョブ管理側で 30 分
   - 入力は不変スナップショット（承認済みコミットの export）の読み取り専用マウント。出力は専用の書込み先のみ
   - 環境変数・資格情報・Docker ソケット・管理 DB をマウントしない
   - 非 root ユーザーでの実行可否は AL-009 で確認する（今回未確認）
3. コンテナを起動する主体（ワーカー制御）はホストの Docker を操作するため、スキャナーと同じ信頼レベルにはならない。ワーカー制御は固定の引数テンプレートからのみ起動し、任意コマンドや AI 出力を引数に使わない。
4. コンテナは VM 境界ではない。動的検査（ZAP・対象アプリ起動）は専用 VM の境界検証（AL-009）が合格するまで無効とし、既定値も無効とする。
5. テスト用のダミー秘密値はリポジトリに保存せず、テスト実行時に生成する（GitHub のプッシュ保護や第三者スキャナーの誤反応を避け、実在値の混入と区別するため）。

## 結果
- 今回の検証環境（Docker 29.9.3, cgroup v1）で、3 ツールとも上記条件で JSON 出力まで成功。
- 共有ホストのカーネルを使うため、カーネル脆弱性経由の脱出は防げない。リスクとして脅威モデル（AL-003）に記載する。

## 未確認事項
- rootless Docker / Podman、gVisor 等の追加境界の要否。
- VM 方式（Firecracker / QEMU / クラウド VM）の選定（AL-009）。
- cgroup v2 環境での資源上限の実測。

## 決定（2026-12-03、ADR-034 の AI レビュー。人間のレビューではない）
P0 の AI レビュー（[記録](../review/P0-ai-review-2026-12-03.md) §3、[ADR-034](ADR-034-ai-review-for-p0.md) 条件 7）の推奨に従い、次の修正をつけて採用する。番号つきの項目は規範（守るべき決まり）で、元の決定と食い違う所はこちらが優先する。各項目に、2026-12-03 にコードで確かめた状態と、直す Issue を書く。

1. **非 root**: 静的検査の検査器（Semgrep・Trivy・Gitleaks・Bandit・Opengrep）は `--user 65534:65534` で動かす（決定 2 の
   「非 root での実行可否は未確認」を置き換える）。
   - 状態: 満たしている（`packages/adapters/src/aegis_adapters/` の各検査器、起動引数は `tests/unit/test_components.py` で台帳と照合）。
2. **資源の上限は検査器ごと**: 決定 2 の `--cpus 2 --memory 4g` は上限の値とし、検査器ごとに次の値で動かす。
   Semgrep 2g・2 CPU、Trivy 4g・2 CPU、Gitleaks 512m・1 CPU、Bandit 1g・2 CPU、Opengrep 2g・2 CPU。境界プローブとテスト実行は
   `boundary_check._HARDENING`（256m・1 CPU・pids 64）。
   - 状態: 満たしている（各検査器のモジュールの起動引数）。cgroup v2 での実測は「未確認事項」のまま。
3. **`--pull never` とダイジェスト固定**: 製品が起動するすべての `docker run` に `--pull never` を付け、イメージはダイジェストで固定する（AL-052・AL-074）。
   - 状態: 満たしている（`tests/unit/test_components.py`）。
4. **必須のプローブは実測する**: `isolation.REQUIRED_PROBES` の必須プローブを、測らずに合格にしてはならない（検査不能を合格にしない）。
   - 状態: `ephemeral_cleanup` は**実装済み（AL-122、2026-12-03 統合。ADR-034 条件 4 の再レビュー待ち）**。以前は測らずに合格としていた
     （AI レビュー G3-F3）。今は `--rm` の確認用コンテナが印を書いて終了した後、デーモンに削除されたことを消さずに確かめる
     （`apps/api/src/aegis_api/boundary_check.py:169-197` の `_measure_cleanup`、`containers.py:229` の `confirm_removed`）。測れないランナーは
     UNVERIFIED（`boundary_check.py:200-209`）、残っていれば FAILED。静的境界と動的境界の両方。読み取り専用・非 root のプローブも、
     コマンドが無い・出力が無い場合は違反とする（AL-122、G7-F6）。
     **未達**: `dropped_privileges` は `id -u` が 0 以外の数字であることだけを見て（`boundary_check.py:152`）、`no-new-privileges`（NoNewPrivs）と
     capability（CapEff）を測っていない（G3-F10、low）。直す Issue は **AL-124**（TODO）。
5. **決定 4 は ADR-024 で置き換える**（2026-12-02 の注記を規範にする）: 動的・能動検査は `dynamic_vm` または `dynamic_container` の境界が
   VERIFIED のときだけ許可する。コンテナが VM ではないことの残るリスクは脅威モデル TH17 に残す。
6. **静的境界の測り直しの時機を決める**: 静的境界は API とワーカーの起動時に 1 回だけ測る（`apps/api/src/aegis_api/boundaries.py`。
   `accept_static_container_boundary` が無ければ測らない）。実行の途中・各 run の前には測り直さない。この時機を受け入れるか、測り直す時機を
   定めるかを決める。
   - 状態: **未決**。直す Issue は **AL-124**（TODO。脅威モデル §8.1 G4）。

既知の制限（レビューで見つかった low。条件には入れない）: Trivy の脆弱性 DB を取得する管理工程のコンテナ（`trivy.fetch_db`）は
`--pull never` だけで、非 root・`--cap-drop ALL`・`no-new-privileges` を付けていない（G3-F13、`packages/adapters/src/aegis_adapters/trivy.py:261`）。
Issue は起票せず、理由つきの既知の制限として記録する（ADR-034 条件 4）。理由: 信頼済みの管理工程で、検査対象をマウントせず、固定イメージ（ダイジェスト・
`--pull never`）で公式の DB だけを取得する（脅威モデル TH19）。

採否の判断はレビュー用エージェントの推奨を AI が記録したもので、人間のレビューではない（ADR-034 条件 6）。修正の Issue が統合された後も、別の新しい文脈のエージェントの再レビュー（ADR-034 条件 4）が済むまで、その項目を「満たした」とは確定しない。
