# ADR-024 能動検査の隔離を VM 必須からコンテナラボにも広げる

- 状態: 採用（2026-12-01 利用者決定）
- 日付: 2026-12-01
- 関連: AL-034, AL-035, AL-036, AL-009, ADR-012, ADR-009, FR19, FR20, FR21, NFR01
- 変更する決定: ADR-012（能動検査の隔離は VM 必須）

## 背景
ADR-012 は能動検査・ファジングの隔離に専用 VM（Firecracker/QEMU 等）を必須とした。
本番相当の実行環境（claude.ai のクラウドコンテナ、`/dev/kvm` 無し）には VM 隔離が無く、
能動検査が常に無効のままだった。利用者は「自分のアプリを実際に攻撃して穴を確かめる」能動検査を求めた。

## 決定
能動検査の隔離方式に「コンテナラボ」(`BoundaryKind.DYNAMIC_CONTAINER`) を加える。VM も将来の選択肢として残す。

- 対象アプリを `--network none` で起動し、固定の検査器を**対象の network namespace だけ**に参加させる
  （`--network container:<target>`）。この netns からは外部・ホスト管理面・クラウドメタデータへ到達できず、
  対象アプリ（ループバックの固定ポート）にだけ届く。
- 開始前に境界プローブ（外部不可・ホスト不可・メタデータ不可・権限降格・使い捨て・宛先が対象に固定）が
  **全て成功したときだけ** VERIFIED。1 つでも欠ければ能動検査は無効（ADR-012 の「境界未確認なら不実行」を踏襲）。
- 送信も判定も固定ツール（`active_tester`）が行う。AI の出力・任意 URL をペイロード/コマンド/宛先にしない。
- スコープ B（自己所有・隔離複製）限定、スコープ C は不可、という ADR-012 の範囲は不変。

## VM との差（既知リスク）
- コンテナはホストカーネルを共有するため、カーネル脆弱性による脱出耐性は VM より弱い。
  本方式は「対象アプリを壊して穴を探す」用途で、ネットワーク到達は対象のみに固定される。
  より強い分離が要る対象には VM 方式（EGRESS_PINNED_TO_TARGET を満たす実 VM）を将来提供する。
- 低減策: cap-drop ALL・no-new-privileges・非 root(65534)・read-only・pids/memory/cpu 上限・使い捨て(--rm)・
  境界喪失時の即停止（ADR-012 の常時強制の壁を維持）。

## 実測（この環境）
- 実 Docker で `check_dynamic_container_boundary` が VERIFIED（外部・ホスト・メタデータ不可、対象のみ到達）。
  `tests/integration/test_boundary_docker.py`。
- 固定検査器 `active_tester` は合成アプリ（`tests/fixtures/vulnlab`）の既知 8 脆弱性（8 クラス）を 8/8 検出、
  安全な双子に誤検出 0。`tests/integration/test_active_tester_vulnlab.py`。詳細は AL-034 の証跡。
- 無人オーケストレーション（AL-037）: リース→境界確認→計画/総当たり→連続検査→確認済み SARIF を
  一本に配線。`tests/integration/test_active_worker_e2e.py`。
- 利用者提供イメージの隔離起動（`docker_app_lab`、ビルドなし・読み取り専用マウント）と netns 内の
  固定検査器（`run_active_tester_in_netns`）で、実 Docker の一気通しが合格。`tests/integration/test_app_lab_docker.py`。

## 採らない選択肢
- VM 必須のまま: この環境では能動検査が永久に無効。利用者の要求を満たせない。
- ネットワーク名前空間を共有せず対象をホストに晒す: 宛先固定が崩れるため不可。
