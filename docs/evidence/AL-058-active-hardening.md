# AL-058 能動検査ライブラリの宛先固定・送信ごとの停止判定・排他リース の記録

- 実施日: 2026-12-02 / 優先度: P0 / 要件: FR13 FR19 NFR01 NFR12 / テスト: T17 T28
- 起点: [AL-054 独立再レビュー](AL-054-independent-review.md) の M-1・M-2・M-3・L-1（2026-12-01、PR #6。このブランチの基点には未収録）
- 設計: ADR-012、ADR-024（[追記 2026-12-02](../adr/ADR-024-container-isolation-for-active-testing.md)）
- ベース: `claude/al-056-active-reverify-unreachable`（a317d17）
- 能動検査は引き続き API・CLI に配線していない（`run_unattended_active_audit` はライブラリとテストからのみ呼ばれる）。
- 実装:
  - ラボの型: `packages/adapters/src/aegis_adapters/active_lab.py`（新規。`ActiveLab`・`checked_run`・`require_lab`・例外 2 種）
  - 連続検査: `packages/adapters/src/aegis_adapters/active_campaign.py`
  - 再検証: `packages/adapters/src/aegis_adapters/active_reverify.py`
  - 停止判定: `packages/core/src/aegis_core/campaign.py`（`CampaignLimits.sends_per_check`、`campaign_step(lease_held=)`）
  - 境界の必須プローブ: `packages/core/src/aegis_core/isolation.py`（`ProbeName.NETNS_LOOPBACK_ONLY`）
  - 境界プローブ・ラボ: `apps/api/src/aegis_api/boundary_check.py`（IP と構造で測る、`AppLab.boundary_status`/`run_probes`、`docker_host_ips`）
  - 静的境界の測定: `apps/api/src/aegis_api/boundaries.py`（ホストの IP を渡す）
  - リース: `apps/api/src/aegis_api/active_lease.py`（新規。`TargetLeaseStore`・`TargetLease`）
  - 無人実行: `apps/api/src/aegis_api/active_worker.py`
  - テスト専用の代役ラボ: `tests/fixtures/vulnlab/inprocess_lab.py`（新規。`InProcessTestLab`、127.0.0.1 限定）

## 欠陥と修正前の再現
再現はベース（a317d17）を `git archive` で取り出し、`PYTHONPATH` でそのコードを読み込んで実行した（手順は末尾）。
修正後は同じシナリオを新しい API で実行した。

| 指摘 | 修正前（a317d17） | 修正後 |
|---|---|---|
| M-1 宛先がラボと結び付いていない | ラボではないループバックの代役を `base_url`、`boundary_status=lambda: VERIFIED`、`tester` 省略 → 代役が **7 件** の攻撃ペイロード付き要求を受信（`/search?q=%22%3E%3Csvg%2Fonload%3Dalert%28AEGIS…%29%3E` など） | `base_url=` は `TypeError`（引数が無い）。URL 文字列を `lab=` に渡しても `TypeError`。代役の受信 **0 件** |
| M-2 停止判定が反復の間だけ | `max_total_requests=1`・500 spec → **500 件** 送信（`requests_sent=500`）。反復の途中（50 件目）で境界を FAILED → その反復の残り **50 件** を送信 | 送信 **1 件**（`requests_sent=1`）。50 件目の直前に境界を失う最悪の位置で、失ってから送ったのは **10 件**（その束の残り。既定の束 10 件）で、次の束の前に `boundary_not_verified` で停止 |
| M-3 リースが排他でない | 同じ `active_leases` を渡した 2 スレッドが検査器の中で `Barrier(2)` に同時に到達、両方 `acquired=True`、共有表は `{}` | 2 スレッドで `acquired` は `[False, True]`、検査器の中の待ち合わせは成立しない（`met=[False]`） |
| L-1 ホスト到達プローブが Linux で素通り | 対象を `--network bridge` で起動 → `no_host_loopback`: **合格**、`no_cloud_metadata`: **合格**（全体 FAILED は外部プローブの失敗だけによる） | 同じ網で `netns_loopback_only`・`no_host_loopback`・`no_cloud_metadata`・`no_external_network` が全て不合格。`--network none` の正しいラボは全プローブ合格で VERIFIED |

L-1 の実測（実 Docker、`check_dynamic_container_boundary` の各プローブの合否）:

```text
修正前 bridge failed   {'no_external_network': False, 'no_host_loopback': True,  'no_cloud_metadata': True,  'dropped_privileges': True, 'egress_pinned_to_target': True, 'ephemeral_cleanup': True}
修正前 none   verified {'no_external_network': True,  'no_host_loopback': True,  'no_cloud_metadata': True,  ...}
修正後 bridge failed   {'netns_loopback_only': False, 'no_external_network': False, 'no_host_loopback': False, 'no_cloud_metadata': False, 'dropped_privileges': True, 'egress_pinned_to_target': True, 'ephemeral_cleanup': True}
修正後 none   verified {'netns_loopback_only': True,  'no_external_network': True,  'no_host_loopback': True,  'no_cloud_metadata': True,  ...}
```

busybox 内での事前確認: `--network none` では `/proc/net/dev` が `lo` だけ、`/proc/net/route` は見出し行だけ、
`wget http://172.17.0.1:1/` は `Network is unreachable`。`--network bridge` では `eth0` と既定経路（`default via 172.17.0.1`）があり、
同じ `wget` は `Connection refused`（＝ホストが応答している）。

## 変更
### M-1 送信元をラボに結び付ける
1. `aegis_adapters.active_lab.ActiveLab`（`runtime_checkable` な Protocol）: `boundary_status() -> BoundaryStatus` と
   `run_probes(specs) -> ActiveRunResult` の 2 つだけを持つ。宛先 URL は無い。
2. `run_active_campaign(lab=…)`・`reverify_active_fix(baseline_lab=…, candidate_lab=…)`・`run_unattended_active_audit(lab=…)` に変更し、
   `base_url`・`baseline_url`・`candidate_url`・`tester`・`boundary_status` の引数を削除した。境界は送るラボそのものを
   送信の束の前ごとに測る。`require_lab` が URL 文字列や片方のメソッドしか無いオブジェクトを `TypeError` で拒否する。
3. 製品の実装は `boundary_check.AppLab`: `boundary_status()` は自分の `runner`（対象の netns）と `port` で
   `check_dynamic_container_boundary` を測り、`run_probes()` は同じ `target_name`・`port` で `run_active_probes_in_netns` を呼ぶ。
   以前の `AppLab.base_url`（ホストの網から送る検査器に渡す使い方を招く）は削除した。
4. 同じプロセス（ホストの網）から送る既定の検査器を製品の入口から外した。同じプロセスから送る代役は
   テスト専用の `tests/fixtures/vulnlab/inprocess_lab.InProcessTestLab` だけ（宛先は 127.0.0.1 限定、製品コードから import
   しないことを試験で確かめる）。`run_active_probes` 自体は netns 内の検査器のソースとして残る（コンテナ内で実行される）。
5. `checked_run`: ラボの結果が渡した spec の範囲外の送信や、渡した数を超える送信を含めば `LabContractError`、
   到達を返さない結果（所見のリストだけ）は `TypeError`。
6. 再検証は各側の送る直前にそのラボの境界を測り、VERIFIED でなければ送らずに `LabBoundaryNotVerifiedError`
   （判定を返さないので PASS にならない）。再検証の送信も束（`DEFAULT_SENDS_PER_CHECK`）ごとに測り直す。

### M-2 停止判定を送信の束の前ごとに
- `run_active_campaign` は 1 反復（specs を 1 巡）を束に分け、束の前ごとに「ラボの境界をいま測る・停止要求・時計・リース」を
  `campaign_step` で判定する。束の大きさは `min(sends_per_check, 送信上限の残り)`。
- `CampaignLimits.sends_per_check`（既定 `DEFAULT_SENDS_PER_CHECK=10`）。`effective_sends_per_check()` で 1〜`MAX_SENDS_PER_CHECK=25`
  に丸める（大きすぎる値で判定を間引けない。0 以下は 1）。
- `requests_sent` は「ラボに渡した（送ってよいとした）数」で数える（実送信数はこれ以下）。ラボが何を返しても上限を超えない。
- 送信ごとではなく上限付きの束にした理由: 製品のラボでの送信は、対象の netns に参加する使い捨てコンテナ 1 つで束ねて行う。
  送信ごとに判定するとコンテナ 1 つ/送信と境界の測定（プローブのコンテナ 6 つ）/送信になる。この環境の実測
  （`AppLab`、合成アプリ）で、境界の測定 1.20〜1.33 秒、10 件の送信 1.13〜1.15 秒（各 3 回）。
- 保証の範囲: 送信数は `max_total_requests` を超えない。境界・停止要求・ポリシー・リースの変化は、次の束の前に反映される。
  変化してから送るのは、その時点で送信中の束の残り（高々 `sends_per_check - 1`、測定の直後に失われた場合は高々 `sends_per_check`）。
  1 件の時間切れは 5 秒なので、1 束は最長でおよそ `sends_per_check × 5` 秒（＋おとり）。
- `campaign_step` に `lease_held`（既定 True）を追加し、偽なら `CAMPAIGN_LEASE_HELD` で止める。

### M-3 排他リース
- `aegis_api.active_lease.TargetLeaseStore(root)`: `<root>/active-<sha256(target_id) 先頭 40 桁>.lock` に
  `fcntl.flock(LOCK_EX | LOCK_NB)` を取る。取れなければ `None`（`CAMPAIGN_LEASE_HELD` で開始しない）。
  同じ `run_key` でも保持中なら取れない（同じ実行の二重起動も同時実行にしない）。
- 保持者のプロセスが落ちればカーネルが解放する。期限（`expires_at`）は保持者の停止条件で、
  `TargetLease.held(now)` が偽になれば次の束の前に止まる。期限切れでも他者は奪わない（奪うと送信中の束と重なりうる）。
- ロックファイルは削除しない。取得直後と `held()` で、開いているファイルとパスが同じ実体（dev, inode）かを確かめる
  （消された・差し替えられた場合は保持していないとみなす）。ディレクトリは 0700、ファイルは 0600・`O_NOFOLLOW`。
  対象 ID はハッシュにしてファイル名に使う（パスの注入なし）。記録する内容（対象・実行キーのハッシュ、pid、時刻）は診断用で判定に使わない。
- `run_unattended_active_audit` は `leases: TargetLeaseStore` を必須にし（表 `Mapping` を渡すと `TypeError`）、期限 =
  `max_runtime_sec + 10 分` で取得し、`with` で必ず解放する。`AuditOutcome.active_leases` は削除した。
- `aegis_core.campaign.acquire_lease`/`release_lease`（純粋な表の変換）は残し、「排他ではない」ことを docstring に明記した
  （既存の `tests/unit/test_campaign.py` はそのまま合格）。

**DB ではなくファイルロックにした理由**: (1) 能動検査は API・CLI に配線しておらず、`run_unattended_active_audit` は DB セッションを
受け取らないライブラリ関数。DB でリースを持つには、テーブル追加（`db/models.py` とマイグレーション 0007）とセッションの配線が要る。
並行して他の作業が DB のモデル・マイグレーションを変更しうるため、この Issue では触らない判断をした。
(2) `flock` は 1 回のシステムコールで原子的に取得でき、スレッド（別々に開いたファイル）・プロセスの両方で排他になり、
保持者の死で自動的に解放される。DB の期限付きリースは期限まで残骸が残り、期限での奪取は送信中の束と重なりうる。
(3) Linux x86_64 だけを対象とする（README）。データディレクトリはローカルの FS を前提にする（NFS 等では `flock` の意味が変わる。既知の制限）。
能動検査を API に配線するときに、DB（ADR-010 の規約に沿ったテーブルと一意制約）へ移すかを改めて決める。

### L-1 境界プローブを IP と構造で測る
- 新しい必須プローブ `netns_loopback_only`（`DYNAMIC_CONTAINER` と `STATIC_CONTAINER` の両方）: `/proc/net/dev` のインターフェースが
  `lo` だけ、`/proc/net/route` に経路が 1 つも無い（既定経路を含む）、`/proc/net/ipv6_route` があれば `lo` 以外の経路が無い。
  読めない・見出しが無いなど確かめられなければ違反（fail-closed）。
- `no_host_loopback`: `ip route` に既定経路があれば違反。さらに `172.17.0.1`（常に）と `docker network inspect bridge` で得た
  ゲートウェイへ IP で `wget` し、出力が `Network is unreachable` でなければ違反（接続成功・`Connection refused`＝相手が応答・
  時間切れ・名前解決の失敗はどれも違反）。IP は `ipaddress.IPv4Address` で検証してからシェルに埋め込む。
- `no_cloud_metadata`: `169.254.169.254` へ IP で同じ判定。
- `no_external_network`: RFC 5737 の文書用アドレス `192.0.2.1`（実在のホストではない。経路がある網では時間切れで違反）へ同じ判定。
  加えて `example.com` の取得が成功すれば違反（名前での取得は違反の検出だけに使い、失敗を合格の根拠にしない）。
- `AppLab` は起動時に `docker_host_ips()` を持ち、境界の測定に渡す。静的境界の測定（`boundaries.measure_static_boundary`）も渡す。

## 試験
safety マーカーは repo の方針どおり、Docker を要しない試験に付けた（Docker の試験は環境依存のため付けない）。

| ファイル | 件数（前→後） | マーカー | 内容 |
|---|---|---|---|
| tests/unit/test_active_campaign_stops.py | 新規 19 | safety | M-2: 上限 1・500 spec で 1 件、6 通りの大きさで上限を超えない、反復の途中の境界喪失・束の送信中の境界喪失（失ってから送るのは束の残りだけ）・停止要求・ポリシー失効・リース喪失で次の束の前に停止、束の大きさの丸め（4 通り）、束ごとの測定回数、範囲外・過多の送信を返すラボは `LabContractError` |
| tests/unit/test_active_lab_binding.py | 新規 12 | safety | M-1: 3 つの入口に URL・検査器・境界コールバックの引数が無い、レビューの再現（`base_url`・URL 文字列のラボ）で代役の受信 0、境界が VERIFIED でない（3 通り）ラボからは 1 件も送らない、メソッドの欠けたラボを拒否、`AppLab` は `ActiveLab` で `base_url` を持たない、`AppLab` の測定と送信が同じ対象・同じポート、製品コードに同じプロセスの既定検査器・代役ラボの import が無い |
| tests/unit/test_active_lease.py | 新規 13 | safety | M-3: 送信中の 2 本目を拒否（`max_inside=1`）、レビューの Barrier 再現が成立しない、同じ run_key の二重保持なし、16 スレッドの競争で 1 つだけ、4 プロセス（spawn）の競争で 1 つだけ、保持プロセスの異常終了で解放、期限で保持者が止まり他者は奪わない、期限切れで連続検査が `campaign_lease_held` で停止、ロックファイル削除で保持を失う、対象 ID をパスに使わない、置き場所が使えなければ `LeaseStoreError`、不正な引数、表を渡すと `TypeError` |
| tests/unit/test_boundary_probe_cmds.py | 新規 11 | safety | L-1: プローブの固定コマンドを /bin/sh と wget・ip の代役で実行。「経路が無い」だけが合格、拒否・時間切れ・名前解決の失敗・取得成功・既定経路は違反、DNS だけ止まり IP で出られる網は違反、IP を使い名前を使わない、不正なホスト IP の拒否（5 通り）、/proc を読めなければ違反、動的・静的の両方で netns プローブの不合格が境界を落とす |
| tests/unit/test_boundary_check.py | 15→19 | safety（既存） | ホストを IP で測る（動的・静的）、検出したホスト IP、netns に経路・インターフェースがあれば不合格 |
| tests/unit/test_isolation.py | 17→21 | safety（既存） | 動的・静的コンテナ境界で `netns_loopback_only` が必須（結果が無ければ UNVERIFIED）。既存の静的境界の必須プローブごとのパラメータ化（欠落・不合格）にも `netns_loopback_only` が加わり 2 件増えた |
| tests/integration/test_active_campaign.py | 7→7 | safety（既存） | ラボを渡す形に変更（下記） |
| tests/integration/test_active_reverify.py | 12→18 | safety（既存） | ラボを渡す形に変更（下記）。追加: 修正前のラボの境界が VERIFIED でない（3 通り）・修正後のラボが FAILED → 送らずに例外、束ごとの測定で途中の喪失後は送らない、URL 文字列は拒否 |
| tests/integration/test_active_worker_e2e.py | 3→3 | safety（既存） | ラボとリースの置き場所を渡す形に変更（下記） |
| tests/integration/test_boundary_docker.py | 3→4 | なし（実 Docker） | `--network none` のラボが VERIFIED かつ `netns_loopback_only` 合格、**`--network bridge` の設定ミスのラボは VERIFIED にならず `netns_loopback_only`・`no_host_loopback` が不合格**（新規）、静的境界も VERIFIED |
| tests/integration/test_app_lab_docker.py | 4→4 | なし（実 Docker） | `AppLab` をそのまま無人実行・再検証に渡す形に変更（下記） |

### 既存の試験の変更（何を変え、何を弱めていないか）
いずれも「任意の URL・境界のコールバック・検査器を渡す」という、今回直した危険な使い方で書かれていたため、同じ性質を
ラボのオブジェクトで確かめる形に直した。アサーションは弱めていない（強めたものは明記）。

1. `test_active_campaign.py`（全 7 件）: `base_url=lab.base_url, boundary_status=…` を `lab=InProcessTestLab(lab.base_url, …)` にした
   （テスト専用の代役ラボ。境界の値はこれまでと同じ関数を返す）。
   - `test_campaign_stops_immediately_when_boundary_lost_midway`: 以前は「境界の問い合わせ 2 回が VERIFIED → 2 反復後に停止
     （`iterations == 2`）」を確かめていた。測定が束の前ごとになったため、同じ入力（最初の 2 回だけ VERIFIED）で
     「3 回目の測定で停止・送ったのは 2 束（20 件）だけ・反復の途中なので `iterations == 0`」を確かめる形にした。
     以前は境界を失うまでに 2 反復（256 件）送れたが、いまは 20 件で止まることを確かめる（強めた）。
   - `test_campaign_marks_reach_unknown_for_list_only_tester` → `test_campaign_rejects_lab_without_reach_info`: 所見のリストだけを
     返す検査器は、以前は「到達不明として数え、全到達とみなさない」だった。送信上限の判定にも送信の記録が要るため、
     いまは `TypeError` で止め、2 反復目を送らないことを確かめる（全到達とみなさない点は同じで、続けて送らない分強い）。
     `CampaignResult.sends_reach_unknown` は常に 0 になるため削除した。
2. `test_active_reverify.py`: `baseline_url=`/`candidate_url=` を `baseline_lab=`/`candidate_lab=` の代役ラボにした。
   URL ごとに挙動を変える `tester` を渡していた 5 件（一部届かない 3 件・再生数の不一致・1 本も送らない）と所見だけの検査器の 1 件は、
   同じ挙動をするラボのサブクラス（`PartialReachLab` など）にした。判定のアサーションは変えていない。
   `test_still_exploitable_with_partial_reach_stays_fail` は、以前は同じ対象を `base_url + "/"` という別の URL にして検査器に
   見分けさせていたが、いまは修正後側に `PartialReachLab` を渡すだけになった（アサーションは同じ）。
3. `test_active_worker_e2e.py`: `base_url`・`boundary_status`・`active_leases={}` を、代役ラボと `TargetLeaseStore(tmp_path)` にした。
   `test_lease_blocks_second_run_on_same_target` は、以前は表 `{"proj-A": "someone-else"}` を渡していた（表は排他にならない）。
   いまは別の実行キーで実際にリースを取得・保持した状態で開始しないことを確かめる。
4. `test_app_lab_docker.py`: 境界の測定を `lab.boundary_report()`（同じ対象・同じポート）に、無人実行を `lab=lab`・
   `leases=TargetLeaseStore(…)` にした（以前は `base_url=lab.base_url` と、別に組み立てた境界コールバック・netns 検査器を渡していた）。
   加えて、全送信が届いたことと、束ごとに実ラボで 2 回以上測ったことを確かめる（強めた）。
   届かない対象の再検証は、以前は URL の文字列で netns 検査器のポートを切り替えていた。いまは「境界は実ラボで測り
   （VERIFIED）、送信は同じ netns の待ち受けていないポートへ」というテスト専用のラボ（測定後に対象が落ちた状況の代役）を
   修正後側に渡す。アサーション（`candidate_unreachable` で unknown）は同じ。
5. `test_boundary_check.py::test_container_lab_failed_if_host_reachable`: 偽ランナーで違反とみなす部分文字列を
   `host.docker.internal` から `172.17.0.1` にした（プローブが名前ではなく IP を使うため）。アサーションは同じ（FAILED）。
6. `test_boundary_docker.py`: 既存の実 Docker の 2 件に `host_ips=docker_host_ips()` を渡した（検出したゲートウェイも測る）。

## 結果（この環境で実行）
環境: Python 3.13.18、uv 0.11.32、Docker 29.9.3、固定イメージ `python:3.13-slim`（`sha256:168d3a5d…`）・`busybox:1.37.0`
（`sha256:a7dbc319…`）。依存の追加なし（`fcntl`・`ipaddress` は標準ライブラリ）。

| 項目 | 結果 |
|---|---|
| `uv run ruff check .` / `uv run ruff format --check .` / `uv run mypy` | 合格（mypy: 115 ファイルで問題なし） |
| 能動検査・境界の試験（上表 11 ファイル 131 件、実 Docker 8 件を含む） | 全件合格 |
| `scripts/check-python.sh -q -rs`（全体、修正前 a317d17、AL-056 の記録） | 1634 passed / 16 skipped |
| `scripts/check-python.sh -q -rs`（全体、修正後） | 1704 passed / 16 skipped、"safety tests: no skips"（261.63 秒。収集は 1650→1720 件: 追加 72 件・改名で消えた 2 件（`test_campaign_marks_reach_unknown_for_list_only_tester`・`test_tester_without_reach_info_is_rejected`）。どの試験も削除・SKIP にしていない） |

SKIP 16 件は修正前後で同じ: Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得の失敗 1 件
（この環境のプロキシの証明書による。TLS 検証は無効にしていない）。いずれも safety マーカーではない。

### 検出力確認（ミューテーション、実施後に元へ戻した）
関連する 11 ファイル（unit 7・integration 4、138 件。最後の変異は試験の追加後で 140 件。実 Docker の境界の試験を含む）を、1 つずつ壊したコードに対して実行した。どの変異も 1 件以上の試験で検出された。

| 変異 | 失敗した試験 |
|---|---|
| 停止判定を反復の先頭だけにする（修正前の粒度） | 17 件 |
| 束を送信上限の残りで切らない | 5 件 |
| リースの喪失を判定に渡さない | 2 件 |
| ラボの型を確かめない（URL 文字列を通す） | 3 件 |
| 再検証で境界を測らずに送る | 5 件 |
| リースで `flock` を取らない | 7 件 |
| リースの期限を見ない | 2 件 |
| ホストを名前（host.docker.internal）で測る（修正前） | 3 件 |
| `netns_loopback_only` を必須から外す | 1 件（`test_container_boundaries_require_loopback_only_netns`。この変異を見逃したため試験を追加した） |
| 名前解決の失敗も「経路が無い」と数える | 2 件 |

## 既知の制限
- `ActiveLab` は Protocol なので、呼び出し側が自前の実装（例えばホストの網から送るもの）を書けば渡せる。型の実行時検査は
  メソッドの有無だけを見る。防いでいるのは「既定値・渡し忘れ・別のラボで測った境界の流用」で、意図して境界を偽る実装は防げない
  （製品の実装は `AppLab` だけで、代役は tests/ にだけ置くことを試験で確かめている）。API に配線するときは `AppLab` に限定する。
- 停止判定は送信ごとではなく束（既定 10・最大 25）ごと。状態が変わってから、その時点で送信中の束の残りは送られる（上の「保証の範囲」）。
  `sends_per_check=1` にすれば送信ごとに判定する（送信ごとに境界の測定とコンテナ 1 つ）。既定値が送信ごとではないため、
  AL-058 の受入基準「次の送信の前に止まる」は未完了のままにした（送信上限だけは厳密）。
- リースはローカルの FS 上の `flock`。NFS 等では保証しない。期限は保持者側の停止条件で、生きたまま止まった保持者は
  プロセスが終わるまで同じ対象の他の実行を止める（同時実行より安全側）。リースの置き場所は呼び出し側が渡す
  （配線時は `settings.data_dir / "leases"` を想定。未配線）。
- `no_external_network` は名前（example.com）の取得も試す（成功なら違反）。名前解決は外部の DNS への問い合わせになりうるが、
  `--network none` では経路が無いため送られない。
- この環境の Docker は IPv6 が無効で、`/proc/net/ipv6_route` が存在しない。IPv6 の経路があれば違反とする分岐は実 Docker では確かめていない
  （コマンドの組み立てだけ）。
- ホストへの IP の確認は Docker のブリッジのゲートウェイ（172.17.0.1 と検出したもの）だけ。ホストの他のアドレスは個別に測らないが、
  経路が 1 つも無いこと（`netns_loopback_only`）で全ての宛先への到達が無いことを確かめる。
- AL-054 の L-2（`--pull never`・マウント元の制限）と、プローブ用 busybox のダイジェスト固定（AL-052）はこの Issue の範囲外。

## 再現
```bash
# 修正前の再現（ベースを取り出して読み込む）
git archive a317d17 | tar -x -C <空のディレクトリ>
PYTHONPATH=<空>/packages/core/src:<空>/packages/adapters/src:<空>/apps/api/src uv run python <再現スクリプト>
# 修正後
uv run pytest tests/unit/test_active_campaign_stops.py tests/unit/test_active_lab_binding.py \
  tests/unit/test_active_lease.py tests/unit/test_boundary_probe_cmds.py
uv run pytest tests/integration/test_boundary_docker.py tests/integration/test_app_lab_docker.py
```
再現スクリプトは、M-1 がループバックの代役（`http.server`、127.0.0.1）を `base_url` にした無人実行、M-2 が数えるだけの検査器での
`max_total_requests=1`・500 spec と途中での境界喪失、M-3 が同じ表を共有する 2 スレッドと `threading.Barrier(2)`、L-1 が
`--network bridge` と `--network none` で起動した使い捨ての対象への `check_dynamic_container_boundary`（上の表の値）。

> 追記（2026-12-02）: 停止判定の粒度は AL-069 で改めた（停止要求・時間・ポリシー失効・リース・送信上限は送信ごと、境界の再測定は束ごと）。[AL-069 の記録](AL-069-stop-granularity.md)。
