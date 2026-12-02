# AL-069 能動検査の停止判定の粒度（送信ごとの判定と束ごとの境界再測定） の記録

- 実施日: 2026-12-02 / 優先度: P1 / 要件: FR13 NFR12 / テスト: T17 T28
- 依存: AL-058（[記録](AL-058-active-hardening.md)）。判断: 2026-12-02 利用者「推奨で進めて」（推奨案の採用）
- 設計: ADR-024（[追記 2026-12-02 AL-069](../adr/ADR-024-container-isolation-for-active-testing.md)）
- ベース: `claude/eager-pascal-n4sy35`（426fd31）/ ブランチ: `claude/al-069-stop-granularity`
- 能動検査は引き続き API・CLI に配線していない（`run_unattended_active_audit` はライブラリとテストからのみ呼ばれる）。

## 目的
AL-058 の未達基準「次の送信の前に止まる」。AL-058 の時点では、停止条件（境界の再測定・送信上限・停止要求・時間・
ポリシー失効・リース）を送信の束（既定 10 件、1〜25）の前ごとにだけ確かめており、状態が変わってから、その束の残りは
送られた。推奨案（採用）: コンテナを起動しない軽い判定は送信ごと、境界の再測定（プローブのコンテナを起動する）は束ごと。

## 修正前の再現と修正後
同じ入力を、ベース（426fd31 を `git archive` で取り出し `PYTHONPATH` で読み込む）と修正後で実行した（送らずに数えるだけの
代役ラボ、100 spec、既定の束 10 件。手順は末尾）。

| シナリオ | 修正前（426fd31） | 修正後 |
|---|---|---|
| 13 本目を送った直後に停止要求 | **20 本**送信（境界の測定 3 回） | **13 本**（14 本目の前で停止、測定 2 回） |
| 4 本目を送った直後にリース喪失 | **10 本**（測定 2 回） | **4 本**（測定 1 回） |
| 1 本ごとに 7 秒進む時計、時間上限 60 秒 | **10 本**（`timeout`） | **9 本**（63 秒の時点で 10 本目の前に停止） |
| 1 本ごとに 7 分進む時計、ポリシーの期限 60 分 | **10 本**（`policy_expired`） | **9 本** |

境界の喪失は、修正前後とも束の前の測定で検知する（変更なし。下の「境界喪失の検知遅れ」）。

## 設計
### 判定の粒度
| 判定 | いつ | コンテナの起動 |
|---|---|---|
| 隔離境界の再測定（`lab.boundary_status()`） | 束（既定 10 件、`sends_per_check` を 1〜25 に丸める）の前ごと | あり（プローブ 6 つ） |
| 送信上限・停止要求・時間上限・ポリシー失効・リース | 束の前ごと **＋ 束の中の各送信の直前** | なし |

送信ごとの判定は `campaign_step` を、束の前に測った境界の値・いまの時計・停止要求・リース・それまでの許可数で呼び直す
（`active_campaign._SendGate`）。止まるべきなら、その送信も束の残りも送らずに `CampaignResult` を返す（停止理由は
その判定の理由。束の途中で止まったときは境界の測り直しをしない）。

### ラボとの受け渡し（`may_send`）
- `ActiveLab.run_probes(specs, *, may_send)`: ラボは各送信の直前（送る spec が決まった後、要求を出す前）に
  `may_send(spec)` を呼び、偽ならその spec も残りも送らずに、それまでの結果を返す。送っていない spec は `sends`
  （AL-056 の到達の記録）にも所見にも載らない。
- `active_lab.checked_run` が `may_send` を包む: 許可は渡した束の範囲（同じ spec は渡した数まで）に限る（範囲外の問い合わせは
  `LabContractError`）。一度拒否したら以後は上流に問わずに拒否する。結果の `sends` が許可した送信の範囲（多重集合）を
  超えれば `LabContractError`（問い合わせを無視して送ったラボ・拒否された送信を報告するラボを使わない）。
- `requests_sent` は「許可した数」（AL-058 では「ラボに渡した数」）。実際の送信数はこれ以下で、送信上限はこの数で数える。
  束は送信上限の残りでも切るため、送信数が `max_total_requests` を超えないことは変わらない。
- 再検証（`active_reverify`）は上流の判定なし（常に許可）で `checked_run` を通る（契約の確認だけ受ける）。境界は従来どおり束ごと。

### 製品のラボ（`AppLab` → `run_active_probes_in_netns`）: コンテナは束ごとに 1 つのまま
コンテナ内の検査器はホストへ呼び返せないため、標準入出力で 1 本ずつ許可を受け渡す。

1. `docker run --rm -i …（強化設定）… --network container:<対象> <固定イメージ> python -B -c <固定の起動部>`。
   起動部は標準入力の 1 行目（バイト数）と続く検査器のソースを読んで実行する（`sys.stdin.buffer` だけを使う）。
   以前の `python -B -` はソースを標準入力の終端まで読むため、その後の標準入力を許可の受け渡しに使えない。
2. 検査器（`run_active_probes(..., may_send=_may_send)`）は各送信の直前に、nonce 付きの問い合わせ行
   （`AEGIS_ACTIVE_SEND_<16 桁> ` ＋ spec の JSON）を出し、標準入力から 1 行読む。`1` なら送り、それ以外（`0`・終端）なら
   送らずに結果行（従来どおり nonce 付き）を出して終わる。
3. ホストは問い合わせ行ごとに spec を読み（形が崩れていれば `NetnsTesterError`、渡していない spec・渡した数を超える
   spec も `NetnsTesterError`）、`may_send(spec)` を呼ぶ。拒否なら `0` を書いて標準入力を閉じる。
4. 結果の `sends` が許可した送信の範囲を超えれば `NetnsTesterError`。`may_send` が例外を出せば、クライアントを止めて
   例外を伝える（送らない）。
5. 時間上限（既定 300 秒、呼び出し全体）は `threading.Timer` で docker のクライアントを止める（従来の
   `subprocess.run(timeout=)` と同じく、止めるのはクライアント）。クライアントが止まると検査器の標準入力が閉じるため、
   次の問い合わせで送信が止まる（コンテナの確実な停止は AL-066 の範囲）。

**この方式を選んだ理由**: (a) 送信ごとにコンテナを起動する（`docker run` を 1 本ごと）と、1 本ごとに起動の時間が
かかり、束を設けた理由（AL-058 の実測）が失われる。(b) 送信ごとに `docker exec` する方式は、検査器と おとり
（ssrf の LocalCanary）を同じプロセスに保てず、長く動くコンテナの管理（名前・停止）も要る（AL-066 と重なる）。
(c) 束の spec を 1 本ずつ標準入力で渡す方式は、検査器の駆動部を作り直すことになる。ここで採った「検査器が問い合わせ、
ホストが 1 行で答える」方式は、既存の `run_active_probes` に `may_send` を 1 つ足すだけで、同じプロセス内の代役
（`InProcessTestLab`）とコンテナ内の検査器が同じ停止の経路を通る。

### 境界喪失の検知遅れ（既知の制限ではなく採用した設計）
境界の喪失は次の束の前の測定で分かる。喪失してから送るのは、喪失が起きた束の残り（測定の直後に失われた場合は高々 1 束 =
`sends_per_check` 本、既定 10 本）。時間にすると高々 1 束の送信時間（1 本の時間切れ 5 秒 × 束の大きさ ＋ おとり）。
送信上限は境界と独立に厳密で、喪失後の送信も `max_total_requests` を超えない。間隔を詰めたい対象は `sends_per_check`
を小さくする（1 で送信ごとに測る。送信ごとにプローブのコンテナ 6 つを起動する）。

### 変更したファイル
- `packages/adapters/src/aegis_adapters/active_tester.py`: `run_active_probes(..., may_send=None)`（各送信の直前に呼ぶ）。
- `packages/adapters/src/aegis_adapters/active_lab.py`: `ActiveLab.run_probes(specs, *, may_send)`、`SendGate`、
  `checked_run(lab, specs, may_send=None)`（許可の範囲・拒否の固定・結果の照合）。
- `packages/adapters/src/aegis_adapters/active_campaign.py`: `_SendGate`（送信ごとの `campaign_step`）、束の途中の停止、
  `requests_sent` を許可数で数える。
- `apps/api/src/aegis_api/active_netns.py`: 起動部 `_BOOT`、問い合わせ行と許可の受け渡し（`subprocess.Popen`）、
  `may_send` 引数、結果の照合。
- `apps/api/src/aegis_api/boundary_check.py`: `AppLab.run_probes(specs, *, may_send)`（`may_send` を渡すだけ。起動・検証は変更なし）。
- `packages/core/src/aegis_core/campaign.py`・`apps/api/src/aegis_api/active_worker.py`・`active_lease.py`: コメント・docstring のみ。

## 試験
safety マーカーは repo の方針どおり、Docker を要しない試験に付けた（実 Docker の試験は環境依存のため付けない）。
先に試験を書き、実装前（ベースのコード）に、新規・追加した試験と関連の既存試験を走らせて 37 件が失敗することを確かめた
（実装前から合格したのは、引数の形に依らない時間切れの試験など）。

| ファイル | 件数（前→後） | マーカー | 内容 |
|---|---|---|---|
| tests/unit/test_active_stop_granularity.py | 新規 26 | safety | k 本目の直後の停止要求でちょうど k 本（k=1,3,9,10,11,19,25,37。束の途中は次の送信の前、束の切れ目は次の束の判定で）、リース喪失・時間上限・ポリシー失効で束の途中の次の送信の前に停止（測定 1 回）、送信上限の厳密さ（6 通り）、束を超えて許可を求めるラボ、境界の再測定は束ごと（35 spec×2 反復で測定 9 回・送信ごとの判定 70 回、束の中は同じ 1 回の測定）、測定の直後の喪失で喪失後の送信が 1 束以下、束の途中で止めたときの到達・所見の記録（送っていない spec は unreached にも所見にも入らない）、問い合わせを無視するラボ・束の外の spec を問うラボ・拒否された送信を報告するラボは `LabContractError`、拒否後は許可しない、上流の判定なしでも許可は束の範囲 |
| tests/integration/test_netns_send_gate.py | 新規 9 | safety | Docker の代役（固定イメージの後ろの `python …` を同じ Python で実行）で、製品の起動部・検査器・ホスト側の手順をそのまま動かす。許可した k 本（0,1,3,7）だけが 127.0.0.1 の数えるサーバに届き、拒否の後は問い合わせも送信も無い、判定なしなら全部送る、届かない送信は許可した spec だけ記録、許可していない送信を書く結果は `NetnsTesterError`、応答しない検査器は時間切れで `NetnsTesterError`、判定の例外で送らずに例外を伝える |
| tests/unit/test_active_campaign_stops.py | 19→19 | safety（既存） | 代役ラボを `may_send` を問う形にした。束ごとの停止を前提にしていた 3 件を強めた（下記） |
| tests/integration/test_active_campaign.py | 7→10 | safety（既存） | 追加: 実際の検査器と合成アプリで、k 本（1,4,13）送った後の停止要求で次の送信の前に止まる。既存 1 件の数え方を変更（下記） |
| tests/integration/test_app_lab_docker.py | 4→5 | なし（実 Docker） | 追加: 実ラボ（netns 内の検査器）で、3 本送った後の停止要求で 4 本目の前に止まる（許可 3・到達 3・境界の測定 1 回・コンテナ 1 つ） |
| tests/integration/test_active_reachability.py | 16→16 | safety（既存） | 駆動部の直接実行を、製品と同じ起動部（長さ付きのソースと許可）に変更（下記） |
| tests/unit/test_app_lab.py | 7→7 | safety（既存） | `_script` の引数に問い合わせの nonce を追加し、埋め込まれることを確かめる（強めた） |
| tests/unit/test_image_pinning.py | 24→24 | safety（既存） | 検査器の起動を `Popen` で捕まえる形に変更（下記） |
| tests/unit/test_active_lab_binding.py・test_active_lease.py、tests/integration/test_active_reverify.py | 12・13・18（変わらず） | safety（既存） | 代役ラボの `run_probes` を `may_send` を受けて問う形にした（アサーションは変えていない） |
| tests/fixtures/vulnlab/inprocess_lab.py | — | — | テスト専用の代役ラボが `may_send` を `run_active_probes` に渡し、`sent` は許可された（実際に送った）spec だけを記録 |

### 既存の試験の変更（何を変え、何を弱めていないか）
1. `test_active_campaign_stops.py`: 束ごとの停止を前提にしていた 3 件を、次の送信の前に止まることを確かめる形に強めた。
   - `test_cancel_mid_iteration_stops_before_next_batch` → `…_before_next_send`: 13 本目の送信中の停止要求で
     20 本 → **13 本**。
   - `test_policy_expiry_mid_iteration_stops_before_next_batch` → `…_before_next_send`: 時計を読むごとに 25 分進む同じ時計で
     20 本 → **1 本**（時計を読むのが束の前だけでなく各送信の前にもなったため。期限を過ぎた次の送信の前に止まる）。
   - `test_lease_lost_stops_before_next_batch` → `…_before_next_send`: 4 本目の送信中の喪失で 10 本 → **4 本**。
   - `Liar`・`Over`（範囲外・過多の送信を返すラボ）は `may_send` を受ける形にした。どちらも `LabContractError` のまま。
2. `test_active_campaign.py::test_campaign_stops_immediately_when_boundary_lost_midway`: `requests_sent` と代役の `sent` が
   「渡した数」から「許可した（実際に送った）数」になったため、「2 束 = 20」から「2 束のうち実際に送る spec（代役ラボは
   おとりが無く ssrf を送らない）」に変えた。測定 3 回・反復 0・`boundary_not_verified` は同じ。送った spec の列そのものを
   比べる（以前は件数だけ）。
3. `test_active_reachability.py::test_netns_driver_reports_reach_per_send`: 駆動部を `python -` に標準入力で渡していた。
   駆動部が各送信の前に標準入力の許可を待つため、製品と同じ起動部 `_BOOT` に、長さ付きのソースと許可（全て `1`）を渡す
   形にした。アサーション（到達・所見）は同じ。
4. `test_image_pinning.py::test_active_tester_runs_pinned_image`: 検査器の起動が `subprocess.run` から `subprocess.Popen`
   になったため、`Popen` の代役で argv を捕まえる（代役が無いと実 docker を呼ぶ）。固定イメージが argv に入ること、
   イメージの後ろが固定の起動部（`python -B -c _BOOT`）だけであることを確かめる（以前は `python -B -`）。

## 結果（この環境で実行）
環境: Python 3.13.18、uv 0.11.32、Docker 29.9.3、固定イメージ `python:3.13-slim`（`sha256:168d3a5d…`）・`busybox:1.37.0`
（`sha256:a7dbc319…`）。依存の追加なし（`threading`・`collections.Counter` は標準ライブラリ）。

| 項目 | 結果 |
|---|---|
| `uv run ruff check .` / `uv run ruff format --check .` / `uv run mypy` | 合格（ruff format は 450 ファイル。mypy: 116 ファイルで問題なし） |
| 能動検査・境界の試験（上表の 13 ファイル＋関連、実 Docker を含む） | 全件合格 |
| `scripts/check-python.sh -q -rs`（全体、修正後） | 2022 passed / 16 skipped、"safety tests: no skips"（276.15 秒。収集 2038 件 = ベースの 1999 件 + 追加 39 件（新規 26・9、既存ファイルへの追加 3・1）。どの試験も削除・SKIP にしていない。改名 3 件は同じ件数） |

### 実ラボでの時間（`AppLab`、合成アプリ、各 3 回）
| 計測 | 修正前（426fd31） | 修正後 |
|---|---|---|
| 境界の測定 1 回 | 1.30・1.46・1.42 秒 | 1.33・1.13・1.25 秒 |
| 10 件の送信（コンテナ 1 つ） | 0.66・0.65・0.78 秒 | 0.69・0.59・0.59 秒 |
| 10 件の束を 3 本目の後に拒否 | （該当なし。束を送り切る） | 送信 3・問い合わせ 4、0.50・0.52・0.56 秒 |

送信ごとの問い合わせ（標準入出力の 1 往復）による 10 件の送信時間の増加は、この計測のばらつきの範囲に収まった
（コンテナの起動が大半）。AL-058 の記録の「10 件の送信 1.13〜1.15 秒」とは別の日の計測で、数値は直接比べない。

### 検出力確認（ミューテーション、実施後に元へ戻した）
関連する 12 ファイル（unit 6・integration 6、162 件。実 Docker の試験を含む）を、1 つずつ壊したコードに対して実行した。
どの変異も 1 件以上の試験で検出された（スクリプトで元の内容に書き戻した）。

| 変異 | 失敗した試験 |
|---|---|
| 送信ごとの判定を常に許可する（AL-058 の束ごとの粒度に戻す） | 19 件 |
| 送信ごとの判定で停止要求を読まない | 14 件 |
| 送信ごとの判定で時計を進めない（束の開始時刻を使う） | 3 件（時間上限・ポリシー失効） |
| `checked_run` で結果と許可を照合しない | 4 件 |
| `checked_run` で拒否を固定しない | 1 件（`test_gate_stays_closed_after_a_denial`） |
| 検査器（`run_active_probes`）が `may_send` を無視する | 32 件 |
| コンテナ内の検査器が許可を待たない（常に送る） | 6 件（実 Docker の `test_real_lab_stops_before_next_send_mid_batch` を含む） |
| ホストが拒否にも `1` と答える | 6 件（同上） |
| ホストが結果と許可を照合しない | 1 件（`test_result_with_unpermitted_sends_is_rejected`） |

## 既知の制限
- 境界の喪失は束ごとの測定で検知する（上の「境界喪失の検知遅れ」）。喪失後に送るのは高々 1 束（既定 10 本）。
- 送信中の 1 本は取り消さない。停止の条件が変わってから送るのは、その時点で送信中の 1 本だけ（1 本の時間切れ 5 秒。
  ssrf は おとりの確認を含む）。
- `may_send` の確認は「各送信の直前にラボが問う」という約束に依る。`ActiveLab` は Protocol なので、問わずに送る自前の
  実装は結果の照合（`LabContractError`）で**送った後に**検出され、その束の送信は防げない（AL-058 と同じく、製品の実装は
  `AppLab` だけで、代役は tests/ にだけ置く）。製品の `AppLab` では、コンテナ内の検査器が許可を待つことを、Docker の代役と
  実 Docker の両方で確かめた。
- 時間上限（呼び出し全体の 300 秒）で止めるのは docker のクライアント。コンテナはクライアントが止まった後の次の問い合わせで
  送信をやめるが、確実な停止（名前を付けて kill）は AL-066 の範囲。
- 停止判定の時計は `clock`（呼び出し側が渡す）で、送信ごとに 1 回読む。束の前の判定と最初の送信の前の判定は別に読む。

## 再現
```bash
# 修正前の再現（ベースを取り出して読み込む）
git archive 426fd31 | tar -x -C <空のディレクトリ>
PYTHONPATH=<空>/packages/core/src:<空>/packages/adapters/src:<空>/apps/api/src uv run python <再現スクリプト>
# 修正後
uv run pytest tests/unit/test_active_stop_granularity.py tests/integration/test_netns_send_gate.py \
  tests/unit/test_active_campaign_stops.py tests/integration/test_active_campaign.py
uv run pytest tests/integration/test_app_lab_docker.py   # 実 Docker と固定イメージが必要
```
再現スクリプトは、送らずに数えるだけの代役ラボ（`may_send` があれば各送信の前に問う）で 100 spec を
`run_active_campaign` に渡し、上の表の 4 つのシナリオ（停止要求・リース喪失・時間上限・ポリシー失効）を実行する。
実ラボの時間は `docker_app_lab` で合成アプリを起動し、`boundary_status()` と `run_probes()`（10 件）を 3 回ずつ計る。
