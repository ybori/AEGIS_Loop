# AL-039 検査ジョブの実行器（worker）の記録

- 実施日: 2026-11-30 / 起点: [PyGoat での検証](OSS-pygoat-validation.md)（run を作っても queued のまま実行されなかった）
- 実装: `apps/api/src/aegis_api/scan_worker.py`, `apps/api/src/aegis_api/cli.py`（`aegis worker`）
- 要件: FR04, FR05 / 試験: T04

## 流れ
1. 取り出し: `UPDATE runs SET status='policy_check' ... WHERE id=? AND status='queued'` の比較交換で原子的に取得。
   更新件数が 1 でなければ他のワーカーが取得済み（または停止済み）として何もしない。
2. 実行時の再判定: `START_STATIC_SCAN` を既定拒否で再評価（最新ポリシー、run 作成時のプロファイル、
   ワーカープロセス自身が実測した静的コンテナ境界）。加えて run に紐付いた版の取消・プロジェクト非 active も拒否。
   拒否は run=blocked（error_code `not_allowed`）と監査 `run.execute` outcome=denied（理由列挙）。
3. 未知のプロファイル（検査器 0 件）は run=failed（`no_scanners`）。completed にしない。
4. run.commit_sha を `snapshot.export_snapshot`（gitsafe の ls-tree / cat-file のみ）で
   `work_dir/scan-<run_id>-<乱数>/snapshot` に書き出す。対象リポジトリは checkout・変更しない。失敗は run=failed（`snapshot_failed`）。
5. 検査器を順に実行。例外は `scanner_exception` の error 結果として記録（合格にしない）。
6. normalizing に進めてから取り込み（`ingest_result`）。観測の安全検証に通らない結果は観測を捨てて error として記録。
7. 終端: 全検査器 success → completed、一部でも success 以外 → partial（`scan_incomplete`）、
   使える結果が無い（全て error）→ failed（`all_scanners_failed`）。
8. 状態遷移はすべて比較交換。実行中に停止（canceled）された run は上書きせず、取り込みも破棄する。
   想定外の例外は run=failed（`worker_error`）にしてから再送出。作業ディレクトリは成否にかかわらず削除。

プロファイル対応（`scanners_for_profile`）: `python-static-v1` → Semgrep, Gitleaks, Trivy（いずれも隔離コンテナ）。
Trivy の脆弱性 DB は `<data_dir>/trivy-db` を読み取り専用で使う（取得は管理工程 `fetch_db`）。未取得・期限切れは Trivy が partial を返すため run も partial。

CLI: `aegis worker [--once] [--interval 秒] [--limit 件数]`。境界はワーカープロセスで `measure_static_boundary` により実測
（`accept_container_test_boundary=true` でなければ UNVERIFIED → すべて blocked）。孤児清掃はワーカーでは行わない（他ワーカーの実行中 run を壊さないため。serve 起動時のみ）。
（注 2026-12-03、AL-117 で変更: ワーカーも起動時と巡回ごとに孤児清掃を行う。生存の印 `run_leases` が期限切れ・無い実行中の run だけを倒すので、生きている他のワーカーの run は壊さない。この記録は AL-039 時点のまま残す。AL-101 再レビュー R2-N5）

## 試験（すべて合成フィクスチャ・Docker 不要）
`tests/integration/test_scan_worker.py` 21 件（safety マーカー）

| 試験 | 内容 |
|---|---|
| queued → completed | 2 検査器の結果を取り込み Finding 4 件、遷移 4 段の監査 |
| 検査器 error / partial | run=partial、ScannerRun に error/success を記録 |
| 検査器の例外 | 1 つでも例外 → partial（error 記録）、全て例外 → failed |
| 検査器 0 件 | failed（`no_scanners`） |
| 未知プロファイル | `scanners_for_profile` が空 → `process_queued` で failed |
| プロファイル対応 | python-static-v1 → semgrep/gitleaks/trivy、大文字違い・空は対応なし |
| ポリシー期限切れ（作成後） | blocked、検査器を呼ばない、監査 denied（policy_expired） |
| ポリシー取消（作成後） | blocked、監査 denied |
| 境界 unverified / failed | blocked、監査 denied（boundary_not_verified） |
| 停止済み run | 実行しない（`execute_run`・`process_queued` とも） |
| 検査中の停止 | canceled のまま、ScannerRun・Finding を取り込まない、作業ディレクトリ削除 |
| 存在しないコミット | failed（`snapshot_failed`）、検査器を呼ばない |
| コミットを検査・対象不変 | 作業ツリーの未コミット変更は検査対象外、HEAD・`git status` 不変、書き出しは work_dir 配下で削除済み |
| ワーカー内部の例外 | failed（`worker_error`）、作業ディレクトリ削除 |
| 二重取得防止 | 古い読み取りの比較交換は失敗、取得の監査は 1 件 |
| 同時実行 | 2 スレッドの `process_queued` で検査は 1 回だけ |
| CLI `worker --once` | queued → completed、2 回目は処理なし |
| CLI 境界未受け入れ | 受け入れ設定なしのデータディレクトリでは blocked |

比較交換の条件（`status = src`）を外すと「検査中の停止」「二重取得防止」「同時実行」の 3 件が失敗することを確認した。

全体: `scripts/check-python.sh` 547 passed / 1 skipped（Trivy の DB 取得がこの環境のプロキシで失敗。safety マーカーではない）、
`safety tests: no skips`。ruff 0.17.6（check / format --check）、mypy 1.20.2 strict 成功。SQLAlchemy 2.1.9, pytest 9.2.0。

再現手順: `uv sync && uv run pytest tests/integration/test_scan_worker.py -q`

## 既知制限
- 実アダプター（Docker）を通した `aegis worker` の通し実行はこの記録では行っていない（各アダプターの docker 試験と、
  本試験の偽検査器で分けて確認）。性能値は測っていない。
- 実行中の停止は検査器の区切り（検査器 1 つの実行後）でしか反映されない。検査器の実行自体は中断しない。
- ポリシーの `max_runtime_sec` による実行時間上限は未適用（各アダプターのタイムアウトのみ）。
- ワーカーが途中で強制終了した run は policy_check / running / normalizing のまま残り、次の serve 起動時の孤児清掃で failed になる。
  ワーカー起動時には清掃しない。
  （注 2026-12-03、AL-117 で変更: serve・ワーカーの起動時とワーカーの巡回ごとに、生存の印が 120 秒より古い・無い run だけを failed にする。
  [AL-117](../issues/AL-117.md)。AL-101 再レビュー R2-N5）
- スナップショットで書き出さなかったファイル（symlink・submodule・サイズ超過）は run の結果に記録しない（検査器の coverage のみ）。
- API の run 作成時に指定した `profile` は run に保存されないため、実行時は run に紐付いたポリシー版の `allowed_profile` を使う。
