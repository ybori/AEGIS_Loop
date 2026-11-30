# AL-023 定期実行と停止の記録

- 実施日: 2026-11-30 / 実装: `aegis_core.scheduling`、`apps/api/src/aegis_api/scheduling_service.py`, `routes/schedules.py`

## 方式（FR13, T13, T17）
- 日次（毎日 03:00 UTC）・週次（月曜 03:00 UTC）。next_run_at を UTC で計算。UTC 以外は拒否。
- 二重実行防止: execution_key（project + cadence + 日/週バケット）。同一バケットでは 1 回だけ実行し、runs.idempotency_key に使う（AL-008 の重複防止と連携）。
- 停止（enabled=false）で next_run_at を None にし、次回以降を止める。実行中の停止は AL-008 の cancel。
- due_schedules で next_run_at <= now の有効スケジュールを取得、advance_schedule で次回へ進める。

## 試験
- 単体 tests/unit/test_scheduling.py（safety、7件）: 日次の当日/翌日、週次=月曜、UTC以外拒否、同日は同一キー、日/プロジェクト/cadence/週で別キー、週内は同一キー。
- API tests/integration/test_schedule_api.py（safety、5件）: 日次設定で next_run 計算、無効化で next_run クリア、due と二重実行防止キー・進行、不明プロジェクト404、未認証拒否。

全体: `scripts/check-python.sh` safety SKIP なし。ruff(0.17.6) / mypy strict 成功。

## 既知制限
- 実際のスケジューラプロセス（単一プロセスで next_run を監視し run を起動）は worker 側で結線。本 Issue は判定・設定・二重実行キーまで。
- 実行時刻は固定（03:00 UTC）。タイムゾーン別の時刻指定は next 期。
