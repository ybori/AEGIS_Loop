# AL-119 証跡: AI への送信の承認と送信先の制限（AL-101 G4-F8〜F16）

- 日付: 2026-12-03
- ブランチ: `claude/al-119-model-send`（元: `b072462`）
- 閉じる指摘: G4-F8（high）、G4-F9・F10・F11（medium）、G4-F12・F13・F14・F15・F16（low）。
  出典は AL-101 の G4 のレビュー記録（AL-010・AL-019）。G4-F17（プロキシの資格情報が docker の引数に載る）は CLI を
  無効にしたことで到達しなくなったが、コードは変えていない（ADR-022 の再提案の条件に含める）。

## 変えたこと
| 指摘 | 変更 | ファイル |
|---|---|---|
| G4-F8・F9 | CLI の提供方式は `accept_agent_cli_providers = true` が無ければ設定で拒否。了承があっても隔離が未検証なら下書き・送信を拒否（監査あり）。隔離の検証は試験専用の `test_only_agent_cli_isolation_verified` だけ（`config.toml` から設定不可）。工場関数も同じ判定 | `settings.py`、`model_agent_cli.py`（`agent_cli_refusal`）、`model_factory.py`、`routes/repairs.py`、`components.py`（有効化の条件の文） |
| G4-F10 | 送るときに `send_approvals` に承認を記録（操作者・プレビューのダイジェスト・ポリシー版・プロバイダー・モデル・期限）。`repair_id` 一意で 1 回だけ。下書きから 30 分で期限切れ | `db/models.py`（`SendApproval`）、`migrations/versions/0008_send_approvals.py`、`repairs.py`（`send_to_model`） |
| G4-F11 | 端末外の HTTP 提供元で単価 0 を拒否: 起動時（`Settings`）・送信の経路（`ai_price_unknown`、監査あり）・`post_json`（接続の前） | `model_remote.py`（`price_required`・`price_missing`）、`settings.py`、`routes/repairs.py` |
| G4-F12 | `--yes` を廃止し、表示した承認のダイジェスト（送信先・上限・見積もり・本文）を `--approve-digest` に渡す。一致しなければ送らない | `scripts/ai_audit_bench.py` |
| G4-F13 | 送信の最下層とアダプターの組み立ての呼び出し箇所を構文木で数え上げ、許可した経路だけに固定する試験 | `tests/unit/test_model_send_call_sites.py` |
| G4-F14 | 書き込みロックを取ったあとに予算を数え直し、`ModelRun(pending)` に見積もり額を予約してから確定し、そのあとで送る。結果で予約を置き換える | `repairs.py`、`routes/repairs.py`（`_send_limits`） |
| G4-F15 | HTTP の送信先に `endpoint`（scheme・host・port・path）を加え、プレビュー・ダイジェスト・監査に含める | `model_remote.py`（`ModelDestination.endpoint`）、`repairs.py` |
| G4-F16 | 送信時のポリシーによる拒否を監査に残す。取り消しの試験を HTTP と CLI で追加 | `routes/repairs.py`、試験 |

画面の文（`apps/web/lib/actionTexts.ts`）に新しい理由（`send_approval_used`・`send_approval_expired`・`policy_changed`・
`ai_price_unknown`・`agent_cli_not_accepted`・`agent_cli_unverified`）と `agent_cli_disabled` を足し、送信の失敗のあとは
「下書きを作り直して確認し直す」と案内するようにした。開発用の煙試験（`scripts/ui_smoke_api.py`）の差し替えは新しい引数を受け取る。
AL-043 と AL-050 の証跡の設定例に、この Issue の制限を追記した。脅威モデル（G10）と ADR-021 の `--yes` の記述を `--approve-digest` に直した。

## 選んだ形と理由
- **CLI の無効化（G4-F8・F9）**: 最も単純で既定拒否の形として、「了承の設定」と「隔離の検証」の 2 つを要求し、後者は
  製品で真にならないようにした。CLI を `PROVIDERS` から消す案より、既存の試験（偽の CLI での承認・予算・出力の検証）を
  そのまま残せる。了承の設定名は既存の `accept_*`（ADR-028）に、試験専用の扉は `test_only_manual_verify`（ADR-016）に揃えた。
- **単価 0（G4-F11）**: 「別の数え方」ではなく拒否を選んだ。端末外の HTTP 提供元には料金表があり、単価を入れれば既存の
  金額予算がそのまま止める。ループバック（この端末内）は 0 のまま認める（費用が発生しない）。CLI は既存の回数予算
  （`max_ai_calls` 必須）で止まる。
- **承認の記録（G4-F10）**: 承認は送信の要求（画面の確認と送信ボタン）で表し、そのときにサーバーが記録して使い切る。
  承認だけの別の API は足していない（API と画面の流れ・既存の試験を変えずに、再利用・期限・記録・結び付けを強制できる）。
  既存の `approvals` 表（`kind = ai_send`）ではなく新しい表にしたのは、1 回だけを一意制約で強制するためと、差分の承認の件数を
  数える既存の試験の意味を変えないため。

## 試験
回帰試験を先に書き、修正前のコード（`b072462`）で失敗することを確かめた（`git archive` した元のコードに試験だけを置き、
`SendApproval` を既存の `Approval` に読み替えて実行）。

| 試験 | 件数 | 修正前 | 修正後 |
|---|---|---|---|
| `tests/integration/test_model_send_approval.py`（新規） | 15 | 14 失敗（並行送信は `[202, 202]` で予算超過、取り消しは監査なし、単価 0 は接続を試みた等）。1 件（拒否で下書きが変わらない）は修正前も合格 | 15 合格 |
| `tests/unit/test_model_send_call_sites.py`（新規） | 1 | 合格（将来の呼び出し箇所の追加を止める見張り） | 合格 |
| `tests/unit/test_ai_audit_bench.py`（`--yes` を `--approve-digest` に置き換え、違うダイジェストの拒否を追加） | 21 | 5 失敗 | 21 合格 |
| `tests/integration/test_agent_cli_api.py`（了承と試験専用の隔離の検証を明示。失敗のあとの同じ下書きの再送は 202 → 403 に変え、新しい下書きで送る） | 7 | — | 7 合格 |
| `tests/unit/test_model_agent_cli.py`（`Settings`・`config.toml`・工場関数で了承を明示） | 44 | — | 44 合格 |

変更したモジュールを読み込む試験ファイル（70 件。`aegis_api.settings`・`repairs`・`routes.repairs`・`db.models`・`db.migrate`・
`main`、`aegis_adapters.model*`・`audit_review`、`aegis_core.components`、`api_support` 経由の API 試験、Docker を使う試験を含む）:
`PYTHONDONTWRITEBYTECODE=1 uv run pytest -q -p no:cacheprovider -rs <70 ファイル>` → **1635 passed, 0 skipped**（251.8 秒、Docker 起動中）。

その他:
- `uv run ruff check .` → All checks passed
- `uv run ruff format --check .` → 620 files already formatted
- `uv run mypy` → Success: no issues found in 127 source files
- `apps/web`: `npm ci` のあと `npm run typecheck`・`npm run lint` → 合格

既存の試験で期待を変えたのは 1 か所だけ: `test_agent_cli_api.py::test_call_budget_exhausted_including_failed_calls` の
「失敗のあと同じ下書き・同じ承認で再送すると 202」。これは G4-F10 の欠陥そのもの（承認の再利用）を期待していたため、
「同じ承認の再送は 403 `send_approval_used`・CLI は起動しない」と「新しい下書きなら 202」に変えた（回数予算の検証は同じ）。
`test_ai_audit_bench.py` は廃止した `--yes` の代わりに `--approve-digest` を渡すように変えた（拒否の期待は同じ）。

## 再現手順
1. `uv sync`
2. `uv run pytest tests/integration/test_model_send_approval.py tests/unit/test_model_send_call_sites.py tests/unit/test_ai_audit_bench.py tests/integration/test_agent_cli_api.py tests/unit/test_model_agent_cli.py`
3. 依存の追加・版の変更は無い（Python 3.13.18、uv 0.11.32 で実行）。

## 既知の制限
- AI エージェント CLI は製品で使えない（隔離の実測が無い）。再び使うには ADR-022 の再提案（外向き通信の許可リスト、
  管理された設定・フックの検出、本物の CLI での受入試験、実行ファイル・版・イメージの承認への結び付け、資格情報を引数に載せない）と、
  隔離の実測の実装が要る。ADR-022 の状態行は変えていない。
- CLI の送信先は実行ファイル・版・イメージを承認に含めていない（CLI は無効）。
- 承認の別の API は無い。認証済みの API 利用者は画面を通らずに下書きと送信を続けて呼べる（再利用・期限・記録は強制される）。
- 送信の最下層は承認の引数を持たない。呼び出し箇所を静的試験で固定した。HTTP の `complete_text` は本文をマスクしない
  （唯一の呼び出し元がマスク済みの本文を渡す）。
- 予約の `ModelRun(pending)` は、送信中にプロセスが止まると見積もり額のまま残る（多めに数える方向）。
- 実モデル・本物の CLI では測っていない（偽のサーバーと偽の実行ファイルだけ）。
