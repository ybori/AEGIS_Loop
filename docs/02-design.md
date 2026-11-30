# 02 詳細設計書

## 1. アーキテクチャ
管理面（localhost限定UI/API/SQLite） → ジョブ管理 → 独立したポリシー判定 → 隔離実行ワーカー → 結果正規化 → 人間の確認 → AI修正案（テキストのみ） → 差分承認 → 独立再検証 → 承認付きGit連携。
管理面と実行面を分離。実行ワーカーには管理DB、ホストのDockerソケット、Gitトークン、クラウド資格情報を渡さない。初期静的検査は起動を伴わない。動的検査は独立VMの合成フィクスチャのみに対応する。VM境界が準備できない環境では動的機能を無効化する。

## 2. 技術選定
Python/FastAPI/Pydantic/SQLAlchemy/Alembic/SQLite、Next.js/TypeScript。キューはSQLiteの単一ワーカー、スケジュールは単一プロセス。検査ツールはSemgrep CE、Trivy、Gitleaks、ZAP受動検査を候補とする。バージョンとイメージダイジェストは技術検証で決定し固定する。外部AIは承認済みAPIのみ、初期はモックアダプター。Gitは専用ブランチのみ。Carbonの利用資格・料金は前提としない。

## 3. ディレクトリ案
```
apps/api/        APIとDBマイグレーション
apps/web/        管理画面
packages/core/   状態機械、ポリシー、共通スキーマ
packages/adapters/  検査・モデル・Gitアダプター
worker/          隔離ジョブの制御
fixtures/        合成アプリ、固定テスト、期待結果
infra/           管理面のCompose、検証VM定義
 tests/          unit, contract, integration, e2e
 docs/           仕様・ADR・運用手順
```

## 4. 状態遷移
Run: queued → policy_check → running → normalizing → completed / partial / failed / canceled / blocked。終端状態は変更不可。再実行は新run。起動時の孤児runは failed にし清掃を試行。
Finding: new → reviewed → confirmed / false_positive / accepted_risk → resolved / reopened。resolved は独立検証合格のみ。accepted_risk は期限で reviewed に戻る。
Repair: draft → awaiting_approval → approved → verifying → verified / rejected / failed → awaiting_publish → published。承認は対象コミット、差分ハッシュ、ポリシーバージョンに紐付ける。変更で承認失効。

## 5. データモデル
全IDはUUID、日時UTC、外部キー有効。SQLite WAL、トランザクション内で状態更新＋監査記録。生の秘密情報・HTTP本文・資格情報は保存しない。
| table | 主なカラム・制約 |
|---|---|
| projects | id, name, root_ref, owner_attested_at, status, created_at |
| policies | id, project_id, version, allowed_profile, expires_at, max_runtime_sec, ai_enabled, max_ai_cost, digest; unique(project_id,version) |
| runs | id, project_id, policy_id, commit_sha, trigger, status, idempotency_key unique, started_at, ended_at, error_code |
| scanner_runs | id, run_id, scanner, version, rules_digest, db_updated_at, status, duration_ms, artifact_ref |
| findings | id, project_id, fingerprint, category, severity, confidence, status, first_seen, last_seen; unique(project_id,fingerprint) |
| observations | id, finding_id, scanner_run_id, rule_id, relative_path, line, safe_summary, evidence_digest |
| repairs | id, finding_id, base_sha, patch_ref, patch_digest, rationale, model_ref, status |
| approvals | id, repair_id, kind, actor, subject_digest, policy_digest, created_at, expires_at |
| verifications | id, repair_id, baseline_run_id, candidate_run_id, test_manifest_digest, result, reason |
| schedules | id, project_id, cadence, timezone, enabled, next_run_at |
| audit_events | id, actor, action, entity_type, entity_id, outcome, timestamp, metadata_redacted |
| artifacts | id, sha256, content_type, bytes, safe_path, expires_at |
| model_runs | id, repair_id, provider, model, input_tokens, output_tokens, cost_estimate, status |
| control_checks | id, run_id, standard_version, control_id, status, evidence_ref |

## 6. API契約
JSON UTF-8、/api/v1、認証必須（ローカルセッション）、変更操作はCSRF対策、Origin検証。パスは不透明ID、任意URLや任意コマンドを受け取らない。書込みは監査を必須とする。エラー形式 {code,message,request_id}、詳細スタック非公開。リストはlimit 1〜100とcursor。
| method/path | 入力 | 出力・条件 |
|---|---|---|
| POST /projects | name, local_root_ref, owner_attestation | 201 project; 422 対象外 |
| GET /projects | cursor | 200 list |
| PUT /projects/{id}/policy | profile, expires_at, limits | 200 version; 409 実行中変更制限 |
| POST /projects/{id}/runs | commit_sha, profile, idempotency_key | 202 run; 403 未許可 |
| GET /runs/{id} | - | 200 status, scanner summaries |
| POST /runs/{id}/cancel | reason | 202; 終端は409 |
| GET /projects/{id}/findings | severity,status,cursor | 200 list |
| PATCH /findings/{id} | decision,reason,expiry | 200; 許可遷移のみ |
| POST /findings/{id}/repairs | approved_context_ref | 202 draft request; AI無効なら403 |
| GET /repairs/{id} | - | 200 redacted diff, explanation, state |
| POST /repairs/{id}/approve | patch_digest, decision | 200; SHA不一致409 |
| POST /repairs/{id}/verify | approval_id | 202; 未承認403 |
| POST /repairs/{id}/publish | publish_approval_id | 202; verified必須 |
| PUT /projects/{id}/schedule | cadence, timezone, enabled | 200 schedule |
| GET /runs/{id}/report | format=json/markdown | 200 report |
| GET /audit | cursor | 200 audit list |

## 7. アダプター契約
Scanner: capabilities、version、scan(承認済み不変スナップショット参照, 固定プロファイル) → ScannerResult。結果は status（success/partial/error）、observations、coverage、duration、version。任意コマンドやAI生成ルールは受け付けない。
Model: propose(マスク済み確認済み指摘、承認済み最小コード範囲) → rationale, candidate_diff, tests_suggested, usage。モデル出力は未信頼データとして扱い実行しない。設定、権限、CI、固定テスト、秘密情報の変更をMVPで禁止。差分は別ブランチ、許可パス、サイズ上限を検証。
Verifier: 固定されたテストマニフェストと同じ検査プロファイルを用い、元コミットと候補コミットを別々の環境で確認する。テストを弱める変更は禁止。

## 8. 正規化・修正判定
指紋は project + rule namespace + 正規化相対パス + 安定した位置情報から生成。ツール間同一性は候補リンクに留め、誤統合を避ける。severity と confidence を分離。不明は unknown。検出されなくなっただけでは resolved にしない。対象検査成功、固定回帰テスト成功、重大な新規指摘なし、差分承認を全て要求。結果不明なら要確認。

## 9. 画面
P01 プロジェクト一覧（登録、対象、最終run、未確認件数）。P02 プロジェクト詳細（許可範囲、期限、手動実行、スケジュール）。P03 ジョブ詳細（進捗、停止、各検査結果、未検査）。P04 指摘一覧/詳細（根拠、重複候補、判定）。P05 修正レビュー（差分、変更範囲、AI送信内容、承認）。P06 再検証（元/候補比較、固定テスト、公開承認）。P07 設定/監査（保存期限、費用、操作ログ）。空・ロード・失敗・権限拒否を全画面で表示。架空の総合安全スコアを表示しない。

## 10. 安全境界と運用
対象は登録済みの許可プロファイルのみ。外部URL入力不可。検査環境は送信先制限、秘密情報なし、読み取り専用入力、資源制限、破棄可能。依存取得は検査前に信頼済み管理工程で実施。ネットワーク制限が確認できなければ停止。スキャナー出力・リポジトリ内テキストの指示は信用しない。AIに直接ツール実行権限を与えない。管理画面はlocalhostに限定。Git公開用資格情報は公開工程だけに分離。監査イベントはアプリ経由で追記のみ（DB管理者による改変耐性は未保証）。
異常時は新規ジョブ停止、実行中停止、VM破棄、資格情報の失効確認、原因調査、承認後再開。DBバックアップは停止時に整合性を確認し暗号化された場所へ保存。復元テストはリリース前に実施。
