# 02 詳細設計書

版: v1.1（2026-11-30 §5・§6・§9 を更新、§11 表現設計を追加。ADR-011）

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
| findings（v1.1 追加列） | plain_category（§11 の分類キー）, explanation_id, explanation_version |

説明テンプレートと分類（§11）は DB ではなくリポジトリ内の固定ファイル `config/explanations/` に置き、版とダイジェストを持つ。AI や実行時の入力で変更できない。指摘には適用したテンプレートの ID と版を記録し、表示時の文章を再現できるようにする。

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
| POST /repairs/{id}/verify-run | なし（承認済み差分を隔離適用し独立再検査） | 200; 未承認409、境界・ポリシー不可403。手入力の `/verify` は ADR-016 で廃止 |
| POST /repairs/{id}/publish | publish_approval_id | 202; verified必須 |
| PUT /projects/{id}/schedule | cadence, timezone, enabled | 200 schedule |
| GET /runs/{id}/report | format=json/markdown | 200 report |
| GET /audit | cursor | 200 audit list（平易文と生データの両方） |
| GET /digest | period=week, start | 200 週刊まとめ（JSON）。format=markdown/html で共有用出力 |

## 7. アダプター契約
Scanner: capabilities、version、scan(承認済み不変スナップショット参照, 固定プロファイル) → ScannerResult。結果は status（success/partial/error）、observations、coverage、duration、version。任意コマンドやAI生成ルールは受け付けない。
Model: propose(マスク済み確認済み指摘、承認済み最小コード範囲) → rationale, candidate_diff, tests_suggested, usage。モデル出力は未信頼データとして扱い実行しない。設定、権限、CI、固定テスト、秘密情報の変更をMVPで禁止。差分は別ブランチ、許可パス、サイズ上限を検証。
Verifier: 固定されたテストマニフェストと同じ検査プロファイルを用い、元コミットと候補コミットを別々の環境で確認する。テストを弱める変更は禁止。

## 8. 正規化・修正判定
指紋は project + rule namespace + 正規化相対パス + 安定した位置情報から生成。ツール間同一性は候補リンクに留め、誤統合を避ける。severity と confidence を分離。不明は unknown。検出されなくなっただけでは resolved にしない。対象検査成功、固定回帰テスト成功、重大な新規指摘なし、差分承認を全て要求。結果不明なら要確認。

## 9. 画面
全画面を次の4層で構成する（NFR14）。1〜3 は操作者・読者の両方が詳細を開かずに読める。4 は既定で閉じる。
1. **いま何が起きているか**: ニュース記事型の見出し＋リード文（§11）
2. **次にやること**: ボタン 1〜2 個。押すと何が起きるか、誰の作業かを添える（読者向け表示では「操作者に依頼すること」として表示し、操作は起動しない）
3. **システムがやったこと**: 時系列の文章
4. **詳細を見る**: ツール・版・ルール ID・位置・差分・ハッシュ・生ログ・内部の深刻度値

| ID | 画面 | 1〜3 層の主な内容 | 4 層（詳細） |
|---|---|---|---|
| P00 | ホーム / 週刊まとめ | 今週の要対応・直ったこと・まだ分からないこと（FR18）、判断が必要な件 | 期間・集計条件 |
| P01 | プロジェクト一覧 | プロジェクトごとの一文の状態、許可期限切れ等の注意 | 対象パス、ポリシー版、最終 run |
| P02 | プロジェクト詳細 | 何を・いつまで検査してよいか、定期検査の予定 | 許可範囲、プロファイル、上限値 |
| P03 | 検査の結果 | 完了／不完全とその理由を検査種類ごとに、次にやること、実施手順 | ツール版・イメージダイジェスト・ログ |
| P04 | 問題の説明と判断 | 分類・見出し・リード文・あなたがやること・分かっていないこと・たとえ、判断の3択（本当の問題／誤検出／期限付きで受け入れ）を平易な説明付きで | ルール・位置・深刻度/確度・観測履歴・証跡・重複候補 |
| P05 | 修正内容の確認 | 何を変えるか（文章）、確認済み項目（✓一覧）、承認すると何が起きるか | 差分、AI 送信内容、承認対象のハッシュ |
| P06 | 修正後の確認と公開 | 「問題は消えたか／新しい問題は出たか／テストは通ったか」と、分からないこと、公開の判断 | 比較表、テストマニフェスト |
| P07 | 記録・設定 | 「あなた／システムが〜しました」の記録、AI・定期検査・保存期間・緊急停止を日常語で | 生の監査データ |

空・ロード・失敗・権限拒否を全画面で平易な文章で表示する。架空の総合安全スコアを表示しない。

## 10. 安全境界と運用
対象は登録済みの許可プロファイルのみ。外部URL入力不可。検査環境は送信先制限、秘密情報なし、読み取り専用入力、資源制限、破棄可能。依存取得は検査前に信頼済み管理工程で実施。ネットワーク制限が確認できなければ停止。スキャナー出力・リポジトリ内テキストの指示は信用しない。AIに直接ツール実行権限を与えない。管理画面はlocalhostに限定。Git公開用資格情報は公開工程だけに分離。監査イベントはアプリ経由で追記のみ（DB管理者による改変耐性は未保証）。
異常時は新規ジョブ停止、実行中停止、VM破棄、資格情報の失効確認、原因調査、承認後再開。DBバックアップは停止時に整合性を確認し暗号化された場所へ保存。復元テストはリリース前に実施。

## 11. 表現設計（v1.1 追加、ADR-011）
### 11.1 分類（上位概念）
検査ルールは必ず次のいずれか1つの分類に属する。分類ごとに日常語の名前と、たとえを1文だけ持つ。たとえの直後に「実際には」で事実を書く。

| キー | 名前 | たとえ（1文） | 主な対象 |
|---|---|---|---|
| secrets | 鍵の管理 | 合鍵を玄関に貼ったままにしている | 秘密情報の書き込み |
| input | 入口の守り | 受付が来た人の言うことを確かめずに通している | インジェクション、コマンド実行、入力検証 |
| components | 古い部品 | 回収対象の部品を使い続けている | 既知脆弱性のある依存 |
| config | 設定の甘さ | 窓の鍵を開けたままにしている | 危険な既定値・設定 |
| exposure | 情報の漏れ | 書類を外から見える机に置いている | エラー詳細・内部情報の露出 |
| transport | 通信の守り | 大事な手紙をはがきで送っている | 暗号化・ヘッダー |
| access | 入室の確認 | 名札を確かめずに部屋へ入れている | 認証・認可 |
| other | その他 | （たとえなし） | 上記に当たらないもの |

### 11.2 説明テンプレート
ルールごとに1つ。項目と書式:
- `headline`: 起きうることを主語にした見出し（30字以内目安）。例「GitHub の合鍵がコードに書かれたまま」
- `lead`: 2〜3文。①何が見つかったか（事実）②起きうること（「おそれ」「可能性」で書く）③あなたがやること
- `actions`: 番号付きの手順。誰の作業か（あなた／AEGIS Loop）を明記。AEGIS Loop がやらないことも書く
- `unknowns`: 検査で確かめていないこと（例「本物の鍵かどうかは確かめていない」）
- `impact`: 起きうること・影響する相手・起きやすさの目安・対応の手間（詳細層・読者の判断用）
- 差し込み可能な値はファイル名・行・パッケージ名・版など検出結果の安全な項目のみ。秘密値・コード片・スキャナー出力の文章は差し込まない

テンプレートがないルールは見出し「説明がまだ用意されていない問題が見つかりました」、分類 other とし、推測で書かない。

### 11.3 深刻度の表示語
内部値（critical/high/medium/low/info/unknown）は詳細層に置き、1〜3 層では「早めに対応（critical, high）／確認推奨（medium）／低（low, info）／影響不明（unknown）」と表示する。確度（confidence）が low のときはリード文に「誤検出の可能性があります」を加える。

### 11.4 禁止表現
「安全です」「問題ありません」「完全に」「必ず」「ハッキングされ」「攻撃されています」「危険はありません」など、断定・煽りの語。CI でテンプレートと画面文言を禁止語リストで検査する（T25）。「問題は見つかりませんでした」は「確認した範囲では」を伴う場合のみ可。

### 11.5 週刊まとめ（FR18）
見出し（件数入りの一文）→「今週の要対応」「今週直ったこと」「まだ分からないこと」の3段。各項目は 11.2 の見出しとリード文の①③を使う。「まだ分からないこと」には未検査・不完全・失敗の検査と、隔離境界未確認で実行していない検査を必ず含める。
