# P0 人間レビューの手引き（2026-12-01）

AGENTS.md の Definition of Done は「P0 に未解決項目があれば後続機能を有効化しない」。現在 P0 17 件はすべて
REVIEW（実装・テスト済み、人間レビュー待ち）で、DONE は 0 件。本書は人間レビュアーが 1 件ずつ DONE を判断するための手順。
**本書はレビューの代わりではない**。issues.csv の status は人間が判断して更新する（エージェントは更新しない）。

## 1. 進め方
1. 新規環境で `uv sync --frozen` → `scripts/check-python.sh` が通ることを確認する（直近の記録: [fresh-env-repro-2026-12-01](../evidence/fresh-env-repro-2026-12-01.md)）。
2. 下表の順に、Issue の受入基準・証跡・テストを読み、「確認すること」を満たすか判断する。
3. 満たせば `docs/issues/AL-xxx.md` の受入基準にチェックを入れ、`docs/issues/issues.csv` の status を `DONE` にする。
   満たさなければ指摘を Issue に追記し REVIEW のまま残す。
4. 関連 ADR が「提案（レビュー待ち）」なら、同時に採用／差し戻しを決めて状態行を更新する。

推奨順は依存順（基盤 → 判定 → 実行 → 検証）。前の Issue が DONE でなければ後ろも DONE にしない。

## 2. P0 一覧と確認すること

| Issue | 受入基準（要約） | 確認すること | 証跡 | 主なテスト | 関連 ADR |
|---|---|---|---|---|---|
| AL-001 技術検証 | 未確認項目の明示・固定版と根拠 | `config/scanners.lock.json` の版・ダイジェストが ADR-007 と一致するか。ライセンス状態 `confirmed_metadata_only` / ZAP `unconfirmed` を受け入れるか | [AL-001](../evidence/AL-001-tool-verification.md) | T22 | ADR-007〜009（提案） |
| AL-002 リポジトリと CI | 新規環境で CI 再現 | §1 の再現記録。CI 定義が safety SKIP を失敗扱いにしているか | [AL-002](../evidence/AL-002-ci.md) | tests/unit/test_supply_chain.py | ADR-008 |
| AL-003 脅威モデル | 対象外・未許可・境界不明は拒否 | [threat-model.md](../security/threat-model.md) の脅威が実装の拒否点に対応しているか。**未反映: ADR-024 との矛盾あり（§3-2）** | threat-model.md | tests/unit/test_safety_policy.py | ADR-012, ADR-024（採用） |
| AL-004 DB | 空 DB・再実行で整合 | マイグレーションの再実行、監査追記専用・終端 run 不変のトリガー | [AL-004](../evidence/AL-004-db.md) | tests/integration/test_db_migrations.py | ADR-010 |
| AL-005 認証 | 未認証の変更操作を拒否 | loopback 限定・Origin・CSRF。管理 API の赤チーム結果 | [AL-005](../evidence/AL-005-auth.md), [redteam-api](../evidence/redteam-api.md) | tests/integration/test_api_auth.py, test_redteam_api.py | — |
| AL-006 登録 | ルート外・不正参照を拒否 | 許可ルート外・シンボリックリンク・不正な参照の拒否 | [AL-006](../evidence/AL-006-registration.md) | tests/integration/test_projects.py | — |
| AL-007 ポリシー | 失効した許可では開始不可 | 既定拒否・理由列挙・失効の扱い | [AL-007](../evidence/AL-007-policy.md) | tests/unit/test_policy_mapping.py, tests/integration/test_policy_api.py | — |
| AL-008 状態機械 | 不正遷移拒否・再起動で終端化 | 比較交換による遷移、孤児 run の終端化 | [AL-008](../evidence/AL-008-run-machine.md) | tests/unit/test_runmachine.py | — |
| AL-009 隔離境界 | 境界未確認なら動的機能無効 | プローブの判定がマーカー方式（AL-030 F2）。**DYNAMIC_CONTAINER が VERIFIED になりうる（ADR-024）ことを受け入れるか** | [AL-009](../evidence/AL-009-isolation.md), [AL-034](../evidence/AL-034-active-testing.md) | tests/unit/test_boundary_check.py, test_isolation.py, tests/integration/test_boundary_docker.py | ADR-009, ADR-024 |
| AL-010 秘密マスク | 合成秘密値を永続化しない | ログ・監査・レポート・AI 入力の全経路でマスク（AL-030 F1/F6） | [AL-010](../evidence/AL-010-redaction.md) | tests/unit/test_redaction.py, tests/integration/test_redaction_wiring.py | ADR-023（未実装の提案） |
| AL-019 送信承認 | 無承認の外部送信なし | 送信前の人間承認・最小範囲・マスク。**AL-043/050 で増えた接続先（クラウド API・Claude Code / Codex CLI）でも同じ壁が効くか** | [AL-019](../evidence/AL-019-model-send.md), [AL-043](../evidence/AL-043-model-providers.md), [AL-050](../evidence/AL-050-claude-code-provider.md) | tests/integration/test_repairs_send.py, test_model_providers_api.py, test_agent_cli_api.py | ADR-015, ADR-022 |
| AL-020 差分レビュー | 未承認・禁止差分は適用不可 | 禁止パス（CI 定義・`security_tests/` 等）、ヘッダーパス検証（AL-030 F3） | [AL-020](../evidence/AL-020-patch-review.md) | tests/unit/test_patching.py, tests/integration/test_repair_approve.py | — |
| AL-021 独立再検証 | 失敗・不明を verified にしない | 判定表で unknown/fail が verified にならないこと。手入力検証 API の廃止 | [AL-021](../evidence/AL-021-verification.md) | tests/unit/test_verification.py, tests/integration/test_manual_verify_removed.py | ADR-016 |
| AL-030 独立レビュー | 安全試験 SKIP なし・重大未解決なし | **AL-030 は 2026-11-30 時点のコードが対象で、その後の AL-034〜051 を含まない**（§3） | [AL-030](../evidence/AL-030-independent-review.md) | 全 safety 試験 | — |
| AL-038 隔離適用 | 対象リポジトリ不変・改ざん拒否・不明を verified にしない | 独自の厳密適用器、承認時ダイジェスト照合、テスト実行の受け入れ条件 | [AL-038](../evidence/AL-038-apply-verify.md) | tests/unit/test_applier.py, tests/integration/test_verify_worker.py, test_snapshot.py | ADR-013 |
| AL-039 実行器 | queued→completed/partial、検査不能は残る | 実行時の再判定、検査器の例外を合格にしない | [AL-039](../evidence/AL-039-scan-worker.md) | tests/integration/test_scan_worker.py | — |
| AL-045 再現テスト | 再現できない・偽装は verified にしない | `security_tests/` の書き込み禁止、偽装 4 種の扱い | [AL-045](../evidence/AL-045-repro-oracle.md) | tests/unit/test_repro_verification.py, tests/security/test_repro_docker.py | ADR-020 |

## 3. レビュー前に解決が必要な点（エージェントが見つけたもの）
1. **AL-030 の独立レビューが古い**。判定根拠の「動的 VM 境界は決して VERIFIED にならない（能動検査は二重に不可能）」は、
   ADR-024 のコンテナ境界（`DYNAMIC_CONTAINER`）導入で前提が変わった。また残リスクの「差分の実適用ワーカーは未実装」は AL-038 で解消済み。
   2026-11-30 以降に入った安全関連の変更（AL-034〜037 能動検査、AL-042 PyPI からの依存導入、AL-043/050 外部モデル・エージェント CLI、
   AL-044 SARIF 取り込み、AL-047 画面操作、AL-048〜051 AI 監査）は独立レビューを受けていない。
   赤チーム（[redteam-api](../evidence/redteam-api.md)）の基準コミット a563823 も AL-043 より前。
   → **AL-030 を DONE にする前に、上記範囲の独立レビューの再実施を推奨**。
2. **脅威モデルと ADR-024 が矛盾している**。[threat-model.md](../security/threat-model.md) は AL-003（2026-11-30）以降更新されておらず、
   TB3・TH06 は「専用 VM の境界確認まで動的は常に拒否。コンテナ境界では代替不可」、TH17 は「動的は VM 必須」のまま。
   一方 ADR-024（2026-12-01 採用）はコンテナ隔離での能動検査を認め、`DYNAMIC_CONTAINER` は VERIFIED になりうる。
   また SARIF 取り込み（AL-044）、PyPI からの依存導入（AL-042）、エージェント CLI（AL-050）の脅威も脅威モデルにない。
   安全境界の記述を変えることになるため、エージェントは書き換えていない。→ **人間が TB3/TH06/TH17 の改訂と新しい脅威の追加を決め、AL-003 を DONE にする前に脅威モデルを更新する**。
3. **能動検査は API・CLI から呼べない**（`active_worker.run_unattended_active_audit` はライブラリとテストからのみ呼ばれる）。
   現時点で利用者が有効化できる経路はないため即時の危険はないが、配線する前に 1. の再レビューを済ませること。
4. **AL-027（P1）の受入基準「復元と削除テスト合格」が未達**。期限削除・整合性確認はあるが、バックアップ取得・復元の機能／手順は未実装 → **AL-070 で解消**（ADR-025 採用、暗号化バックアップと復元を実装、受入テスト T20-B01〜B16 合格）。
   （02-design §104「DB バックアップは暗号化された場所へ保存。復元テストはリリース前に実施」）。暗号化方式・鍵管理の決定（ADR）が必要。
5. **ダイジェスト固定でないイメージ（TH19 違反の疑い）**: 境界プローブ `boundary_check.PROBE_IMAGE = "busybox:1.37.0"` と能動検査器 `active_netns.TESTER_IMAGE = "python:3.13-slim"` がタグ指定。境界プローブは AL-009 の判定部品。ダイジェスト指定への修正を別 Issue で行うことを提案（[再現記録](../evidence/fresh-env-repro-2026-12-01.md) 注意 1）。→ **AL-052 で修正**（[記録](../evidence/AL-052-image-digests.md)）。
6. 提案のまま残る ADR が 15 件（ADR-007〜010, 013〜023）。P0 に関係するのは ADR-007〜010, 013, 015, 016, 020, 022。
