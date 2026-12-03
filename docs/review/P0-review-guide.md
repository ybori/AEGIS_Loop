# P0 人間レビューの手引き（2026-12-01 作成、2026-12-02 更新）

AGENTS.md の Definition of Done は「P0 に未解決項目があれば後続機能を有効化しない」。現在 P0 は 34 件（当初の 17 件＋2026-12-01〜02 に追加した 17 件）。
34 件すべて REVIEW（実装・テスト済み、または記録済みで人間レビュー待ち）で、DONE は 0 件。本書は人間レビュアーが 1 件ずつ DONE を判断するための手順。
**本書はレビューの代わりではない**。~~issues.csv の status は人間が判断して更新する（エージェントは更新しない）。~~
**2026-12-03 変更（[ADR-034](../adr/ADR-034-ai-review-for-p0.md)、利用者の決定）**: 人間のレビューの代わりに、独立した AI のレビューで DONE にしてよい。条件は ADR-034（新しい文脈・根拠の file:line・Docker 込みの全試験で safety の SKIP 0・medium 以上は修正と再レビュー・依存順・「AI レビュー」と明記）。実施の記録は [P0 の AI レビュー](P0-ai-review-2026-12-03.md)。

## 1. 進め方
1. 新規環境で `uv sync --frozen` → `scripts/check-python.sh` が通ることを確認する（直近の記録: [fresh-env-repro-2026-12-01](../evidence/fresh-env-repro-2026-12-01.md)。2026-12-02 の AL-072〜075 統合後は 2770 passed / 16 skipped、safety SKIP なし: [統合の記録](../evidence/integration-al-072-075.md)。AL-076〜081 統合後の結果は main への PR に記録）。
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
| AL-003 脅威モデル | 対象外・未許可・境界不明は拒否 | [threat-model.md](../security/threat-model.md) の脅威が実装の拒否点に対応しているか。v2 を 2026-12-02 に採用済み（ADR-024 との矛盾は解消、§8.1 に対応状況）。2026-12-03 に v2.1（AL-123、AI レビュー G1-F2・F3 の修正。本文を ADR-024・028 の追記と ADR-031〜033 に合わせ、§8.2 に残り） | threat-model.md | tests/unit/test_safety_policy.py | ADR-012, ADR-024（採用） |
| AL-004 DB | 空 DB・再実行で整合 | マイグレーションの再実行、監査追記専用・終端 run 不変のトリガー | [AL-004](../evidence/AL-004-db.md) | tests/integration/test_db_migrations.py | ADR-010 |
| AL-005 認証 | 未認証の変更操作を拒否 | loopback 限定・Origin・CSRF。管理 API の赤チーム結果 | [AL-005](../evidence/AL-005-auth.md), [redteam-api](../evidence/redteam-api.md) | tests/integration/test_api_auth.py, test_redteam_api.py | — |
| AL-006 登録 | ルート外・不正参照を拒否 | 許可ルート外・シンボリックリンク・不正な参照の拒否 | [AL-006](../evidence/AL-006-registration.md) | tests/integration/test_projects.py | — |
| AL-007 ポリシー | 失効した許可では開始不可 | 既定拒否・理由列挙・失効の扱い | [AL-007](../evidence/AL-007-policy.md) | tests/unit/test_policy_mapping.py, tests/integration/test_policy_api.py | — |
| AL-008 状態機械 | 不正遷移拒否・再起動で終端化 | 比較交換による遷移、孤児 run の終端化 | [AL-008](../evidence/AL-008-run-machine.md) | tests/unit/test_runmachine.py | — |
| AL-009 隔離境界 | 境界未確認なら動的機能無効 | プローブの判定がマーカー方式（AL-030 F2）。DYNAMIC_CONTAINER が VERIFIED になりうる（ADR-024、採用済み）。境界プローブは IP と構造で測る（AL-058）、`--pull never`（AL-074） | [AL-009](../evidence/AL-009-isolation.md), [AL-034](../evidence/AL-034-active-testing.md) | tests/unit/test_boundary_check.py, test_isolation.py, tests/integration/test_boundary_docker.py | ADR-009, ADR-024 |
| AL-010 秘密マスク | 合成秘密値を永続化しない | ログ・監査・レポート・AI 入力の全経路でマスク（AL-030 F1/F6） | [AL-010](../evidence/AL-010-redaction.md) | tests/unit/test_redaction.py, tests/integration/test_redaction_wiring.py | ADR-023（未実装の提案） |
| AL-019 送信承認 | 無承認の外部送信なし | 送信前の人間承認・最小範囲・マスク。**AL-043/050 で増えた接続先（クラウド API・Claude Code / Codex CLI）でも同じ壁が効くか** | [AL-019](../evidence/AL-019-model-send.md), [AL-043](../evidence/AL-043-model-providers.md), [AL-050](../evidence/AL-050-claude-code-provider.md) | tests/integration/test_repairs_send.py, test_model_providers_api.py, test_agent_cli_api.py | ADR-015, ADR-022 |
| AL-020 差分レビュー | 未承認・禁止差分は適用不可 | 禁止パス（CI 定義・`security_tests/` 等）、ヘッダーパス検証（AL-030 F3） | [AL-020](../evidence/AL-020-patch-review.md) | tests/unit/test_patching.py, tests/integration/test_repair_approve.py | — |
| AL-021 独立再検証 | 失敗・不明を verified にしない | 判定表で unknown/fail が verified にならないこと。手入力検証 API の廃止 | [AL-021](../evidence/AL-021-verification.md) | tests/unit/test_verification.py, tests/integration/test_manual_verify_removed.py | ADR-016 |
| AL-030 独立レビュー | 安全試験 SKIP なし・重大未解決なし | AL-030 は 2026-11-30 時点のコードが対象。AL-034〜051 は AL-054、AL-052〜075 は AL-076 で独立レビュー（§3） | [AL-030](../evidence/AL-030-independent-review.md) | 全 safety 試験 | — |
| AL-038 隔離適用 | 対象リポジトリ不変・改ざん拒否・不明を verified にしない | 独自の厳密適用器、承認時ダイジェスト照合、テスト実行の受け入れ条件 | [AL-038](../evidence/AL-038-apply-verify.md) | tests/unit/test_applier.py, tests/integration/test_verify_worker.py, test_snapshot.py | ADR-013 |
| AL-039 実行器 | queued→completed/partial、検査不能は残る | 実行時の再判定、検査器の例外を合格にしない | [AL-039](../evidence/AL-039-scan-worker.md) | tests/integration/test_scan_worker.py | — |
| AL-045 再現テスト | 再現できない・偽装は verified にしない | `security_tests/` の書き込み禁止、偽装 4 種の扱い | [AL-045](../evidence/AL-045-repro-oracle.md) | tests/unit/test_repro_verification.py, tests/security/test_repro_docker.py | ADR-020 |

| AL-052 イメージのダイジェスト固定 | 実行に使うイメージ参照がすべてダイジェスト指定 | 境界プローブ・検査器・Gitleaks・Trivy の参照。AL-074 で全 `docker run` に `--pull never` | [AL-052](../evidence/AL-052-image-digests.md), [AL-074](../evidence/AL-074-permissions-registry.md) | tests/unit/test_image_pinning.py, test_components.py | ADR-007, ADR-027 |
| AL-053 脅威モデル改訂 | 採用済み ADR と矛盾しない | v2.1（2026-12-03、AL-123）の TB/TH が実装とテストに対応しているか、§8.1・§8.2 の残り | [AL-053](../evidence/AL-053-threat-model.md) | — | ADR-012, ADR-024 |
| AL-054 独立再レビュー（AL-034〜051） | 重大な未解決なし | H-1・M-1〜M-4・L-1〜L-6 が AL-056〜060・063・068 で対応済みか | [AL-054](../evidence/AL-054-independent-review.md) | — | — |
| AL-056 能動検査の到達不能 | 到達できない対象を PASS にしない | 送信ごとの到達の記録、マニフェストの比較 | [AL-056](../evidence/AL-056-active-reverify-unreachable.md) | tests/unit/test_verify_active_fix.py, tests/integration/test_active_reachability.py | ADR-020, ADR-024 |
| AL-057 標準ライブラリ名による偽装 | テスト結果を偽装できない | `python -I -B`、sys.path の順序、標準ライブラリ名・`Dockerfile`/`Makefile` の禁止 | [AL-057](../evidence/AL-057-test-runner-shadowing.md) | tests/unit/test_test_runner_shadowing.py, tests/security/test_stdlib_shadowing_docker.py | ADR-013 |
| AL-058 能動検査の強化 | 宛先固定・停止判定・排他・ホスト到達 | ラボへの結び付け、束ごとの停止（AL-069 で送信ごと）、リース、IP での境界測定 | [AL-058](../evidence/AL-058-active-hardening.md), [AL-069](../evidence/AL-069-stop-granularity.md) | tests/unit/test_active_lab_binding.py, test_active_lease.py, test_active_stop_granularity.py | ADR-024 |
| AL-066 時間切れのコンテナ停止 | 時間切れ・例外でコンテナが残らない | 名前付きコンテナ、kill → rm → 確認 | [AL-066](../evidence/AL-066-container-timeout-kill.md) | tests/unit/test_container_timeout_kill.py, tests/integration/test_container_timeout_kill_docker.py | — |
| AL-072 テスト結果の偽装対策 | 再現テストだけの verified を unknown に | 判定表の変更 1 行、禁止語の追加と誤拒否の測定、`test_basis` の表示。ホスト判定（AL-073）との関係 | [AL-072](../evidence/AL-072-repro-forgery.md), [AL-073](../evidence/AL-073-host-judged-repro.md) | tests/unit/test_repro_only_in_process.py, test_patching_introspection.py, test_host_repro_*.py | ADR-026（採用） |
| AL-076 独立再レビュー（AL-052〜075） | 重大な未解決なし | 重大なバイパスなし。M1・M2・L1〜L5 が AL-079・AL-080 で対応済みか | [AL-076](../evidence/AL-076-independent-rereview.md) | — | — |
| AL-082 独立再レビュー（AL-077・079〜081） | 重大な未解決なし | F1〜F4・I1〜I5 が AL-084〜086 で対応済みか | [AL-082](../evidence/AL-082-independent-rereview.md) | — | — |
| AL-084 差分の行区切りと全角の禁止語 | 単独 CR・制御文字の拒否、ハンク外の保持 | 検証器・適用器・LineMap の行の定義の一致、NFKC での禁止語検査 | [AL-084](../evidence/AL-084-cr-nfkc.md) | tests/unit/test_patch_line_breaks.py, test_patch_line_endings_property.py, tests/integration/test_verify_line_breaks.py | — |
| AL-085 Semgrep の飛ばし | 飛ばしたファイルを欠けとして partial に | `paths.scanned` との照合、ADR-030 案 C | [AL-085](../evidence/AL-085-semgrep-skips.md) | tests/contract/test_semgrep_skips.py, tests/integration/test_scan_worker_scanner_gaps.py | ADR-030（採用） |
| AL-092 Gitleaks・Trivy の飛ばし | 飛ばした対象を欠けとして partial に | 固定設定 `gitleaks-aegis-v1.toml`、Trivy の対象の照合 | [AL-092](../evidence/AL-092-gitleaks-trivy-gaps.md) | tests/contract/test_gitleaks_trivy_gaps.py, tests/integration/test_scan_worker_gitleaks_trivy_gaps.py | — |
| AL-094 独立再レビュー（AL-083〜093） | 重大な未解決なし | F1・F2（medium）ほかが AL-098〜100 で対応済みか | [AL-094](../evidence/AL-094-independent-rereview.md) | — | — |
| AL-098 エンコーディング宣言 | 宣言を変える差分の拒否、utf-8 以外の宣言は欠け | PEP 263 の判定、見えない文字の拒否 | [AL-098](../evidence/AL-098-encoding-cookie.md) | tests/unit/test_patch_encoding_cookie.py, test_source_encoding.py, tests/integration/test_encoding_cookie_e2e.py | — |
| AL-099 スナップショットの名前の衝突 | 衝突・正規化で変わる名前を欠けに | 書き出しの O_EXCL、Gitleaks・Trivy・Semgrep の残りの飛ばし | [AL-099](../evidence/AL-099-snapshot-collisions.md) | tests/integration/test_snapshot_collisions.py, tests/contract/test_al099_scanner_gaps.py | — |
| AL-079 差分の検証と適用の一致 | M1・M2 の再現を拒否、件数の違う候補を verified にしない | 検証器と適用器の共通の解析、正規化で変わるパスの拒否、ハンクの行数の厳密な照合、固定テストの件数一致。ADR-029（フィクスチャの `@@` の数字の修正、試験の主張は不変） | [AL-079](../evidence/AL-079-patch-consistency.md) | tests/unit/test_patch_consistency.py, test_patch_consistency_property.py, tests/security/test_fixed_test_counts.py | ADR-029（採用） |

## 3. レビュー前に確認すること（2026-12-02 時点）
1. **独立レビュー**: AL-030（〜11-30）、AL-054（AL-034〜051、9cba4bd）は実施済みで、AL-054 の指摘は AL-056〜060・063・068 で修正済み。
   それらの修正を含む AL-052〜075 は **AL-076 で独立に再レビュー済み**（重大なバイパスなし、指摘は AL-079・AL-080 で修正）。その修正は AL-082 で再レビューし（重大なし）、指摘は AL-084〜086 で修正。AL-083〜086・092 の修正そのものの独立レビューは未実施。
2. **脅威モデル**: v2 を 2026-12-02 に採用（ADR-024 との矛盾を解消）。2026-12-03 に v2.1（AL-123）で本文を ADR-024・028 の追記と ADR-031〜033 に合わせた。§8.1 に G1〜G13、§8.2 に AI レビューの残り。AL-003・AL-053 のレビューで確認する。
3. **能動検査は製品の API・CLI（`aegis_api.routes`・`aegis_api.cli`）から呼べない**。送る部品は、ライブラリ（`aegis_adapters` の
   `active_campaign`・`active_reverify`・`active_confirm.execute_plan`、`aegis_api` の `active_worker`・`boundary_check.docker_app_lab`・
   `active_netns`）と、それを呼ぶ試験・開発用の測定スクリプト `scripts/al091_confirm.py` の `run` だけ（2026-12-03、AL-122 再レビュー
   N3 で確認）。このスクリプトは固定の合成フィクスチャ（`TARGETS` の T01・T02、リポジトリ内の `tests/fixtures/vulnlab`）を隔離ラボ
   （`docker_app_lab`）で起動して送り、登録・所有・ポリシー（事前登録の文書 `AL-091-prereg.md` に載る対象だけ、1 時間以内）を送信
   のたびに確かめ、対象ごとの排他リースを取る（AL-122 G3-F16）。配線する前に AL-076 の結果と AL-058/068/069・AL-122 の既知の制限を
   確認する。
4. ~~AL-027 の「復元と削除テスト合格」が未達~~ → **AL-070 で解消**（ADR-025 採用、受入テスト T20-B01〜B16 合格）。
5. ~~ダイジェスト固定でないイメージ~~ → **AL-052・AL-074 で解消**（全 `docker run` に `--pull never`）。
6. **テスト結果の偽装**: 同じプロセス内の偽装は原理的に防げない（AL-057・AL-071）。再現テストだけの verified は unknown（AL-072、ADR-026 Q2 は 2026-12-02 に確定）。外部の指摘はホスト判定の再現テスト（AL-073）でのみ verified になる。
7. **提案のまま残る ADR が 15 件**（ADR-007〜010, 013〜023）。P0 に関係するのは ADR-007〜010, 013, 015, 016, 020, 022。採用済み: ADR-011, 012, 024〜033。
