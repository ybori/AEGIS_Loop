# AL-053 脅威モデルの改訂（改訂案 v2）

- 実施日: 2026-12-01 / 対象: [docs/security/threat-model.md](../security/threat-model.md)（v1 = 0.1、2026-11-30、AL-003）
- 基準コミット: 9cba4bd（AL-052〜055 起票）。ブランチ `claude/al-053-threat-model`
- 要件: FR02 NFR01 NFR02 / テスト: T02 T03
- 状態: **改訂案（人間レビュー待ち）**。安全境界の記述を変える判断は人が確定する（AGENTS.md）。コード・固定テスト・ISSUES.md・issues.csv・release-checklist.md は変更していない。

## 何を改訂したか
1. **TB3・TH06・TH17 と ADR-024（採用）の矛盾の解消**。v1 の「専用 VM の境界確認まで動的は常に拒否。コンテナ境界では代替不可」「動的は VM 必須」を、
   コードの実際（`safety.REQUIRED_BOUNDARY[START_DYNAMIC_SCAN] = {DYNAMIC_VM, DYNAMIC_CONTAINER}`、`isolation.REQUIRED_PROBES[DYNAMIC_CONTAINER]` の 6 プローブ）と
   ADR-024 に合わせて書き直した。VM の経路は「将来の選択肢、現状は VERIFIED にならない」として残し、コンテナのカーネル共有は TH17 の残余リスクとして残した。
   新設の §2.1 に、能動検査が**現在 API・CLI から到達できない**こと（`run_unattended_active_audit` 等の呼び出し元は試験だけ、`current_boundaries()` は `DYNAMIC_CONTAINER` を返さない）を事実として記した。
2. 信頼境界 TB8（能動検査ラボ内）、TB9（外部 SARIF）、TB10（PyPI からの依存取得）、TB11（エージェント CLI）を追加。
3. 脅威 TH20〜TH33 を追加。既存 ID（TH01〜TH19）は変えず、TH05・TH06・TH07・TH08・TH11・TH12・TH15・TH16・TH17・TH19 の対策と状態を現行コードに合わせて更新。
4. §2.2 に既定無効の機能と有効化の設定（`settings.py`）、§3.1 に機能ごとの境界・脅威・実装・試験の対応表を追加。
5. §4 判定ルール（動的の境界条件、取り込みの流用）、§5 停止条件（キャンペーン・AI 監査）、§6 権限表（`permissions.py` に無い実行主体の実態）を更新。
6. §8「未解決・要判断」（G1〜G13）を新設。

| 新 ID | 内容 |
|---|---|
| TB8 | 能動検査ラボ内（固定検査器 ⇄ 対象アプリ） |
| TB9 | 外部の検出結果（SARIF）の取り込み |
| TB10 | 依存の取得（ホスト上の uv → PyPI） |
| TB11 | エージェント CLI（Claude Code はホスト、Codex はコンテナ） |
| TH20 | 能動検査の対象・検査器が外部・ホスト・メタデータへ到達 |
| TH21 | 能動検査の宛先逸脱・AI 計画によるペイロード/宛先の操作 |
| TH22 | ラボ起動設定の悪用（イメージ取得・ホストパスのマウント） |
| TH23 | 無人キャンペーンの暴走・二重実行 |
| TH24 | 能動検査の再検証で検査不能を合格にする |
| TH25 | 未信頼 SARIF による資源枯渇・パス脱出・コード片/秘密の保存 |
| TH26 | SARIF の出所偽装・重大度/精度の水増し |
| TH27 | 依存導入でのサプライチェーン攻撃 |
| TH28 | 外部モデルへの送信での漏えい・送信先差し替え |
| TH29 | エージェント CLI の道具利用・資格情報への到達 |
| TH30 | AI 深掘り監査（地図・切り出し・仮説） |
| TH31 | 固定テスト・再現テストの実行と結果の偽装 |
| TH32 | 画面操作での未信頼データの実行・誤承認 |
| TH33 | 境界の受け入れ設定の結合（静的検査にテスト実行の受け入れが要る） |

## 方法（脅威ごとに確認したコードと試験）
対策は、コードを読んで実装を確認できたものだけを書いた。ADR・証跡にだけ書かれていてコードで確認できないもの、または穴があるものは「一部」「部品のみ」「残余」とし、§8 に挙げた。

| 脅威 | 読んだコード | 照合した試験 |
|---|---|---|
| TH06, TH20 | `aegis_core/safety.py`（`REQUIRED_BOUNDARY`・`evaluate`）、`isolation.py`（`REQUIRED_PROBES`）、`apps/api/.../boundary_check.py`（`check_dynamic_container_boundary`・`DockerLabRunner`・`_LAB_HARDENING`・`docker_app_lab`・`check_dynamic_vm_boundary`）、`boundaries.py`（`current_boundaries`） | `test_safety_policy.py::test_t03_*`、`test_isolation.py::test_dynamic_*`、`test_boundary_check.py::test_container_lab_*`・`test_dynamic_vm_never_verified_without_backend`、`integration/test_boundary_docker.py`、`test_app_lab_docker.py` |
| TH21 | `active_netns.py`（`_script`・`run_active_tester_in_netns`）、`aegis_adapters/active_tester.py`（`_fetch`・`_NoRedirect`・`_payload`）、`active_plan.py`、`active_worker.py`、`active_campaign.py` | `test_active_plan.py`、`test_app_lab.py::test_script_embeds_specs_as_literal_and_rejects_unknown_class`、`integration/test_active_worker_e2e.py` |
| TH22 | `boundary_check._validate_app_launch`・`docker_app_lab` | `test_app_lab.py` |
| TH23 | `aegis_core/campaign.py`、`active_campaign.py`、`settings.py`（`unattended_active_testing`） | `test_campaign.py`、`test_unattended_setting.py`、`integration/test_active_campaign.py` |
| TH24 | `aegis_core/verification.py::verify_active_fix`、`active_reverify.py` | `test_verify_active_fix.py`、`integration/test_active_reverify.py`、下記の一時スクリプトでの実測 |
| TH25, TH26 | `routes/imports.py`、`imports.py`、`aegis_adapters/sarif.py`、`ingest.py`（新規指摘は `NEW`）、`active_sarif.py`、`audit_sarif.py` | `test_sarif_parser.py`、`integration/test_sarif_import_api.py`、`test_active_sarif.py`、`test_audit_sarif.py` |
| TH27 | `test_deps.py`（`parse_requirements`・`UvInstaller.command`・`install`・`inspect_dependencies`）、`test_runner.py`（`select_test_runner`・`PreparedDependencyRunner`） | `test_test_deps.py`、`integration/test_verify_worker_deps.py` |
| TH28 | `model_remote.py`（`ModelConfig`・`post_json`・`_NoRedirect`・`parse_proposal_text`）、`repairs.py`（`send_to_model`・`spent_ai_cost_micros`） | `test_model_providers.py`、`integration/test_model_providers_api.py` |
| TH29 | `model_agent_cli.py`（`validate_cli_config`・`ensure_outside_roots`・`scrubbed_env`・`claude_argv`・`codex_container_argv`・`parse_claude_envelope`・`parse_codex_events`）、`settings.Settings.__post_init__`、`repairs.ai_calls_used` | `test_model_agent_cli.py`、`integration/test_agent_cli_api.py`、`test_codex_container_docker.py` |
| TH30 | `codemap/runner.py`・`model.py`・`spans.py`、`audit_review.py`（`AuditApproval`・`AuditRun`・`build_review_model`）、`audit_sarif.py`、`codemap_diff.py`、`scripts/ai_audit_bench.py`（呼び出し元） | `security/test_codemap_untrusted.py`、`test_audit_review.py`、`test_audit_sarif.py` |
| TH31 | `verify_worker.py`、`test_runner.py`（`_WRAPPER_TEMPLATE`・`_HARDENING`・`_invoke`）、`aegis_core/applier.py`、`patching.py`（`FORBIDDEN_*`） | `test_repro_runner.py`、`test_repro_verification.py`、`integration/test_verify_worker.py`・`test_verify_worker_repro.py`、[AL-045 証跡](AL-045-repro-oracle.md)、[redteam-inputs](redteam-inputs.md) |
| TH32 | `apps/web/components/DiffView.tsx`（`dangerouslySetInnerHTML` 不使用を grep で確認）、`apps/web/next.config.ts`（CSP） | `apps/web/e2e/actions.mjs`（[AL-047 証跡](AL-047-ui-actions.md)。本作業では再実行していない） |
| TH33, TH05 | `boundaries.measure_static_boundary`、`main.create_app`、`cli.cmd_worker`、`routes/runs.py`・`routes/imports.py`・`routes/repairs.py::run_verify_repair` | `integration/test_sarif_import_api.py`、`integration/test_verify_worker.py` |
| 到達性 | `grep -rn run_unattended_active_audit / reverify_active_fix / docker_app_lab / START_DYNAMIC_SCAN / DYNAMIC_CONTAINER / audit_review` を `apps/`・`packages/`・`scripts/` に対して実行 | — |

### 実行した確認
- 関連する単体・安全試験（docs のみの変更で、コードに影響しないことの確認を兼ねる）:
  `uv run --frozen pytest -q tests/unit/test_safety_policy.py tests/unit/test_isolation.py tests/unit/test_boundary_check.py tests/unit/test_campaign.py tests/unit/test_permissions.py tests/unit/test_app_lab.py tests/unit/test_active_plan.py tests/unit/test_verify_active_fix.py tests/unit/test_sarif_parser.py tests/unit/test_test_deps.py tests/unit/test_model_agent_cli.py tests/unit/test_audit_review.py tests/security/test_codemap_untrusted.py`
  → **440 passed（4.38 秒、この環境）**。Docker を使う結合試験・`scripts/check-python.sh` 全体は今回実行していない。
- G2 の実測（リポジトリ外の一時スクリプト、コードは変更せず）:
  ```python
  from aegis_adapters.active_tester import ProbeSpec, run_active_tester, ActiveFinding
  from aegis_adapters.active_reverify import reverify_active_fix
  spec = ProbeSpec("/go", "to", "open-redirect")
  run_active_tester("http://127.0.0.1:9", [spec])           # → []（接続失敗を所見なしとして返す）
  def tester(url, specs):                                    # 修正前は再現、修正後は対象が起動していない
      if url == "base":
          return [ActiveFinding("/go", "to", "open-redirect", "x")]
      return run_active_tester("http://127.0.0.1:9", specs)
  reverify_active_fix(target_key=("/go", "to", "open-redirect"), specs=[spec],
                      baseline_url="base", candidate_url="cand", patch_approved=True, tester=tester)
  # → Verdict(result=PASS, reasons=(OK,))
  ```

## 受入基準との対応
| 受入基準 | 判断 | 根拠 |
|---|---|---|
| 脅威モデルと採用済み ADR（ADR-012, ADR-024）の記述が矛盾しない | 満たす（案として） | TB3・TH06・TH17・§4 を ADR-024 に合わせ、ADR-012 の常時強制の壁（境界 VERIFIED・宛先固定・上限・停止要求、スコープ C 不可）を保持。なお提案中の ADR-009 決定 4 は ADR-024 と矛盾したまま（G8、人が更新） |
| 追加機能ごとに信頼境界・脅威・対策・実装箇所（テスト）が対応づく | 満たす | threat-model §3.1 |
| 記述は実装を根拠とし、実装にない対策を書かない | 満たす | 上記「方法」。穴・未配線は「一部」「部品のみ」と §8 に明記 |
| 安全境界を緩める判断は人間のレビューで確定する | 未（人間レビュー待ち） | 本書は案 |
| AGENTS.md の Definition of Done | 未 | 人間レビューが未了。lint/typecheck の対象となるコード変更は無い |

## 人間に判断してほしいこと（未解決・要判断）
詳細は [threat-model.md §8](../security/threat-model.md)。
1. **v2 の採用可否**。特に TH17 の扱い（能動検査分は ADR-024 で受容済み、テスト実行・依存導入・Codex の分は ADR-013/014/022 が提案のまま）。
2. **G2（重要）**: 能動検査の再検証で、修正後の対象が応答しないと PASS になる。「検査不能を合格にしない」に反する。配線前の修正方針（ADR-020 追補）を決める。
3. **G1**: 能動検査の宛先が無検証で、既定の検査器がホストのプロセス内で送信する。配線前に既定を netns 実行・宛先固定にするか。
4. **G3**: ラボの対象イメージのタグ指定・暗黙の pull、マウント元の無制限。AL-052 の範囲を広げるか別 Issue にするか。
5. **G5**: SARIF の出所の偽装（予約名 `active-test`・`ai-audit` を API から拒否するか、外部取り込みの確度・重大度に上限を設けるか）。能動検査の SARIF の位置（URL パス）が取り込みで捨てられうる件。
6. **G6**: `permissions.py` に新しい実行主体を加えるか、宣言表と明記するか。
7. **G7 / TH33**: `accept_container_test_boundary` が静的検査とテスト実行の両方を開く結合を分けるか。SARIF 取り込みに専用の操作を設けるか。
8. **G8**: ADR-009（提案）の決定 4 と ADR-012「既知の制約」、AL-009 の証跡、`safety.py`・`boundary_check.py` の冒頭コメントの古い記述の更新。
9. **G9**: 能動検査関連の試験に safety マーカーを付けるか（SKIP を CI 失敗にするため）。
10. **G4・G11・G12・G13**: プローブの粒度・再測定の時機、キャンペーンの上限と排他の粒度、「検査できなかった」と「所見なし」の区別、時間切れ時のコンテナ停止。
11. AL-054（独立再レビュー）で、本書の TH20〜TH33 と G1〜G13 を対象に含めるか。

## 既知の制限
- 本改訂はコードを読んだ範囲の記述で、独立レビュー（AL-054）の代わりではない。網羅は保証しない。
- Docker を使う試験・画面の煙試験・実 CLI での確認は、本作業では実行していない（各 Issue の証跡の値を参照）。
- G13（時間切れ後にコンテナが動き続けるか）は未実測。
