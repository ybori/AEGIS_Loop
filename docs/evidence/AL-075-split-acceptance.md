# AL-075 受け入れ設定の分割と取り込みの独自の操作（ADR-028 採用分の実装）の記録

- 実施日: 2026-12-02 / ブランチ: `claude/al-075-split-acceptance`（基点 `18bc3a5`）
- 要件: FR04, NFR01, NFR02 / 試験: T02, T03, T19（ADR-028 の受入テスト案 T03-S1〜S12・T11-S6）
- 設計: [ADR-028](../adr/ADR-028-split-container-acceptance.md)（2026-12-02 利用者決定: 推奨案と Q1〜Q5 の推奨回答。本作業で状態を「採用」に更新）
- 起点: 脅威モデル v2 §8 G7・TH33、[AL-071 の記録](AL-071-adr-proposals.md) E6（既定の設定で取り込み 403・事前確認の理由は `boundary_not_verified` だけ）
- 依存の追加: なし（Python・Node とも）。使用した版: Python 3.13.18、uv（lock 固定）、ruff 0.17.6、mypy 1.20.2、pytest 9.2.0、Node.js 22.23.5、Docker 29.9.3

## 適用した決定（Q1〜Q5）
| 問 | 適用 |
|---|---|
| Q1 | 1c: 設定を 2 つに分ける。既定はどちらも false（既定では何も実行しない・何も測らない） |
| Q2 | `accept_static_container_boundary`（静的境界の実測・静的検査・再検証の検査部分）/ `accept_target_test_execution`（対象のテスト・再現テストの実行） |
| Q3 | 旧キー `accept_container_test_boundary` は 1 版の間だけ静的境界の別名。テスト実行は新キーの明示が必要。新旧の食い違いは起動拒否。起動時に警告と監査 |
| Q4 | 取り込みは独自の操作 `import_findings`。既存のポリシーは書き換えない（新しい版で明示的に許可するまで拒否） |
| Q5 | 追加の条件なし（登録・所有確認・ポリシーの明示の許可・有効・期限、プロジェクトが有効・登録パスのすり替えなし） |

ADR に推奨が無かった点は最も fail-closed な選択にし、ADR-028「実装での差分（AL-075）」1〜8 に記録した
（旧キーが false でも注意を残す、依存導入だけ真も警告、`select_test_runner` は静的境界の受け入れも独立に要求、
取り込みの判定から境界の引数を削除、監査・ログのキー名の扱い、画面の範囲）。

## 変更
| ファイル | 内容 |
|---|---|
| `apps/api/src/aegis_api/settings.py` | 新キー 2 つ（既定 false）と `config_notices`。`_acceptance` で旧キーの別名・矛盾の起動拒否・前提の欠けの警告。真偽値以外は起動拒否（新旧とも） |
| `apps/api/src/aegis_api/boundaries.py` | 静的境界の実測の条件を `accept_static_container_boundary` だけにした |
| `apps/api/src/aegis_api/main.py` | `audit_config_notices`: 設定の注意を起動時に監査（`settings.notice`、actor `system`） |
| `apps/api/src/aegis_api/cli.py` | ワーカーの起動時も同じ監査（actor `worker`）。`aegis init` の設定の雛形に 2 つの受け入れを注記（コメントのみ。値は書かない） |
| `apps/api/src/aegis_api/test_runner.py` | `select_test_runner(static_accepted=, test_execution_accepted=)`。3 条件が揃わなければ `DisabledTestRunner(reason=…)`。`why_tests_not_run`（受け入れ選択の部分だけ。docker の引数の組み立ては変更なし） |
| `apps/api/src/aegis_api/routes/repairs.py` | verify-run が 2 つの設定を渡す。応答 `VerifyOut.tests_not_run`（`static_not_accepted` / `boundary_not_verified` / `tests_not_accepted`、実行したなら null） |
| `packages/core/src/aegis_core/safety.py` | `Operation.IMPORT_FINDINGS = "import_findings"`。`REQUIRED_BOUNDARY`・人の承認の対象には載せない |
| `apps/api/src/aegis_api/imports.py` | `import_gate` は `import_findings` で判定し、境界を受け取らない。内部の経路 `import_internal_sarif`（AL-065）も同じ判定。取り込みの監査に `operation: import_findings` |
| `apps/api/src/aegis_api/routes/imports.py` | 上記の判定を使用。拒否の監査に `operation` |
| `config/explanations/verification-reasons.json` | `baseline_tests_not_passed`・`candidate_tests_not_passed`・`repro_unknown` の「次にすること」に、テスト実行の受け入れ（`accept_target_test_execution`）と「静的検査だけを受け入れた設定では確かめられない」ことを追記 |
| `apps/web/app/import/page.tsx` | 取り込みの拒否の文に「許可する操作に取り込み（import_findings）が含まれているか、以前からのポリシーでは許可されていない」ことを追記 |
| `scripts/ui_smoke_api.py` | 開発用の煙試験の設定を新キー 2 つ（テスト実行の代役を使うため両方）に、ポリシーに `import_findings` を追加 |
| `README.md`・`docs/adr/ADR-028`・`docs/adr/README.md` | 設定の表・取り込みの許可、ADR の状態・決定・旧キーの削除の予定・実装での差分 |

移行で DB のマイグレーションは無い（`allowed_operations` は JSON 配列で、未知の操作名は以前から読み飛ばしていた）。既存のポリシーの行は読み書きしない。

## 移行の挙動（旧キー）
| `config.toml` | 静的境界 | テスト実行 | 起動 | 警告・監査 |
|---|---|---|---|---|
| 旧キー無し | 新キーの値 | 新キーの値 | する | 前提の欠けがあれば注意 |
| 旧キー `true` のみ | true | **false** | する | ログに警告、監査 `settings.notice`（`notices: ["legacy_key_alias"]`、`accept_container_test_boundary: true` 等） |
| 旧キー `false` のみ | false | false | する | 同上（値に依らず注意を残す） |
| 旧キーと `accept_static_container_boundary` が同じ値 | その値 | 新キーの値 | する | 同上 |
| 旧キーと `accept_static_container_boundary` が違う値 | — | — | **拒否**（`ValueError: … conflicts with accept_static_container_boundary`） | なし（起動しない） |
| 旧キーが真偽値以外 | — | — | **拒否** | なし |
| `accept_target_test_execution = true` だけ | false | true（効かない） | する | `tests_without_static`。境界は測られず、テストは実行しない |
| `accept_test_dependency_install = true`、テスト実行 false | — | false | する | `deps_without_tests`。依存導入は選ばれない |

- 共通マスク（AL-010）は 24 文字以上の識別子を高エントロピーとして伏せる（`accept_static_container_boundary`・
  `accept_container_test_boundary` は伏せられることを実測）。そのため監査ではキー名を値ではなく項目名で残し、
  注意コード・テストを実行しない理由のコードは伏せられない短い語にし、警告のログの文には伏せられる長いキー名を入れていない。
- 次の版で旧キーは起動拒否にする（ADR-028「旧キーの削除」。別 Issue、未起票）。

## 移行後の判定（実装の確認）
| 設定（静的 / テスト） | 静的境界 | 静的検査・事前確認 | 再検証 | テスト | 取り込み |
|---|---|---|---|---|---|
| 偽 / 偽（既定） | 測らない | 拒否（`boundary_not_verified`） | 拒否 | 実行しない | ポリシーが `import_findings` を許可すれば 201 |
| 真 / 偽 | 測る | VERIFIED なら可 | 可・**unknown**（`baseline_tests_not_passed`・`candidate_tests_not_passed`、`tests_not_run: tests_not_accepted`） | 実行しない | 同上 |
| 真 / 真 | 測る | VERIFIED なら可 | 可 | VERIFIED なら実行 | 同上 |
| 偽 / 真 | 測らない | 拒否 | 拒否 | 実行しない（警告） | 同上 |

## 試験
新規（すべて `@pytest.mark.safety`）:
- `tests/unit/test_acceptance_settings.py`: 既定（T03-S1）、データクラスに旧キーの項目が無い、4 キー × 4 種の真偽値以外で起動拒否、
  旧キーの別名と警告（T03-S2）、旧キー false、旧キー＋新テストキー、矛盾の起動拒否 2 通り（T03-S3）、一致は注意つきで起動、
  テスト実行だけ真（T03-S4）、依存導入だけ真、実測は静的境界の受け入れだけで決まる（代役の検査関数で呼び出し回数、4 組み合わせ、T03-S5）、
  設定は実測（FAILED・UNVERIFIED）を上書きしない、旧キーでも実測する、ランナー選択の全組み合わせ
  （境界 4 状態 × 静的 × テスト × 依存 = 32、T11-S6）、テストを実行しない理由、依存導入の失敗は受け入れの欠けとして報告しない、
  `import_findings` は境界・人の承認を要しない（T03-S10）、境界 4 状態でポリシーの許可だけで判定・旧形のポリシーは拒否・
  取り込みの許可は検査を許可しない、登録・所有確認・ポリシーの欠け・期限切れでは拒否。
- `tests/integration/test_split_acceptance_api.py`: 静的のみで事前確認は許可・verify-run は unknown（テストの代役は 1 度も呼ばれない、
  `tests_not_run: tests_not_accepted`、説明の固定文に設定名と「静的検査だけを受け入れ」）（T03-S7・S12 の後半）、両方の受け入れで実行、
  両方受け入れても境界 FAILED なら 403、既定の設定で旧形のポリシーは 403 `operation_not_permitted`・新しい版で許可すると 201・
  監査の操作名・版 1 の行は不変（T03-S8・S11）、境界 UNVERIFIED・FAILED・UNKNOWN でも取り込める（T03-S9）、取り込みの許可で検査は許可されない、
  既定の起動では設定の監査なし、旧キーでの起動の監査とポリシーの行の不変・旧キーでも取り込みは許可されない、
  ワーカーの起動の監査、矛盾でワーカーが起動しない。

既存の試験の更新（意図は弱めていない）:
| 試験 | 変更 | 理由 |
|---|---|---|
| `tests/api_support.make_harness` | 境界を VERIFIED とみなす条件を `accept_static_container_boundary` に | 実測の条件（静的境界の受け入れ）と同じにした |
| `test_policy_api`・`test_runs_api`・`test_scan_worker`・`test_ingest`・`test_review`・`test_digest`・`test_reporting`・`test_repair_approve`・`test_repairs_send`・`test_publish_api`・`test_verify_api`・`test_agent_cli_api`・`test_model_providers_api`・`test_redteam_api`・`test_repair_views_api`・`test_ai_send_redaction_api` | `accept_container_test_boundary=True` → `accept_static_container_boundary=True` | 静的境界（検査・事前確認・再検証の拒否）だけを確かめる試験。テスト実行に達する経路を持たない（redteam の verify-run は 403 を期待） |
| `test_external_finding_e2e`・`scripts/ui_smoke_api.py` | 両方の新キーを真 | 固定テスト・再現テストの実行で verified を確かめるため（以前のキーの意味の両方を引き継ぐ） |
| `test_verify_worker._setup` | 静的境界は常に真、引数 `accept` をテスト実行の受け入れに | `accept=False`＋境界 VERIFIED の試験（`test_tests_not_accepted_means_unknown`、repro の `test_runner_disabled_means_repro_unknown`）は「静的のみ」の構成そのもの。期待（unknown）は同じ |
| `test_test_runner`・`test_test_deps` の組み合わせ表 | `accepted` → `test_execution_accepted`、`static_accepted=True` を固定 | ADR-028 の指示どおり引数名の置き換えで表の意図を保つ。静的の受け入れを偽にする組み合わせは新規の全組み合わせ試験で確かめる |
| `test_sarif_import_api`・`test_sarif_source_reserve_api` | 受け入れ設定を外し（既定・境界 UNVERIFIED）、ポリシーを `["import_findings"]` に | 拒否の試験（期限・ポリシー無し・パスのすり替え・予約名等）はすべて同じ期待で合格（T03-S9）。境界 UNVERIFIED で取り込めること自体がこの変更の確認になる |
| `test_repair_views_api`・`test_ai_send_redaction_api`・`test_external_finding_e2e` | ポリシーに `import_findings` を追加 | 取り込みを前提にした試験 |
| `test_sarif_source_reserve_api::test_internal_path_uses_same_gate` | 「境界が未確認なら拒否」を「`start_static_scan` だけの期限内のポリシーでは拒否（`operation_not_permitted`）」に置き換え、拒否の監査の `operation` を確認 | 利用者が採用した ADR-028 で取り込みは境界を要しない操作になった（Q4・Q5）。既定拒否の確認はポリシーの明示の許可で行う（以前より厳しい条件: 期限内・境界 VERIFIED 相当でも拒否） |

旧キーの別名の経路の試験: `test_legacy_key_is_only_a_static_alias_with_warning` ほか単体 5 件、`test_legacy_key_start_is_audited_and_keeps_policies`・`test_worker_start_audits_legacy_key`・`test_conflicting_keys_refuse_worker_start`。

## 実行結果
（下記の結果は本ブランチの作業ツリーで実行。詳細は「再現手順」）

| 確認 | 結果 |
|---|---|
| `uv run ruff check .` | All checks passed |
| `uv run ruff format --check .` | 475 files already formatted |
| `uv run mypy` | Success: no issues found in 118 source files |
| `scripts/check-python.sh -q -rs`（`-p no:cacheprovider` を付けて実行） | **2356 passed, 16 skipped**（413.57 秒）、`safety tests: no skips`。SKIP は既知の 16 件のみ: Bandit イメージ未作成 7、Opengrep イメージ未作成 8、Trivy DB の取得失敗 1 |
| 新規の試験（上記に含む） | 単体 78 件 + 結合 12 件 = 90 件合格 |
| `cd apps/web && npm ci --ignore-scripts && npm run lint && npm run typecheck && npm run build` | 0 vulnerabilities、lint・typecheck エラーなし、build 成功 |
| `uv run python scripts/ui_smoke_api.py <空のディレクトリ>` | 準備（SARIF の取り込み・代役のテスト実行での確認 pass を含む）を終えて `ready` まで到達（待ち受けは 90 秒で打ち切り） |

1 回目の全体実行では、私が書き換えた `test_internal_path_uses_same_gate` が 1 件失敗した（時計を 2 日進めた後にログインし直していなかったため 401）。
試験を直して再実行した結果が上表。

## 再現手順
```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

```bash
scripts/check-python.sh -q -rs
```

```bash
uv run pytest -q tests/unit/test_acceptance_settings.py tests/integration/test_split_acceptance_api.py
```

```bash
cd apps/web && npm ci --ignore-scripts && npm run lint && npm run typecheck && npm run build
```

## 既知の制限・残課題
- 2 つの受け入れの状態を並べて表示する画面（T03-S12 の前半）は無い（設定を表示する画面が現状無い）。理由の表示は確認結果の説明文と verify-run の応答 `tests_not_run` まで。画面での `tests_not_run` の表示は未実装（AL-072 が確認結果の表示を変更中のため触れていない）。
- 確認結果の説明（`GET /repairs/{id}/verification`）は、テストを動かさなかった理由を記録から区別しない（「テストが通らなかった」と「動かさなかった」を同じ理由コードで示し、説明文で両方に触れる）。
- `import_findings` を許可するポリシーの編集画面は無い（ポリシーは API で設定）。
- 取り込みの出所の偽装（脅威モデル G5 の重大度の扱い）は本作業では扱っていない（ADR-028「残るリスク」）。
- 未知のトップレベルキーを拒否しないため、新キーの書き間違いは黙って false になる（安全側。ADR-028「残るリスク」）。
- 旧キーの起動拒否（次の版）は未実装・未起票。
- 脅威モデル・リリース判定（threat-model.md・release-checklist.md）の G7・TH33 の記載は本作業の範囲外として更新していない（AGENTS の指示どおり）。
