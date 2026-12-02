# AL-072〜075 の統合の記録

- 実施日: 2026-12-02 / ブランチ: `claude/integrate-al-072-075`（基点 `claude/eager-pascal-n4sy35` の `18bc3a5`）
- 統合した順（すべて `git merge --no-ff`）:
  1. `claude/al-073-host-judged-repro`（#28。AL-072 #25 を含む）
  2. `claude/al-074-permissions-registry`（#27）
  3. `claude/al-075-split-acceptance`（#26）
- 参照: [AL-072](AL-072-repro-forgery.md)・[AL-073](AL-073-host-judged-repro.md)・[AL-074](AL-074-permissions-registry.md)・[AL-075](AL-075-split-acceptance.md) の記録、
  ADR-026・ADR-027・ADR-028（いずれも採用）。
- 自動コミットは作業の依頼に従ってローカルのみ。push・PR 公開はしていない。ISSUES.md・issues.csv・threat-model.md・release-checklist.md は編集していない。

## 1. テキストの衝突と解消
| ファイル | マージ | 解消 |
|---|---|---|
| `docs/adr/README.md` | AL-074・AL-075 | ADR-026（AL-072/073 の採用）・ADR-027（AL-074 の採用）・ADR-028（AL-075 の採用）の行をすべて採用側で残した |
| `apps/api/src/aegis_api/routes/repairs.py`（`VerifyOut` と verify-run の応答） | AL-075 | `test_basis`（AL-072/073）と `tests_not_run`（AL-075）の両方を残し、verify-run で両方を返す |

自動でマージされ、内容を確かめたもの: `config/explanations/verification-reasons.json`（AL-072 の `repro_only_in_process`、AL-073 の `host_judged` の注記と
`target_not_in_baseline`・`repro_only_in_process` の「やること」、AL-075 の `baseline_tests_not_passed`・`candidate_tests_not_passed`・`repro_unknown` の追記がすべて入っている）、
`scripts/ui_smoke_api.py`（AL-072 の 4 種の確認結果と AL-075 の新キー 2 つ・`import_findings`）、`README.md`、
`tests/integration/test_external_finding_e2e.py`・`test_repair_views_api.py`（AL-072 の期待と AL-075 の設定・ポリシー）、`test_runner.py`。

## 2. 意味上の統合（マージ後の修正コミット）
1. **ホスト判定の再現テストの受け入れ条件**: 実行器（`ContainerUnittestRunner.run_host_repro`）はランナーのメソッドで、ランナーは
   `select_test_runner` が選ぶ。マージ後の `select_test_runner` は AL-075 の規則（`accept_static_container_boundary`・静的境界 VERIFIED・
   `accept_target_test_execution` の 3 つが揃わなければ `DisabledTestRunner`）なので、実行器も固定テストと同じ規則に従う。
   製品コードに旧キーでの判定は残っていなかった。AL-073 の説明（`verify_worker.py`・`test_runner.py` の docstring、ADR-026 追記、README の設定表）を新しい条件に改め、
   試験で固定した（§3）。
2. **部品の台帳**: `aegis_core.components` に `host_repro_executor` を追加（コンテナ、`--network none`、Principal `VERIFIER`、
   `READ_TARGET_SNAPSHOT`、起動箇所 `aegis_api.test_runner` の `ContainerUnittestRunner.run_host_repro` → `run_container`、
   コンテナ名の接頭辞 `aegis-host-repro-`、既定で無効）。`test_runner`・`boundary_probe`・`dependency_installer` の `enabled_by`
   の説明を AL-075 の設定名に改めた（説明の文字列のみ）。台帳は 21 → 22 項目。
3. **`--pull never` の重複**: AL-073 の実行器の argv は `--pull never` を明示し、AL-074 で `_HARDENING` にも入ったため 2 つになっていた。
   明示の分を削り、`_HARDENING` の 1 つだけにした（イメージ参照より前に 1 つ）。
4. **取り込み（`import_findings`）**: AL-072/073 のコード・試験に、取り込みの判定に境界を使う経路や旧キーの再導入は無いことを確かめた（変更なし）。
5. **Web**: `apps/web/lib/types.ts` の `VerifyOut` に `tests_not_run`（`TestsNotRunCode | null`）を加え、API の応答と型を合わせた（表示は変えていない）。
   `test_basis`（`host_judged` を含む）・`Verification.tsx` とあわせて lint・typecheck・build が通る。
6. **旧キーの残り**: 製品・試験で `accept_container_test_boundary` を使うのは、別名の読み込み（`settings.py` の `LEGACY_STATIC_BOUNDARY_KEY`）、
   その説明（`test_runner.select_test_runner` の docstring、台帳の `boundary_probe` の説明）と、別名の試験
   （`test_acceptance_settings.py`・`test_split_acceptance_api.py`・下記の `test_static_only_config_does_not_run_executor`）だけ。

マージ直後（`ecd1840`、試験の変更前）の状態で、台帳・`--pull` の試験 4 件と実行器の起動引数の試験 1 件が落ちることを確かめた
（修正後の試験を修正前の製品コードに当てて 5 failed）。

## 3. 試験の変更
| 試験 | 変更 | 理由 |
|---|---|---|
| `tests/unit/test_host_repro_judge.py::test_disabled_and_unprepared_runners_are_unknown` | `select_test_runner(accepted=…)` を `static_accepted=True, test_execution_accepted=…` に置き換え。見出しの「既存の設定のまま」を ADR-028 の条件に | AL-075 で引数が分かれた（ADR-028 の指示どおり引数名の置き換え。期待は同じ） |
| 同 `test_container_argv_is_hardened_and_carries_no_spec_values` | イメージ参照より前に `--pull` と `--network` がちょうど 1 つを追加 | 統合点 3（強める方向） |
| 同 `test_executor_runs_only_with_both_acceptances_and_verified_boundary`（新規、16 件） | 境界 4 状態 × 静的境界の受け入れ × テスト実行の受け入れ。3 条件が揃ったときだけ docker を 1 回呼んで pass、それ以外は docker を呼ばず unknown（`runner_disabled`） | 統合点 1 |
| 同 `test_static_only_config_does_not_run_executor`（新規、3 件） | `config.toml` が旧キーだけ・静的境界だけ・両方（同じ値）なら、読み込んだ設定でテスト実行は偽、実行器は動かず unknown | 統合点 1・6（旧キーは静的境界の別名だけ） |
| `tests/integration/test_verify_worker_host_repro.py::test_external_finding_fixed_by_host_judged_repro_is_verified` | `tests_not_run is None` を追加 | 両方の受け入れ + VERIFIED で実行したことの確認 |
| 同 `test_not_accepted_means_not_run_and_unknown` | 静的境界だけの構成であることを明記し、`tests_not_run == "tests_not_accepted"`・`repro_unknown`・`test_basis != host_judged` を追加 | 統合点 1（強める方向） |
| 同 `test_both_acceptances_without_verified_boundary_do_not_run_executor`（新規、2 件） | 両方を受け入れても境界が UNVERIFIED・FAILED なら verify-run は 403、実行器は呼ばれず監査も無い | 統合点 1 |
| `tests/unit/test_components.py::test_egress_deviations_disabled_by_default` | `select_test_runner(accepted=True)` を `static_accepted=True, test_execution_accepted=True` に | AL-075 で引数が分かれた（意図は同じ: 既定では依存導入器が選ばれない） |
| 同 `_launch_all` | 合成の仕様（`tests/host_repro_support.py`）で `run_host_repro` も呼ぶ | 統合点 2（実行器の argv を網・`--pull never` の照合に含める） |
| 同 `test_every_docker_run_template_has_pull_never_and_network` | 固定テンプレートの数を 13 → 14（実行器の分） | AL-073 が `docker run` の組み立てを 1 つ足した |

弱めた試験・skip にした試験は無い。

## 4. 結果（この環境、2026-12-02）
環境: Python 3.13.18、uv（lock 固定、`uv sync --frozen`）、ruff 0.17.6、mypy 1.20.2、pytest 9.2.0、Docker 29.9.3、Node.js 22.23.5、Playwright（グローバル）。依存の追加・版の変更なし。

| 確認 | 結果 |
|---|---|
| `uv run ruff check .` | All checks passed |
| `uv run ruff format --check .` | 493 files already formatted |
| `uv run mypy` | Success: no issues found in 120 source files |
| `scripts/check-python.sh -q -rs`（`-p no:cacheprovider`） | **2770 passed, 16 skipped**（452.37 秒）、`safety tests: no skips`。SKIP は既知の 16 件のみ（Bandit のイメージ未作成 7、Opengrep のイメージ未作成 8、Trivy の DB 取得失敗 1）。実 Docker の試験（`test_host_repro_docker.py`・`test_pull_never_docker.py`・`test_repro_docker.py` 等）は実行された |
| `cd apps/web && npm ci --ignore-scripts && npm run lint && npm run typecheck && npm run build` | すべて成功 |
| `apps/web/e2e/smoke.mjs`（新しい作業ディレクトリの `ui_smoke_api.py` と `next start`） | 42 チェック合格（`smoke: all checks passed`） |
| `apps/web/e2e/actions.mjs`（同上、別の新しい作業ディレクトリ） | 61 チェック合格（`actions: all checks passed`） |

## 5. 既知の制限・残課題
- 各 Issue の記録（AL-072〜075）・脅威モデル・リリース判定の古くなった記述（AL-073 の「受け入れ条件は `accept_container_test_boundary`」、
  AL-074 の「台帳 21 項目・テンプレート 13」等）は記録として残し、本書で更新後の値を示す。threat-model.md・release-checklist.md の更新は人のレビューで行う。
- 画面では `tests_not_run` と根拠 `host_judged` の表示を e2e で確かめていない（煙試験の API は代役のランナーで、ホスト判定の再現テストを持たない）。
- 実行器の受け入れの判定はランナーの選択（`select_test_runner`）だけで行い、`ContainerUnittestRunner.run_host_repro` 自身は設定を見ない（固定テストの実行と同じ構造）。
