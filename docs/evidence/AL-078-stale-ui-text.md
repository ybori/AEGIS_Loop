# AL-078 利用者に見える古い文言（「隔離 VM 境界が未確認」等）の修正 の記録

- 実施日: 2026-12-02 / 優先度: P1 / 要件: FR15 FR17 NFR13 / テスト: T15 T25
- 起点: [AL-067 の記録](AL-067-stale-docs-markers.md) §1「残した古い記述」の後半（挙動・データの変更になるため AL-067 では変えなかったもの）、脅威モデル §8 G8 の残り
- 基準コミット: `4e0cae8`。ブランチ `claude/al-078-stale-ui-text`
- 変えたのは文言だけ。状態（`not_run`・UNVERIFIED 等）・理由コード・判定・ピン（イメージ・ダイジェスト・`license_status`）は変えていない。

## 1. 現状の事実（文言の根拠）
| 事実 | 根拠 |
|---|---|
| 能動検査はライブラリとして存在するが、API・CLI に配線されていない | AL-067 §1（`active_*`・`docker_app_lab` が `routes/`・`cli.py`・`main.py` から import されていない）、`components.py` の `enabled_by`「能動検査（ライブラリのみ、API・CLI からは未配線）」 |
| 能動検査の隔離は ADR-024 のコンテナラボ（`DYNAMIC_CONTAINER`） | ADR-024（採用）、`boundary_check.check_dynamic_container_boundary` |
| VM の境界は提供していない（`check_dynamic_vm_boundary` は常に不合格） | `boundary_check.py`、`boundaries.current_boundaries`（`DYNAMIC_VM` は UNVERIFIED 固定） |
| 受動 HTTP（ZAP）を起動する実行コードは無い。`passive_http` は取り込みの契約だけで、製品の経路から呼ばれない | `passive_http.py` 冒頭の docstring（AL-067）、AL-052 の記録 |
| `passive_http` は渡された境界の報告の状態だけを見る（種別は VM に限らない） | `PassiveHttpAdapter.ingest` |

## 2. 変更した文言（前後の対照）
| 場所 | 利用者に見える所 | 変更前 | 変更後 |
|---|---|---|---|
| `apps/api/src/aegis_api/reporting.py`（`limitations` の 2 番目） | 検査レポート（JSON・Markdown）の「既知の制限」 | 動的・能動検査は隔離 VM 境界が未確認のため実施していません。 | アプリを実際に動かして確かめる検査（動的検査・能動検査）は、この版の製品からは起動できないため、行っていません。 |
| `apps/api/src/aegis_api/digest.py`（`unknowns` の最後） | 週刊まとめの「まだ分からないこと」 | 同上 | 同上（`reporting.DYNAMIC_TESTING_NOT_PERFORMED` を共有） |
| `packages/adapters/src/aegis_adapters/passive_http.py`（境界が VERIFIED でないときの `notes`） | 受動 HTTP の取り込み結果の注記（英語の技術注記。製品の経路からは呼ばれない） | dynamic VM boundary not verified; passive HTTP scan disabled | dynamic-test boundary (VM or ADR-024 container lab) not VERIFIED; passive HTTP results not ingested (this adapter only ingests results and does not start ZAP) |
| `apps/api/src/aegis_api/boundary_check.py`（`check_dynamic_vm_boundary` の `detail`） | VM の境界報告のプローブの詳細（英語の技術注記） | no VM isolation backend configured; active testing disabled | no VM isolation backend in this version; dynamic/active testing is not run via the VM route (active-test isolation is the ADR-024 container lab) |
| `config/scanners.lock.json`（`zap` の `notes`） | 供給網の固定表の説明（英語） | Disabled until AL-009 verifies the VM boundary. automation add-on is beta-0.62.0, pscan is alpha-0.6.0. | Not run by this version: there is no code that starts ZAP. aegis_adapters.passive_http only ingests results, is not called from the API or CLI, and ingests only when the dynamic-test boundary (VM or ADR-024 container lab) is VERIFIED. automation add-on is beta-0.62.0, pscan is alpha-0.6.0. |

### 書き方（ADR-011 に沿って）
- 事実だけを書いた（推定は無い）。「行っていません」「起動できない」は、配線が無いというコード上の事実。
- 理由を「VM の境界が未確認」から「製品から起動できない（未配線）」に直した。古い文は「VM の境界が確かめられれば行う」と読め、ADR-024 のコンテナラボと食い違っていた。
- 読者（非開発者）向けの 2 つの文には「VM」「境界」の専門語を入れず、「アプリを実際に動かして確かめる検査」と言い換え、括弧で用語（動的検査・能動検査）を添えた。
- 英語の技術注記（`notes`・`detail`・lock の `notes`）は、周りの注記（他のアダプターの `notes`、他のプローブの `detail`、lock の他の `notes`）が英語のため英語のままにした。
- 禁止語（`aegis_core.explanations.FORBIDDEN_TERMS`: 安全です・問題ありません・必ず・絶対に 等）は含まない（下記の試験で確認）。
- 「安全です」等の安心させる言い方も、「無効」のような機能全体を否定する言い方も避けた。

### 変えていないもの
- `ScannerRunStatus.NOT_RUN`、`BoundaryKind.DYNAMIC_VM` の不合格、`ProbeName.EGRESS_PINNED_TO_TARGET`、レポートの `limitations` の件数（2 件）、週刊まとめの `unknowns` の件数（見出しの「まだ分からないこと N 件」も同じ）。
- `scanners.lock.json` の `image`・`image_digest`・`version`・`license_status`（`unconfirmed`）・`required_flags`。`zap` の配布不可（`distribution_blockers`）も不変。
- コードの構造の変更は、文字列を名前の付いた定数（`DYNAMIC_TESTING_NOT_PERFORMED`・`NOT_VERIFIED_NOTE`・`VM_BOUNDARY_UNAVAILABLE_DETAIL`）にしたことと、`digest.py` が `reporting.py` の定数を import するようにしたことだけ（2 か所の文が食い違わないため。`reporting.py` は `digest.py` を import しないので循環しない）。
- `apps/web`・`config/explanations/*.json` には該当する文言が無かった（下記の探し方）。変更なし。

### 探し方
`apps/ packages/ config/ worker/ tests/` を `VM`・`隔離 VM`・`VM 境界`・`動的`・`能動`・`受動`・`ZAP`/`zap`・`disabled`・`未確認のため`・`実施していません` で検索し、利用者に見える出力（レポート・週刊まとめ・API の応答・取り込み結果の注記・境界報告・lock の説明・`config/explanations/*.json`・`apps/web` の画面文字列）だけを対象にした。
コメント・docstring は AL-067 で直し済み。`components.py` の `enabled_by`（「能動検査（ライブラリのみ、API・CLI からは未配線）」）は既に事実どおり。`apps/web` には該当語が無い（画面の制限・未検査の文は API の応答をそのまま表示する）。

## 3. 試験の変更
| ファイル | 変更 | 理由（弱めていないこと） |
|---|---|---|
| `tests/integration/test_digest.py` `test_digest_json_counts_match` | `assert any("境界" in u for u in d["unknowns"])` → `assert DYNAMIC_TESTING_NOT_PERFORMED in d["unknowns"]` | 文言から「境界」の語が無くなったため。部分一致（「境界」を含む何かがある）から完全一致（決めた文がそのまま入る）になり、検査は強くなった |
| `tests/integration/test_reporting.py` `test_json_report_has_required_fields` | `assert DYNAMIC_TESTING_NOT_PERFORMED in body["limitations"]` を追加 | これまで `limitations` が空でないことだけを確かめていた。注記が入ることを足した（追加のみ） |
| `tests/unit/test_dynamic_testing_wording.py`（新規、safety、4 件） | 新しい文言の確認 | レポート・まとめの文が「動的検査」「能動検査」「行っていません」「起動できない」を含み、「VM」「未確認のため」「境界が未確認」と禁止語を含まない。`passive_http` の注記が VM とコンテナラボの両方を挙げ、ZAP を起動しないことを書き、古い言い回しを含まない（コンテナラボの境界の報告で `not_run`・観測 0 件のまま＝挙動不変）。VM の `detail` がコンテナラボを指し、VM の境界は VERIFIED にならない（挙動不変）。lock の `zap` の `notes` が現状と一致する |

既存の禁止語の試験（`test_report_has_no_forbidden_terms`・`test_digest_no_forbidden_terms`・`test_explanations.py`・`test_verification_texts.py`）は変えていない。スナップショットのフィクスチャで古い文を固定していたものは無かった。

## 4. 結果（この環境で実行）
環境: Python 3.13.18、uv 0.11.32、Docker 29.9.3、ruff 0.17.6、mypy 1.20.2、pytest 9.2.0。依存の追加・変更なし。

| 項目 | 結果 |
|---|---|
| `uv run ruff check .` | All checks passed! |
| `uv run ruff format --check .` | 497 files already formatted |
| `uv run mypy` | Success: no issues found in 120 source files |
| 関連の試験（新規・レポート・まとめ・受動 HTTP・境界・供給網・説明テンプレート） | 65 passed |
| `scripts/check-python.sh -q -rs`（全体） | 2774 passed / 16 skipped、"safety tests: no skips"、終了コード 0（491.00 秒） |

収集は 2786 → 2790 件（新規の 4 件だけ増。削除なし）。SKIP 16 件は既知のもの: Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得の失敗 1 件（この環境のプロキシの証明書による。TLS 検証は無効にしていない）。いずれも safety マーカーではない。
`apps/web` は変更していないため、`npm run lint`・`typecheck`・`build` は実行していない。

## 5. 受入基準の確認
| 受入基準 | 結果 |
|---|---|
| 利用者に見える文言が現状（能動検査は製品から起動しない、隔離はコンテナラボ／VM）と一致 | 満たす（§2。レポート・まとめは「製品から起動できないため行っていません」、技術注記は VM とコンテナラボの両方を挙げる） |
| ADR-011 の禁止語の機械検査に通る | 満たす（既存の禁止語の試験と新規の試験が合格） |
| 挙動（判定・状態）は変わらない | 満たす（状態・理由コード・件数・ピンは不変。新規の試験で `not_run` と VM の不合格を確認） |
| 安全境界を緩めない | 満たす（境界の判定・ポリシー・取り込みの条件のコードは変えていない。試験は完全一致・追加で強めただけ） |
| AGENTS.md の Definition of Done | 試験・lint・型検査が合格、要件 ID（FR15 FR17 NFR13 / T15 T25）、変更履歴（本記録）、既知の制限（§6）、差分は文言と試験だけ |

## 6. 既知の制限・残課題
- ADR（ADR-007 5・ADR-009 決定 4・ADR-012）、要件・設計・試験仕様（`01-requirements.md` FR19・NFR01、`02-design.md`、`03-testing.md` T28）、当時の証跡の「VM」の記述は未変更（AL-067 §1 のとおり人が更新する）。
- 能動検査を API・CLI に配線する場合は、レポート・まとめの文（`DYNAMIC_TESTING_NOT_PERFORMED`）を、その実行の有無に応じた文に変える必要がある（今は常に出す固定文）。新規の試験がその時点で落ちるので気づける。
- 読者に伝わるかの確認（T27 の理解度テスト）はしていない。
- 脅威モデル §8.1 の G8 の行（「利用者に見える出力の文…は未更新」）は、本 Issue では更新していない（指示により threat-model.md は変更しない）。統合後に人が更新する。

## 7. 再現手順
```bash
git checkout claude/al-078-stale-ui-text
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest -q tests/unit/test_dynamic_testing_wording.py tests/integration/test_reporting.py tests/integration/test_digest.py
scripts/check-python.sh -q -rs
git diff 4e0cae8 --stat
```
