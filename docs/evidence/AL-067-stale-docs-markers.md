# AL-067 ADR-024 と食い違うコード内の記述の修正と safety マーカーの補完 の記録

- 実施日: 2026-12-02 / 優先度: P1 / 要件: NFR01 / テスト: T02 T03
- 起点: [脅威モデル改訂案 v2 §8](../security/threat-model.md) の G8・G9（AL-053）
- 基準コミット: `039832e`（main + AL-065〜067 の起票）。ブランチ `claude/al-067-stale-docs-markers`
- 製品コードの挙動は変えていない。変えたのはコメント・docstring・試験のマーカー・文書だけ。
- ADR の本文（ADR-009 決定 4 など）は変えていない（人が更新する）。

## 1. G8: コード内の古い記述（コード側）
### 探し方
`apps/ packages/ scripts/ worker/ tests/ infra/ config/` を、日本語・英語の言い回しで検索した:
`VM`・`仮想マシン`・`Firecracker`・`QEMU`・`未提供`・`導入まで`・`導入されたら`・`未実装`・`TODO`・`not implemented`・
`動的`・`能動`・`無効`・`disabled`・`配線`・`適用ワーカー`・`AL-021 で`・`ADR 予定` など。見つけた各箇所を現行コード
（`safety.REQUIRED_BOUNDARY`、`boundary_check`、`boundaries.current_boundaries`、能動検査の各モジュールの import 元）と
ADR-024（採用）に照らして、食い違うものだけを直した。能動検査のモジュール（`active_worker`・`active_campaign`・
`active_reverify`・`docker_app_lab`・`active_lease`）が `routes/`・`cli.py`・`main.py` から import されていないことも確かめた
（= 能動検査は API・CLI に未配線）。

### 直した記述
| ファイル | 変更前 | 変更後（要旨） |
|---|---|---|
| `packages/core/src/aegis_core/safety.py` 冒頭 | 「動的検査は VM 境界の確認が必須」 | 動的検査は `DYNAMIC_VM` か `DYNAMIC_CONTAINER`（ADR-024）のいずれかが VERIFIED でなければ拒否。静的コンテナでは代替不可。VM 方式は未提供で、現状 VERIFIED になりうるのはコンテナラボだけ。能動検査は API・CLI に未配線で、`START_DYNAMIC_SCAN` を判定するのはライブラリの無人キャンペーン（`campaign_step` → `stop_reasons`）だけ |
| 同 `BoundaryKind.DYNAMIC_VM` のコメント | 「AL-009 で検証。未検証の間は常に拒否」 | ADR-009・ADR-012 の将来の選択肢。VM 方式が未提供のため `check_dynamic_vm_boundary` は常に不合格 |
| 同 `REQUIRED_BOUNDARY` の `VERIFY_REPAIR` のコメント | 「動的再検証は AL-021 で追加」 | 製品の再検証（`verify_worker`、AL-038）は静的コンテナ境界。能動検査での再検証（`active_reverify`）はこの表を通らず、各側のラボの境界が VERIFIED のときだけ送る（未配線） |
| `apps/api/src/aegis_api/boundary_check.py` 冒頭 | 「VM が使えない環境では静的コンテナ境界のみ検証でき、動的 VM 境界は…UNVERIFIED のまま（動的・能動機能は無効）」 | 測る境界は 3 種（静的コンテナ・コンテナラボ・VM）で、それぞれ誰がいつ測るか。コンテナラボは束の前ごとに測り直し VERIFIED のときだけ送る。能動検査は API・CLI に未配線。`docker_app_lab` の入力は形式の検査だけで、タグ・任意のマウントを受け付ける点は G3 |
| 同 `check_dynamic_vm_boundary` の docstring | 「常に VERIFIED にならない（動的・能動機能は無効）」 | 「（VM の経路では動的・能動検査を行わない）。能動検査の隔離は ADR-024 のコンテナラボ」 |
| `apps/api/src/aegis_api/boundaries.py` 冒頭 | 「UNVERIFIED のままで、動的・能動機能は無効」 | UNVERIFIED なら静的コンテナ境界を要する操作が拒否される。`current_boundaries` は静的と VM だけを返し、コンテナラボの境界はラボ側が測る。`accept_container_test_boundary` が false なら測らない（G7） |
| `packages/core/src/aegis_core/isolation.py` 冒頭 | 「静的検査コンテナと、動的・能動検査 VM の 2 種類」「1つでも欠ければ動的・能動機能は無効」 | 3 種類（静的・VM・コンテナラボ）。種別ごとの必須プローブがすべて成功しなければ VERIFIED にしない |
| 同 `EGRESS_PINNED_TO_TARGET` のコメント | 「能動検査 VM で追加」 | 「動的・能動検査の境界（VM・コンテナラボ）で追加」（`REQUIRED_PROBES` の実態どおり） |
| `packages/adapters/src/aegis_adapters/passive_http.py` 冒頭・2 つの docstring | 「専用 VM 境界が VERIFIED のときだけ」「VM 側で生成」 | 動的検査の境界（VM かコンテナラボ）。アダプターは渡された報告の状態だけを見る（種別は確かめない）。ZAP を起動する実行コードは無く、製品の経路から呼ばれない |
| `apps/api/src/aegis_api/settings.py` `accept_container_test_boundary` のコメント | 「ADR 予定: AL-021 で起票」 | ADR-013 の受け入れ設定。静的境界の実測もこれが true のときだけ（G7） |

### 実行される行が変わっていないことの確認
変更した 6 つの .py について、基準（`039832e`）と作業ツリーの AST を docstring を除いて比べた（コメントは AST に含まれない）。
使った一時スクリプトはリポジトリに置いていない（作業領域）。内容は「`ast.parse` し、Module・関数・クラスの先頭の文字列定数を除いて `ast.dump` を比べる」だけ。

```text
SAME (docstring 除く) / 全体 AST 差あり: apps/api/src/aegis_api/boundaries.py
SAME (docstring 除く) / 全体 AST 差あり: apps/api/src/aegis_api/boundary_check.py
SAME (docstring 除く) / 全体 AST 同一: apps/api/src/aegis_api/settings.py
SAME (docstring 除く) / 全体 AST 差あり: packages/adapters/src/aegis_adapters/passive_http.py
SAME (docstring 除く) / 全体 AST 差あり: packages/core/src/aegis_core/isolation.py
SAME (docstring 除く) / 全体 AST 差あり: packages/core/src/aegis_core/safety.py
```

「全体 AST 差あり」は docstring の差だけ（settings.py はコメントだけなので全体でも同一）。
`boundary_check.py` は冒頭の docstring と `check_dynamic_vm_boundary` の docstring だけで、他の作業（AL-066 等）が触る
`docker_app_lab`・`LabRunner`・実行の行には触れていない。

### 残した古い記述（AL-067 では直さない）
人が更新するもの（ADR・証跡・要件文書。ADR の本文は勝手に変えない）:

| 場所 | 記述 | 理由 |
|---|---|---|
| `docs/adr/ADR-009-isolation-and-platform.md` 決定 4（状態: 提案） | 「動的検査（ZAP・対象アプリ起動）は専用 VM の境界検証（AL-009）が合格するまで無効」、背景の「VM 境界が準備できない環境では動的機能を無効化」 | ADR 本文。ADR-024（採用）と矛盾。状態・本文の更新は人が決める |
| `docs/adr/ADR-012-active-testing.md`「既知の制約・残リスク」 | 「隔離 VM の実方式…は AL-009 で確定（未実装）」「VM・隔離が用意できない環境では能動検査は常に無効」、決定の見出し「隔離 VM 内のみ」 | ADR 本文。ADR-024 が「変更する決定: ADR-012」としているが、ADR-012 側に追記が無い |
| `docs/adr/ADR-007-scanner-versions.md` 5 | 「ZAP は AL-009（VM 境界の検証）完了まで無効」 | ADR 本文。ZAP の実行コードが無いこと自体は事実 |
| `docs/evidence/AL-009-isolation.md`（11–12・42 行目） | 「動的・能動検査…は VM 隔離方式の導入まで無効」 | 当時の記録。証跡の書き換えは人の判断 |
| `docs/evidence/AL-015-passive-http.md`、`AL-007-policy.md`、`AL-030-independent-review.md` | 「動的 VM 境界が VERIFIED のときだけ」「VM 方式導入まで無効」 | 同上（当時の記録） |
| `docs/01-requirements.md` FR19・NFR01、`docs/02-design.md` 冒頭、`docs/03-testing.md` T28 | 「隔離VM内で能動スキャン」「VM外」 | 要件・設計文書。ADR-024 に合わせるかは人の判断 |
| `docs/review/P0-review-guide.md` 46 行目 | v1 の TB3・TH06・TH17 の VM 前提を引用 | 脅威モデル v2 の採用後に人が更新 |

挙動・データの変更になるため AL-067 では変えないもの（変えるなら別 Issue）:

| 場所 | 内容 |
|---|---|
| `apps/api/src/aegis_api/reporting.py` 106 行目、`digest.py` 106 行目 | 報告・週次まとめに出る文「動的・能動検査は隔離 VM 境界が未確認のため実施していません。」。実施していないのは事実だが、理由は現状「API・CLI に未配線」。利用者に見える文の変更 |
| `packages/adapters/src/aegis_adapters/passive_http.py` の `notes` | 「dynamic VM boundary not verified; passive HTTP scan disabled」（結果に入る文字列） |
| `apps/api/src/aegis_api/boundary_check.py` `check_dynamic_vm_boundary` の `detail` | 「no VM isolation backend configured; active testing disabled」（VM の境界報告の文字列。VM の経路では事実だが、能動検査全体が無効と読める） |
| `config/scanners.lock.json` ZAP の `notes` | 「Disabled until AL-009 verifies the VM boundary.」（設定データ。供給網の試験が読む） |

## 2. G9: safety マーカーの補完
### 方針
- `scripts/check-python.sh` は JUnit の結果から `safety` の印が付いた試験の SKIP を探し、1 件でもあれば失敗する
  （`tests/conftest.py` が `@pytest.mark.safety` の試験に印を付ける）。マーカーの無い試験は SKIP しても CI は通る。
- 付ける基準: その試験を SKIP すると、壊れた安全上の約束（隔離・承認・秘密情報の除去・検査不能を合格にしない・
  禁止パス・予算の fail-closed・AI 出力を実行しない・既定拒否）が見えなくなるもの。
- 付けない: Docker と固定イメージを要する試験。repo の方針（AL-056・AL-058 の記録「Docker の試験は環境依存のため付けない」、
  `test_external_finding_e2e.py` の「docker と固定イメージが無ければ skip（safety ではない）」）どおり。付けると Docker の無い
  環境の CI が必ず落ちる。
- 試験の中身（アサーション・入力）は変えていない。マーカーと 1 行のコメントを足しただけ。

### 付けた試験（44 件。収集は safety 1625 → 1669 件、全体 1999 件は不変）
| ファイル | 件数 | 付け方 | 守る約束 |
|---|---|---|---|
| tests/unit/test_audit_sarif.py | 5 | モジュール全体 | AI の自由文・再現テストのコードを SARIF に書き出さない、重大度・確度の上限（高確度でも warning・確度 low）、未検証の仮説クラス・確度の拒否（G9 で名指しの残り） |
| tests/unit/test_unattended_setting.py | 3 | モジュール全体 | 無人能動検査は既定で無効、bool 以外を拒否（ADR-012） |
| tests/unit/test_policy_mapping.py | 9 | モジュール全体 | 失効したポリシー・未知の操作・壊れた操作一覧を許可にしない（既定拒否）、ダイジェストが内容に従う |
| tests/integration/test_db_migrations.py | 11 | 試験ごと | 観測のパスに絶対パス・親への移動を DB が拒否（7）、監査のメタデータに生のバイト列・入れ子・巨大な値を載せない（3）、状態の変更と監査が片方だけ残らない（1） |
| tests/unit/test_supply_chain.py | 12 | 試験ごと | 実行するイメージのダイジェスト固定（1）、固定されていない・追跡できない記載の拒否（9）、Gitleaks に値の一部を出力させない（1、ADR-007）、Semgrep の外部送信（メトリクス）を止める（1） |
| tests/unit/test_wrapper_sinks.py | 2 | 試験ごと | 対象コードを import・実行しない、シンボリックリンクをたどらない・上限を守る |
| tests/unit/test_codemap.py | 2 | 試験ごと | コードの地図・網羅の記録にコードの本文を出さない（ADR-021 §K.2） |

AL-053 の G9 が名指しした試験のうち、`test_active_plan.py`・`test_active_sarif.py`・`test_verify_active_fix.py`・
`integration/test_active_campaign.py`・`test_active_worker_e2e.py`・`test_active_reverify.py` は AL-056（PR #7）で付与済み、
AL-058（PR #11）で追加された能動検査の試験もすべて付与済みだった。残っていたのは `test_audit_sarif.py` だけ。

### 付けなかった試験と理由
| 試験 | 理由 |
|---|---|
| `tests/integration/test_app_lab_docker.py`・`test_boundary_docker.py`・`test_codex_container_docker.py`・`test_codemap_docker.py`・`test_test_deps_container.py`・`test_external_finding_e2e.py`・`test_*_docker.py`（Bandit・Gitleaks・Opengrep・Semgrep・Trivy・wrapper_sinks）、`tests/security/test_redteam_inputs_docker.py`・`test_repro_docker.py`・`test_stdlib_shadowing_docker.py`、`tests/unit/test_test_runner.py` の Docker を使う 2 つの試験関数 | 実 Docker と固定イメージが必要（repo の方針）。安全上の内容を含むが、Docker の無い環境で SKIP になる。CI で SKIP を検出したいなら、Docker を必須にする CI ジョブを別に設ける判断が要る（下記の残課題） |
| `test_advisory_severity.py`・`test_cve3_severity.py`・`test_eval_report.py`・`test_benchmark_metrics.py`・`test_slice_coverage.py`・`test_blind_review_shards.py`・`integration/test_realistic_fp.py` | 評価・ベンチマークの集計、誤検出率の測定。安全上の約束ではない |
| `test_codemap.py` の残り 20 件、`test_codemap_budget.py`、`test_codemap_export_slices.py` | 検出・切り出しの正しさ（精度）。コードの地図の安全境界（出力の検証・リンク・実行しない）は `tests/security/test_codemap_untrusted.py`（safety 済み）が持つ。`test_file_windows_respect_review_limits` は評価用スクリプトの窓が送信上限に収まることの確認で、上限の強制は `audit_review` 側（超えれば `input_too_large` で送らない）にあるため、SKIP しても安全の破れは隠れない |
| `test_db_migrations.py` の残り（スキーマ・外部キー・一意性・CHECK 制約・UTC） | データの整合性（NFR03）。安全上の判定は `test_safety_policy.py` 等（safety 済み）にある |
| `test_supply_chain.py` の残り（候補の一覧・法務確認済みなら配布可・重複・uv.lock） | 追跡性の確認で、安全境界ではない（配布不可の判定は既に safety） |
| `test_wrapper_sinks.py` の残り 8 件 | 検出の正しさ。生成規則の検証（未信頼の入力の拒否）は既に safety |

### 検出力の確認（リポジトリは変更せずに実施）
作業領域に置いた pytest プラグイン（収集した試験に `skip` を付けるだけ）を `-p` で読み込み、新たに付けた 3 ファイルの試験を
強制的に SKIP させた:

```bash
PYTHONPATH=<作業領域>/probe scripts/check-python.sh -q -p skipprobe \
  tests/unit/test_unattended_setting.py tests/unit/test_audit_sarif.py tests/unit/test_policy_mapping.py
```

結果: 17 skipped、`safety tests skipped (release-blocking):` に 17 件が並び、終了コード 1。
`check-python.sh` の判定は `safety` の印が付いた試験だけを見るため、マーカーを付ける前は同じ SKIP でも失敗しない
（基準のコードでの実行はしていない。スクリプトの判定条件からの帰結）。

## 3. 脅威モデル §8 の対応状況の注記
[threat-model.md](../security/threat-model.md) に「§8.1 対応状況（2026-12-02 時点の事実の注記、AL-067）」を追加し、G1〜G13 の
各項目に、対応した Issue・PR と残りを記した。§8 の表そのもの（内容・根拠・到達性・提案）と、脅威・対策の記述は変えていない。
版の状態は「改訂案 v2（人間レビュー待ち）」のまま。変更履歴に注記の行を 1 行足した。

| 状態 | 項目 |
|---|---|
| 対応済（ライブラリ） | G1（AL-058 PR #11）、G2・G12（AL-056 PR #7） |
| 一部対応 | G3（AL-052 PR #5。対象イメージ・マウントは AL-054 L-2 として人の判断待ち）、G4・G11（AL-058 PR #11）、G10（AL-063 PR #14） |
| 対応済（AL-067 分は作業中） | G9（AL-056・AL-058・AL-067） |
| 作業中 | G5（AL-065）、G8 のコード側（AL-067）、G13（AL-066） |
| 未対応 | G6・G7（未起票。ADR・人の判断） |

各項目の根拠は AL-052・AL-054・AL-056・AL-058・AL-063 の記録の「変更」「既知の制限」の節。PR 番号は main のマージコミット
（`3b280ce` #5、`4137d76` #7、`bcff086` #11、`58f27bd` #14）で確かめた。

## 4. 結果（この環境で実行）
環境: Python 3.13.18、uv 0.11.32、Docker 29.9.3、ruff 0.17.6、mypy 1.20.2、pytest 9.2.0。依存の追加・変更なし。

| 項目 | 結果 |
|---|---|
| `uv run ruff check .` | All checks passed! |
| `uv run ruff format --check .`（Markdown 内の Python も対象） | 444 files already formatted |
| `uv run mypy` | Success: no issues found in 116 source files |
| `scripts/check-python.sh -q -rs -m safety`（マーカーを足した 7 ファイル） | 87 passed / 142 deselected、"safety tests: no skips" |
| `scripts/check-python.sh -q -rs`（全体） | 1983 passed / 16 skipped、"safety tests: no skips"（331.53 秒。収集 1999 件は基準と同じ。試験の追加・削除なし） |

SKIP 16 件は基準と同じ: Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得の失敗 1 件
（この環境のプロキシの証明書による。TLS 検証は無効にしていない）。いずれも safety マーカーではない。

## 5. 受入基準の確認
| 受入基準 | 結果 |
|---|---|
| コード内の説明が実装と ADR-024 に一致する（挙動は変更しない） | 満たす（コメント・docstring。AST 比較で実行される行は不変）。利用者に見える出力の文は挙動の変更になるため対象外とし、§1 に残りとして記した |
| 安全上の約束を守るテストに safety マーカーがあり、SKIP で CI が失敗する | 満たす（44 件追加、強制 SKIP で `check-python.sh` が終了コード 1）。Docker の試験は方針どおり対象外（§6） |
| 脅威モデル改訂案 §8 に対応状況が注記される | 満たす（§8.1。版の状態は改訂案のまま） |
| 安全境界を緩めない | 満たす（実行される行・試験のアサーションは不変。マーカーは SKIP の検出を広げるだけ） |
| AGENTS.md の Definition of Done | 試験・lint・型検査が合格、要件 ID（NFR01 / T02 T03）、変更履歴（脅威モデルの変更履歴と本記録）、既知の制限（§6）、差分はコメント・マーカー・文書だけ |

## 6. 既知の制限・残課題
- **Docker の試験の SKIP は CI で検出されない**: 隔離境界の実測（`test_boundary_docker.py`）や能動検査ラボの一気通し
  （`test_app_lab_docker.py`）など安全上重要な試験が、Docker の無い環境では SKIP になり CI は通る。repo の方針どおり
  マーカーは付けなかった。リリース判定でこれらの実行を必須にするなら、Docker を必須とする CI ジョブ（または
  `-m docker_safety` のような別マーカーと別の判定）を人が決める必要がある。
- **`audit_review` の送信上限（`input_too_large`）を直接確かめる試験が見当たらない**: `MAX_INPUT_CODE_CHARS` を超える
  切り出しを送らない判定は製品コードにあるが、それを直接たたく試験は `tests/` に無い（`test_codemap_export_slices.py` は
  評価スクリプト側の窓の大きさを確かめるだけ）。試験の追加は本 Issue の範囲外。
- §1「残した古い記述」の ADR・証跡・要件文書、利用者に見える出力の文は未変更。
- 脅威モデルの注記は 2026-12-02 時点の事実。AL-065・AL-066・AL-067 は main に未統合なので、統合後に「作業中」の行を更新する必要がある。

## 7. 再現手順
```bash
git checkout claude/al-067-stale-docs-markers
uv run ruff check . && uv run ruff format --check . && uv run mypy
scripts/check-python.sh -q -rs
uv run pytest --collect-only -q -m safety | tail -1   # 1669/1999（基準 039832e では 1625/1999）
git diff 039832e --stat
```
