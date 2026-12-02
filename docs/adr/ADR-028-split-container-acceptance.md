# ADR-028 受け入れ設定 `accept_container_test_boundary` を「静的検査の境界」と「対象のテスト実行」に分け、取り込みを専用の操作にする

- 状態: 採用（2026-12-02 利用者決定: 推奨案と Q1〜Q5 の推奨回答）
- 日付: 2026-12-02（提案）/ 2026-12-02（採用・AL-075 で実装）
- 関連: AL-071, AL-075, AL-053, AL-021, AL-038, AL-042, AL-044, AL-045, ADR-009, ADR-013, ADR-014, ADR-020, FR04, FR05, FR11, NFR01, NFR02, T02, T03, T11,
  [脅威モデル（改訂案 v2）](../security/threat-model.md) §2.2・§4・§8 G7・TH33, [AL-071 の記録](../evidence/AL-071-adr-proposals.md),
  [AL-075 実装記録](../evidence/AL-075-split-acceptance.md)

## 背景
脅威モデル v2 §8 G7（TH33）: 1 つの設定 `accept_container_test_boundary` が、静的検査の境界の測定と、対象のテスト（対象コード）の実行の受け入れを兼ねている。
静的検査だけを使いたい利用者も、対象コードの実行を受け入れないと静的検査・SARIF 取り込み・再検証を使えない。
また SARIF 取り込みは境界（コンテナ）を使わないのに、検査の開始（`START_STATIC_SCAN`）の判定を流用している（ADR-020 の注記）。提案時点では実装を含まない（実装は AL-075、下記「決定」「実装での差分」）。

### 現状の事実（コードと試験）
- `apps/api/src/aegis_api/settings.py`: `accept_container_test_boundary: bool = False`。`load_settings` は真偽値でなければ起動を拒否する。
  トップレベルの未知のキーは拒否しない（読み飛ばす）。
- `boundaries.measure_static_boundary`: 設定が偽なら**測らずに** `UNVERIFIED` を返す。真なら `check_static_container_boundary` を実行する
  （測定に失敗すれば `UNVERIFIED`、プローブが不合格なら `FAILED`。設定は実測を上書きしない）。呼び出しは管理 API の起動時（`main.create_app`）と
  ワーカーの起動時（`cli.cmd_worker`、API の結果を信用せず自分で測る）。
- `aegis_core.safety.REQUIRED_BOUNDARY`: `START_STATIC_SCAN` と `VERIFY_REPAIR` は `STATIC_CONTAINER` が VERIFIED であることを要求する。
- 静的境界を要求する経路: 検査の開始（`routes/runs.start_run`）、事前確認（`routes/policy.preflight`）、ワーカーの再評価（`scan_worker._authorize`）、
  SARIF 取り込み（`routes/imports.py` が `Operation.START_STATIC_SCAN` で評価）、再検証（`verify_worker.run_repair_verification` が `VERIFY_REPAIR` で評価）。
- テスト実行の可否: `test_runner.select_test_runner(static_boundary=…, accepted=settings.accept_container_test_boundary, …)` は
  「VERIFIED かつ受け入れ」のときだけ実行ランナーを返す（`routes/repairs.run_verify_repair`）。依存導入（ADR-014）はさらに
  `accept_test_dependency_install` も必要。製品の経路では VERIFIED は受け入れが真のときにしか起きないため、実質 1 つの設定ですべてが決まる。
- 本作業での確認（作業用の試験、既存の試験は変更していない）: 既定の設定で `measure_static_boundary` は `UNVERIFIED`。登録・所有確認・
  `start_static_scan` を許可したポリシーがあっても、SARIF 取り込みは 403（`boundary_not_verified`）、事前確認（`start_static_scan`）の理由は
  `["boundary_not_verified"]` だけ、検査の開始は 403。
- 既存の試験は受け入れを真にした harness（`tests/api_support.make_harness` は受け入れが真なら境界を VERIFIED とみなす）で静的検査・取り込み・再検証を確かめている。
  `tests/unit/test_test_runner.py::test_runner_selected_only_when_verified_and_accepted` は「VERIFIED かつ受け入れ」の組み合わせ表を確かめる。
- ポリシーの `allowed_operations` は操作名の JSON 配列で、未知の操作名は読み飛ばす（`policy._parse_operations`、既定拒否に倒れる）。

## 決める事項
1. 静的検査の境界の受け入れと、対象のテスト実行の受け入れを分けるか。分けるなら名前・既定値・依存関係。
2. SARIF 取り込みの判定を、検査の開始から切り離すか（専用の操作 `import_findings`）。
3. 既存の設定（`accept_container_test_boundary = true`）とポリシー（`start_static_scan` だけを許可）の移行。

## 選択肢

### 1. 設定の分け方
| 案 | 内容 | 長所 | 短所 |
|---|---|---|---|
| 1a. 現状維持 + 説明 | 1 つの設定のまま、画面・文書で「静的検査にもテスト実行の受け入れが要る」と説明 | 変更なし | TH33 が残る。静的検査だけを望む利用者に対象コードの実行を受け入れさせる |
| 1b. 静的境界は常に測る、テスト実行だけ受け入れ制 | 設定なしで静的境界を測り、VERIFIED なら静的検査・取り込み・再検証の検査部分を許可。テスト実行は `accept_target_test_execution` | 設定が 1 つ減る。静的検査は「境界の実測」だけで決まる（ADR-009 の考え方に近い） | **既定の挙動が変わる**（今は既定で何も動かないが、既定で Docker を使い検査が動くようになる）。既定を緩める変更は人の決定事項 |
| 1c. 2 つの受け入れ設定（推奨） | `accept_static_container_boundary`（静的境界を測り、静的検査・再検証の検査部分を許可）と `accept_target_test_execution`（対象のテスト・再現テストの実行を許可。前者と VERIFIED が前提）。どちらも既定は偽 | 既定の挙動を変えない（既定では何も動かない）。静的検査だけの利用者は対象コードを実行しない構成を選べる | 設定が 1 つ増える。移行が要る |

### 2. 取り込みの判定
| 案 | 内容 | 長所 | 短所 |
|---|---|---|---|
| 2a. 現状維持（`START_STATIC_SCAN` を流用） | — | 変更なし | 取り込みにコンテナの境界は要らないのに要求する。ポリシーで「検査は許すが取り込みは許さない」を表せない |
| 2b. 専用の操作 `IMPORT_FINDINGS`（推奨） | `Operation.IMPORT_FINDINGS = "import_findings"` を追加。`REQUIRED_BOUNDARY` には載せない（境界不要）。登録・所有確認・ポリシー（有効・期限・操作の許可）・プロジェクトが有効・登録パスのすり替えなし（既存の確認）は従来どおり要求 | 取り込みと検査の許可を別々に決められる。境界の測定と無関係になる | 境界を要求しなくなる分、取り込みの可否はポリシーの明示の許可だけで決まる（下の移行で fail-closed にする） |

## 推奨: 1c + 2b、移行は fail-closed
1. **設定を 2 つにする。** 既定はどちらも偽。
   - `accept_static_container_boundary`: 真なら API・ワーカーの起動時に静的境界を測る（`measure_static_boundary` の条件をこちらに替える）。
     VERIFIED なら `START_STATIC_SCAN`・`VERIFY_REPAIR`（検査の再実行）の境界条件を満たす。対象コードは実行しない（検査器はコードをデータとして読む）。
   - `accept_target_test_execution`: 真で、かつ静的境界が VERIFIED のときだけ、固定テスト・再現テストを実行する（`select_test_runner` の `accepted` をこちらに替える）。
     静的境界の受け入れが偽なら境界は測られないので、テストも実行されない（依存関係は境界の状態で自然に強制される。設定の読み込みでも
     「テスト実行だけ真」は警告を出す）。
   - `accept_test_dependency_install`（ADR-014）は `accept_target_test_execution` を前提にする（条件の置き換えのみ。挙動は同じ）。
2. **取り込みを `IMPORT_FINDINGS` にする。** `routes/imports.py` は `Operation.IMPORT_FINDINGS` で評価する。境界は要求しない。
   取り込みが検査の結果ではなく「外部の主張」であることは、従来どおり `rule_namespace = "external:<取り込み元>"` と run（trigger=`import`）で区別する。
3. **移行（fail-closed）。**
   - 設定: 旧キー `accept_container_test_boundary` は 1 版の間だけ読み、**`accept_static_container_boundary` の別名としてだけ扱う**。
     テスト実行は新キー `accept_target_test_execution` を明示しない限り行わない（旧キーが真でもテストは unknown になる。合格にはならない）。
     旧キーが書かれていれば起動時に警告をログに出し、監査に設定の移行を記録する。旧キーと新キー（`accept_static_container_boundary`）が両方あって値が違えば起動を拒否する。
     次の版で旧キーは起動時に拒否する。
   - ポリシー: 既存のポリシーの行は書き換えない（版は監査の記録でもあるため）。`import_findings` を含まないポリシーでは取り込みは
     `operation_not_permitted` で拒否される。利用者が新しい版のポリシーで `import_findings` を許可すると使える。画面で「取り込みにはポリシーの許可が必要」と示す。
   - これにより、移行の直後は「静的検査・再検証の検査部分は従来どおり」「テスト実行と取り込みは利用者が改めて許可するまで止まる」になる。
     緩む方向の変化は、利用者の明示の設定・ポリシー変更なしには起きない。

### 推奨の判定表（移行後）
| 設定（静的境界 / テスト実行） | 静的境界 | 静的検査 | 再検証（検査の再実行） | 固定テスト・再現テスト | SARIF 取り込み |
|---|---|---|---|---|---|
| 偽 / 偽（既定） | 測らない（UNVERIFIED） | 拒否 | 拒否 | 実行しない | ポリシーが `import_findings` を許可すれば可 |
| 真 / 偽 | 測る | VERIFIED なら可 | VERIFIED なら可（テストは unknown → verified にならない） | 実行しない | 同上 |
| 真 / 真 | 測る | VERIFIED なら可 | VERIFIED なら可 | VERIFIED なら実行 | 同上 |
| 偽 / 真 | 測らない | 拒否 | 拒否 | 実行しない（警告） | 同上 |

再検証は、テストが unknown のとき verified にならない（`aegis_core.verification` の `BASELINE_TESTS_NOT_PASSED` / `CANDIDATE_TESTS_NOT_PASSED`、ADR-013 §4）。
「真 / 偽」で verified にならないことは画面で理由を示す（ADR-011）。

## 残るリスク
- 「真 / 偽」の利用者は、修正の再検証で verified を得られない（テストが unknown のため）。静的検査だけの利用では再検証の価値が下がる。
  これは現状の「受け入れないと何も使えない」よりは狭い制約で、安全側。
- 取り込みが境界と無関係になるため、既定（設定がすべて偽）でもポリシーが `import_findings` を許せば取り込める。取り込みは対象コードを実行せず、
  本文は信頼しないデータとして扱う（ADR-020 §2・TB9）が、脅威モデル G5（取り込み元の名前・重大度の偽装）は本 ADR では解決しない。
- 旧キーを静的境界の別名として扱う 1 版の間、旧キーの意味（テスト実行も含む）を期待している利用者は、テストが unknown になったことに気付く必要がある
  （警告・監査・画面の理由で知らせる）。
- 未知のトップレベルキーを拒否しないため、新キーの書き間違いは黙って偽（既定）になる。安全側だが、利用者には「設定が効かない」と見える。

## 受入テスト案（採用後の実装で追加・更新。既存の試験の意図は弱めない）
| ID | 内容 | 期待 |
|---|---|---|
| T03-S1 | 設定の読み込み: 新キー 2 つの既定は偽、真偽値以外は起動拒否 | 期待どおり |
| T03-S2 | 旧キーのみ真 | `accept_static_container_boundary` が真、`accept_target_test_execution` は偽、警告ログと監査の記録 |
| T03-S3 | 旧キーと新キー（静的境界）の値が食い違う | 起動拒否 |
| T03-S4 | 「テスト実行だけ真」 | 起動はするが警告。境界は測られず、テストは実行されない |
| T03-S5 | `measure_static_boundary`: 静的境界の受け入れが偽なら測らない（docker を呼ばない）、真なら測る（テスト実行の設定に依らない） | 代役の DockerRunner で呼び出しの有無を確認 |
| T11-S6 | `select_test_runner`: VERIFIED × 静的境界の受け入れ × テスト実行の受け入れ × 依存導入の全組み合わせ | 実行ランナーは「VERIFIED かつテスト実行の受け入れ」のときだけ。依存導入はさらに `accept_test_dependency_install` のときだけ（既存の組み合わせ表の試験は、引数名の置き換えだけで意図を保つ） |
| T03-S7 | API: 「真 / 偽」で静的検査の開始・事前確認は許可、verify-run はテストを実行せず判定は verified にならない（理由がテスト unknown） | 期待どおり |
| T03-S8 | API: 既定（偽 / 偽）で、ポリシーが `import_findings` を許可 → 取り込み 201、`start_static_scan` だけを許可 → 403 `operation_not_permitted` | 期待どおり。監査の操作名が `import_findings` |
| T03-S9 | 取り込みは境界の状態（UNVERIFIED・FAILED・UNKNOWN）に依らず、登録・所有確認・ポリシーの期限・取消・プロジェクトの状態・パスのすり替えでは従来どおり拒否 | 既存の `test_sarif_import_api.py` の拒否の試験がすべて合格（ポリシーの操作名だけを置き換える） |
| T03-S10 | 事前確認で `import_findings` を評価できる。`REQUIRED_BOUNDARY` に `IMPORT_FINDINGS` が無い | 期待どおり |
| T03-S11 | 既存のポリシーの行が移行で書き換わらない（DB の内容が前後で同じ） | 期待どおり |
| T03-S12 | 画面・報告: 2 つの受け入れの状態を別々に表示し、「静的検査のみ」の構成で verified にならない理由を平易に示す | 期待どおり |

既存の試験で `make_harness(..., accept_container_test_boundary=True)` を使うものは、静的検査だけを確かめる試験は `accept_static_container_boundary=True`、
テスト実行を確かめる試験は両方を真に置き換える（期待値は変えない）。

## 決定してほしいこと（人のレビュー）
- Q1: 設定を 2 つに分ける（1c）でよいか。1b（静的境界は常に測る）は既定の挙動を変えるため推奨しないが、望むか。
- Q2: 設定名は `accept_static_container_boundary` / `accept_target_test_execution` でよいか。
- Q3: 旧キーを 1 版の間「静的境界の別名だけ」として読む移行でよいか（テスト実行は改めて明示が必要）。それとも旧キーがあれば起動拒否にするか。
- Q4: 取り込みを専用の操作 `import_findings` にし、既存のポリシーには自動で付け足さない（改めて許可が必要）でよいか。
- Q5: 取り込みに何らかの追加条件（例: 静的境界の受け入れ、または AI 送信と同じ人の承認）を残すか。推奨は「ポリシーの明示の許可のみ」。

## 採らない場合
TH33 は「要判断」のまま残り、静的検査だけを使いたい利用者にも対象コードの実行の受け入れを求める形が続く。SARIF 取り込みは境界の測定に結び付いたまま。

## 決定（2026-12-02）
利用者「推奨で進めて」（2026-12-02）により、推奨案（1c + 2b、移行は fail-closed）と Q1〜Q5 の推奨回答を採用した。

| 問 | 決定 |
|---|---|
| Q1 | 1c（2 つの受け入れ設定）。1b（静的境界を常に測る）は既定の挙動を変えるため採らない |
| Q2 | `accept_static_container_boundary` / `accept_target_test_execution`（どちらも既定 false） |
| Q3 | 旧キー `accept_container_test_boundary` は 1 版の間だけ `accept_static_container_boundary` の別名として読む（警告・監査）。テスト実行は新キーの明示が必要。旧キーと新キーの値が食い違えば起動を拒否 |
| Q4 | 取り込みを独自の操作 `import_findings` にする。既存のポリシーには自動で付け足さない（新しい版で明示的に許可するまで拒否） |
| Q5 | 追加の条件は残さない。取り込みは登録・所有確認・ポリシーの明示の許可（有効・期限内）と、従来どおりのプロジェクトが有効・登録パスのすり替えなし |

### 旧キーの削除（次の版）
- AL-075 を含む版では、旧キーを静的境界の別名として読む（上記）。
- **次の版で、`config.toml` に旧キー `accept_container_test_boundary` が書かれていれば起動を拒否する**（値に依らない）。
  別名の読み込み（`settings._acceptance` の旧キーの分岐、`CONFIG_NOTICE_LEGACY_ALIAS`）と、別名の試験
  （`tests/unit/test_acceptance_settings.py` の旧キーの試験、`tests/integration/test_split_acceptance_api.py` の旧キーでの起動の試験）を、
  起動拒否の試験に置き換える。作業は別の Issue で行う（AL-075 の時点で未起票）。

## 実装での差分（AL-075）
提案本文に推奨が無かった点・本文と異なる点と、その理由。ADR に推奨が無い点は、最も fail-closed な選択にした。安全境界を緩める変更はない。

1. **旧キーが false でも注意として扱う**: 書かれていれば値に依らず警告・監査を残す（次の版で拒否されることを早く知らせるため）。
2. **矛盾の判定は旧キーと `accept_static_container_boundary` の間だけ**: 旧キーはテスト実行の意味を持たないため、
   `accept_target_test_execution` とは比べない。値が一致すれば起動するが注意（`legacy_key_alias`）は残す。
3. **前提の欠けた受け入れは起動するが警告・監査する**: 「テスト実行だけ真」（`tests_without_static`）に加え、
   「依存導入が真でテスト実行が偽」（`deps_without_tests`）も同じ扱い。どちらも実行時の判定で効かない（緩む方向に働かない）。
4. **`select_test_runner` は静的境界の受け入れも独立に要求する**（多重防御）: 製品の経路では静的境界を受け入れなければ
   境界は測られず VERIFIED にならないが、呼び出し側が実測以外の値を渡しても、静的境界の受け入れ・実測 VERIFIED・
   テスト実行の受け入れの 3 つが揃わなければ実行ランナーを返さない。返さない理由は短い固定語
   （`static_not_accepted` / `boundary_not_verified` / `tests_not_accepted`）で、verify-run の応答 `tests_not_run` に出す。
5. **取り込みの判定は境界の状態を受け取らない**: `imports.import_gate` と内部の経路 `import_internal_sarif`（AL-065）から
   引数 `boundaries` を削除した（境界を判定に使わないことを型で示す）。内部の経路（能動検査・AI 監査の書き出し）も
   `import_findings` の許可が必要になった（以前は `start_static_scan` と静的境界 VERIFIED）。予約名・確度の扱い（AL-065）は変えていない。
6. **監査**: 取り込みの監査（`run.import`、許可・拒否とも）に `operation: import_findings` を加えた。設定の注意は起動時
   （API: `create_app`、ワーカー: `aegis worker`）に `settings.notice` として残す。値にキー名を入れると共通マスク（AL-010）が
   長い識別子を高エントロピーとして伏せるため、キー名は項目名（例: `accept_container_test_boundary: true`）として残し、
   警告のログの文にも伏せられる長いキー名を入れていない。
7. **事前確認**: `import_findings` は他の操作と同じく要求したプロファイルとポリシーのプロファイルの一致を確かめる
   （取り込みの実際の判定はポリシーのプロファイルを使う）。境界は理由に出ない。
8. **画面**: 2 つの受け入れの状態を並べて表示する画面（T03-S12 の前半）は作っていない（設定を表示する画面が現状無い）。
   「静的検査のみ」の構成で verified にならない理由は、確認結果の説明の固定文（`config/explanations/verification-reasons.json` の
   `baseline_tests_not_passed`・`candidate_tests_not_passed`・`repro_unknown`）と verify-run の応答 `tests_not_run` で示す。
   取り込みの拒否の文は「取り込み（import_findings）の許可が要る」ことを示すように改めた。
