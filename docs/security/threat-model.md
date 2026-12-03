# 脅威モデルと安全ポリシー（AL-003 / 改訂 AL-053）

- 版: **v2（2026-12-01 作成、2026-12-02 採用: 利用者「推奨で進めて」により改訂案 v2 を採用、AL-053）**。v1 = 0.1（2026-11-30、AL-003）
- 採用後に対応した項目は §8.1 の対応状況を参照（AL-056〜AL-070）。未解決の G6・G7 は ADR-027・ADR-028（提案）で扱う。
- 関連: FR02, FR03, FR19〜FR21, NFR01, NFR02, NFR05, NFR06, NFR12 / T02, T03, T06, T10, T11, T17, T18, T22, T23, T28〜T30 /
  ADR-004, ADR-005, ADR-009, ADR-012, ADR-013, ADR-014, ADR-015, ADR-020, ADR-021, ADR-022, ADR-023, ADR-024
- 実装（判定）: `packages/core/src/aegis_core/safety.py`（判定）、`permissions.py`（権限表）、`isolation.py`（境界の必須プローブ）、`campaign.py`（無人キャンペーンの停止判定）
- 試験（判定）: `tests/unit/test_safety_policy.py`、`tests/unit/test_permissions.py`、`tests/unit/test_isolation.py`、`tests/unit/test_campaign.py`（いずれも `@pytest.mark.safety`）
- 各脅威の実装箇所・試験は §3 の表と §3.1 に記す。「状態」の語: **実装済**（製品の経路で効く）／**部品のみ**（ライブラリと試験にあり、API・CLI から呼ばれない）／**一部**（対策に穴・未達がある）／**残余**（防げないものを明示して受容を求める）。

## 0. 変更履歴
| 版 | 日付 | 内容 |
|---|---|---|
| v2 更新 | 2026-12-02 | TH19・TH33 と §8.1 の G3・G5〜G9・G11 を AL-065〜075 の統合後の状態に更新 |
| v2 採用 | 2026-12-02 | 利用者の判断（推奨案の採用）で改訂案 v2 を採用。§8.1 に対応状況（AL-065〜AL-071 を含む） |
| 0.1（v1） | 2026-11-30 | AL-003 初版 |
| 改訂案 v2 | 2026-12-01 | AL-053。下記「v1 からの変更点」 |
| 改訂案 v2（注記） | 2026-12-02 | AL-067。§8.1 に G1〜G13 の対応状況（対応した Issue・PR と残り）を事実として注記。脅威・対策の記述と版の状態（改訂案、人間レビュー待ち）は変えていない |

### v1 からの変更点（v2）
1. **TB3・TH06・TH17 と採用済み ADR-024 の矛盾を解消**。v1 は「専用 VM の境界確認まで動的は常に拒否、コンテナ境界では代替不可」「動的は VM 必須」としていたが、
   ADR-024（2026-12-01 採用）に合わせ、動的・能動検査の境界を「`dynamic_vm` または `dynamic_container`（コンテナラボ）のいずれかが VERIFIED」に改めた。
   VM の経路（ADR-012）は将来の選択肢として残し、現状は VERIFIED にならないことを明記。コンテナがホストカーネルを共有する残余リスクは TH17 に残す。
   あわせて「現時点で能動検査は API・CLI から到達できない」ことを事実として記した（§2.1）。
2. 信頼境界 TB8〜TB11 を追加（能動検査ラボ内、外部の検出結果の取り込み、依存の取得、AI エージェント CLI）。TB3・TB4・TB5・TB7 の記述を拡張。
3. 脅威 TH20〜TH33 を追加（能動検査・無人キャンペーン・ラボ起動・能動の再検証・SARIF・依存導入・外部モデル・エージェント CLI・AI 監査・テスト実行・画面操作・設定の結合）。
4. 既存 TH05・TH07・TH08・TH11・TH12・TH15・TH16・TH19 の対策・状態を現行コードに合わせて更新（ID は不変）。
5. §4 判定ルールの境界条件、§5 停止条件（キャンペーン固有の停止）、§6 権限表（`permissions.py` に無い実行主体を「実態」として追記）を更新。
6. §8「未解決・要判断」を新設し、コードと ADR・安全上の主張が食い違う箇所（G1〜G13）を列挙。コードは変更していない。

## 1. 守る対象（資産）
| ID | 資産 | 失った場合 |
|---|---|---|
| A1 | ホスト（開発者 PC）のファイル・資格情報 | 検査対象や AI 出力経由でのホスト侵害 |
| A2 | 対象リポジトリのコードと Git 履歴 | 無承認の改変、main への混入 |
| A3 | Git 公開用資格情報 | 第三者リポジトリへの無承認 push |
| A4 | 管理 DB（指摘・承認・監査） | 承認の偽造、監査証跡の改ざん |
| A5 | 秘密情報（対象内のトークン等） | DB・ログ・レポート・AI 送信からの漏えい |
| A6 | AI 予算（金額・回数） | 想定外の費用・利用上限の消費 |
| A7 | 第三者システム | 任意 URL への検査（＝攻撃）に悪用される |
| A8 | 利用者の AI サービスのログイン情報（v2 追加） | Claude Code / Codex の認証情報の漏えい・なりすまし利用 |
| A9 | 判定の正しさ（v2 追加） | 直っていない修正・偽の指摘を「確認済み」と扱う（検査不能を合格にする） |

## 2. 信頼境界
```
[人間/ブラウザ] --(TB1: localhost HTTP, 認証/CSRF/Origin, 画面は CSP)--> [管理API・ジョブ管理・ポリシー判定・DB]
     外部ツール・人・AI の SARIF --(TB9: 未信頼文書の取り込み)---------------^   |
                                                       |  TB2: 固定テンプレートの起動要求のみ
                                                       v
                                                  [ワーカー制御] --(TB3: 隔離実行環境の起動)--> [静的コンテナ（検査・地図・テスト）]
                                                       |                                    --> [能動検査ラボ: 対象コンテナ(network none)
                                                       |                                         + 固定検査器（対象 netns に参加）] (TB8: ラボ内)
                                                       |                                    --> [検証 VM（未提供）]
                                                       ^                                        | 出力（未信頼）
                                                       +---------------- TB4: 結果ファイル -------+
[依存導入器(ホスト上の uv)] --(TB10: wheel の取得)--> PyPI（固定）
[管理API] --(TB5: 承認済み送信内容のみ)--> [モデルアダプター(HTTP)] --> ローカル/外部 AI API
[管理API] --(TB11: 承認済み送信内容のみ)--> [エージェント CLI: Claude Code(ホスト) / Codex(コンテナ)] --> 提供元
[管理API] --(TB6: 承認済みブランチのみ)--> [公開アダプター] --> Git リモート
対象リポジトリの内容・対象アプリの応答・スキャナー/解析器の出力・SARIF・AI 出力 = 全て未信頼データ（TB7）
```

| 境界 | 内側→外側に流れるもの | 主な制御（実装箇所） | 実装 Issue |
|---|---|---|---|
| TB1 | 操作要求 | 127.0.0.1 バインド、ローカル認証、CSRF、Origin 検証、不透明 ID のみ受付。画面は CSP・`X-Frame-Options: DENY`（`apps/web/next.config.ts`） | AL-005, AL-047 |
| TB2 | 検査開始要求 | `evaluate()` で既定拒否判定、プロファイルは固定テンプレート | AL-007, AL-008 |
| TB3 | 不変スナップショット・対象イメージ | 境界種別ごとの必須プローブ（`isolation.REQUIRED_PROBES`）が全成功のときだけ VERIFIED。静的: `static_container`（ADR-009）。動的・能動: `dynamic_vm` **または** `dynamic_container`（ADR-024 採用）。VM は未提供で VERIFIED にならない。§2.1 | AL-009, AL-011, AL-034 |
| TB4 | 検査結果・コード地図 | 共通スキーマで検証、秘密値の破棄、命令文を解釈しない。地図は `codemap.model.parse_codemap` で 1 項目でも不正なら全体拒否 | AL-010, AL-011, AL-016, AL-048 |
| TB5 | マスク済みの指摘と最小コード範囲 | 送信プレビューと人間承認（送信先込みのダイジェスト）、予算、AI 初期無効、送信先は運用者設定のみ（ADR-015） | AL-019, AL-043 |
| TB6 | 承認済み・検証済み差分のブランチ | main 禁止、SHA・差分ハッシュ一致、公開用資格情報の分離 | AL-022 |
| TB7 | 未信頼テキスト | 実行しない、ツール権限に影響させない、画面ではテキストとして描画 | AL-019, AL-020, AL-047, AL-049 |
| TB8（新） | ラボ内: 固定検査器 ⇄ 対象アプリ | 対象は利用者提供イメージのコード（未信頼）を `--network none` で実行。検査器は対象 netns のみに参加し宛先は `127.0.0.1:<port>`。送るのは固定ペイロード、判定は固定オラクル | AL-034〜037 |
| TB9（新） | 外部の SARIF | 認証・CSRF の後で本文を読む。10 MB・入れ子 64 段・run 50・結果 20,000 の上限、パス検証、コード片を読まない、要約は秘密除去・固定文化 | AL-044 |
| TB10（新） | 依存の取得（ホスト → PyPI） | 既定無効。取得先は PyPI 固定、wheel のみ、要件は厳密解析して正規化した別ファイルだけを渡す。導入物はダイジェストで固定 | AL-042 |
| TB11（新） | 承認済み送信内容（エージェント CLI） | 既定無効。実行ファイルの検証、空の作業ディレクトリ、環境変数の許可リスト、道具を無効化する引数、出力の厳密解析、回数予算。Codex はコンテナ内のみ | AL-050 |

### 2.1 動的・能動検査の境界（TB3/TB8、ADR-024 に合わせた記述）
- **境界種別**: `BoundaryKind.DYNAMIC_CONTAINER`（コンテナラボ、ADR-024 採用）と `BoundaryKind.DYNAMIC_VM`（ADR-012、将来）。
  `safety.REQUIRED_BOUNDARY[START_DYNAMIC_SCAN] = {DYNAMIC_VM, DYNAMIC_CONTAINER}` で、いずれかが VERIFIED なら境界条件を満たす。
  `STATIC_CONTAINER` だけでは満たさない（`test_safety_policy.py::test_t03_container_boundary_does_not_satisfy_dynamic`、
  `test_t03_dynamic_allowed_with_verified_container_lab`、`test_t03_unverified_container_lab_does_not_allow_dynamic`）。
- **コンテナラボの構成**（`apps/api/src/aegis_api/boundary_check.py`）: 対象アプリを `--network none` と `_LAB_HARDENING`
  （`--read-only`、`--tmpfs /tmp:rw,nosuid`、`--cap-drop ALL`、`no-new-privileges`、`--user 65534:65534`、`--pids-limit 128`、`--memory 256m`、`--cpus 1`）で
  起動し（`docker_app_lab`。ビルドしない、マウントは読み取り専用のみ）、検査器・プローブを `--network container:<対象>` で対象の netns にだけ参加させる。
- **VERIFIED の条件**（`isolation.REQUIRED_PROBES[DYNAMIC_CONTAINER]`）: 外部不可（`NO_EXTERNAL_NETWORK`）・ホスト不可（`NO_HOST_LOOPBACK`）・
  メタデータ不可（`NO_CLOUD_METADATA`）・非 root（`DROPPED_PRIVILEGES`）・使い捨て（`EPHEMERAL_CLEANUP`、`--rm` をランナーで担保）・
  対象ポートへ到達可（`EGRESS_PINNED_TO_TARGET`）の 6 つ全成功。マーカーが出ない・時間切れは不合格（`check_dynamic_container_boundary`）。
  `READONLY_INPUT` は必須でない（検査器が書けてよいため、`isolation.py` の注記）。
  試験: `tests/unit/test_boundary_check.py::test_container_lab_*`（6 件）、`tests/unit/test_isolation.py::test_dynamic_container_*`、
  実 Docker `tests/integration/test_boundary_docker.py::test_real_container_lab_boundary_is_verified`、`tests/integration/test_app_lab_docker.py`。
- **VM**: `check_dynamic_vm_boundary` は `EGRESS_PINNED_TO_TARGET` を常に不合格にし、VERIFIED にならない（`test_boundary_check.py::test_dynamic_vm_never_verified_without_backend`、
  `test_boundary_docker.py::test_real_dynamic_vm_boundary_not_verified`）。より強い分離が要る対象向けに将来提供する（ADR-024）。
- **現在の到達性（事実）**: 能動検査の実行部品（`active_worker.run_unattended_active_audit`、`active_campaign.run_active_campaign`、
  `active_netns.run_active_tester_in_netns`、`active_reverify.reverify_active_fix`、`docker_app_lab`）は**ライブラリと試験からのみ呼ばれ、API・CLI・スケジューラーから呼ばれない**
  （2026-12-01、`grep` で確認）。API のルートは `START_DYNAMIC_SCAN` を使わず、`boundaries.current_boundaries()` は `DYNAMIC_CONTAINER` を含まない
  （`DYNAMIC_VM` は常に UNVERIFIED）ため、ポリシーの事前確認（`POST /preflight`）で `start_dynamic_scan` を評価しても `boundary_not_verified` で拒否される。
  設定 `unattended_active_testing`（既定 false、`settings.py`）は読み込まれるが、製品コードで参照する箇所はない。
  → **現状は v1 の「動的は常に拒否」と同じ結果になるが、それは配線が無いためであり、判定規則としてはコンテナラボで許可されうる**。配線する前に §8 の G1〜G4・G11・G13 と AL-054 の独立再レビューを済ませる。

### 2.2 既定で無効な機能と有効化の設定（`apps/api/src/aegis_api/settings.py`、config.toml）
| 設定 | 既定 | 有効にすると | 備考 |
|---|---|---|---|
| `accept_container_test_boundary` | false | 静的コンテナ境界を起動時に実測し、VERIFIED なら固定テスト・再現テスト（対象コードの実行）を許可 | **false のとき静的境界は測らず UNVERIFIED** のため、静的検査・SARIF 取り込み・再検証も拒否される（§8 G7） |
| `accept_test_dependency_install` | false | 上記に加え、PyPI から wheel を導入してテストに使う | 3 条件（境界 VERIFIED・上記・本設定）が揃ったときだけ（`test_runner.select_test_runner`） |
| `unattended_active_testing` | false | 無人キャンペーンの許可（`campaign_step` に渡す値） | 製品コードから未参照（§2.1） |
| `[model] provider` | `mock` | `openai_compatible` / `anthropic` / `claude_code_cli` / `codex_cli` への送信 | 運用者設定のみ。未知キーは起動時拒否 |
| `enable_bandit` / `enable_opengrep` | false | 追加の静的解析器（固定イメージ） | 本書の範囲外（ADR-017/019） |
| `test_only_manual_verify` | false | — | config.toml からは設定不可（ADR-016） |

## 3. 脅威と対策
v1 の ID は変えない。v2 で変更した行は「（v2 改訂）」、追加は TH20 以降。

| ID | 脅威（STRIDE） | 対象 | 対策 | 状態 |
|---|---|---|---|---|
| TH01 | 任意 URL・第三者を検査対象にされる（E/T） | A7 | API は URL を受け付けない。対象は登録済みプロジェクトの不透明 ID のみ（`TARGET_NOT_REGISTERED`） | 実装済（AL-006） |
| TH02 | 所有確認のない対象を検査（E） | A7 | `OWNER_NOT_ATTESTED` で拒否 | 実装済 |
| TH03 | 期限切れ・取消済み・期限なしポリシーで実行（E） | A1,A7 | 期限必須、`POLICY_EXPIRED/REVOKED/UNKNOWN`。実行中も再評価して停止 | 実装済 |
| TH04 | 許可外プロファイル・操作の実行（E） | A1 | 操作・プロファイルの完全一致のみ許可 | 実装済 |
| TH05 | 検査対象コードがコンテナから脱出・外部通信（E/I）（v2 改訂） | A1,A5 | network none、read-only、cap-drop ALL、no-new-privileges、非 root、資源上限。境界未確認なら拒否。静的境界は API・ワーカーの**起動時に 1 回**実測（`boundaries.measure_static_boundary`）し、受け入れ設定が無ければ測らない | 実装済。境界は起動後に再測定しない（§8 G4） |
| TH06 | 動的検査で対象アプリが外部・管理面へ到達（E/I）（v2 改訂） | A1,A4,A7 | `dynamic_vm` または `dynamic_container` が VERIFIED のときだけ許可（§2.1）。コンテナラボは対象を network none で起動し、検査器を対象 netns にだけ参加させ、6 プローブ全成功で VERIFIED。無人キャンペーンは反復ごとに境界を再確認し、VERIFIED でなければ停止（TH23）。VM 境界は未提供で VERIFIED にならない | 判定・部品は実装済、API・CLI 未配線（現状は常に拒否と同じ結果）。カーネル共有は TH17、プローブの粒度は §8 G4 |
| TH07 | リポジトリ内やスキャナー出力の命令文で AI や処理が操られる（T/E）（v2 改訂） | A2,A3 | 未信頼データとして扱い、固定システムプロンプト・`UNTRUSTED_DATA` の JSON として渡す。HTTP のモデルにはツール定義を送らず `tool_calls` 等を読まない（ADR-015）。エージェント CLI は TH29 | 実装済（AL-019/043/049）。権限表は宣言のみ（§6） |
| TH08 | AI 出力の実行・無承認適用（T/E）（v2 改訂） | A1,A2 | AI 出力は差分テキスト・仮説・計画候補のみ。差分の適用・検証・公開は人間承認必須（`HUMAN_APPROVAL_MISSING`）。AI の repro_test は実行しない（TH30）。AI の攻撃計画は固定語彙に変換するだけ（TH21） | 実装済（AL-020/036/049） |
| TH09 | 固定テスト・CI・設定を弱める差分（T） | A2 | 禁止パス（`tests/`・`security_tests/`・`requirements.txt` 等、`patching.FORBIDDEN_*`）、テスト・再現テストのマニフェスト比較 | 実装済（AL-020/021/038/045） |
| TH10 | main や別 SHA への公開（T） | A2,A3 | main 禁止、承認時 SHA と差分ハッシュの一致 | 実装済（AL-022） |
| TH11 | 秘密値が DB・ログ・レポート・AI 入力に残る（I）（v2 改訂） | A5 | 共通マスク処理、Gitleaks は完全マスク必須、アダプターで値フィールド破棄。SARIF の要約・AI 監査の入力・仮説の文字列も `redact_text` を通す。AI 送信用の緩和案 ADR-023 は**未実装・未採用** | 実装済（AL-010/044/049）。過剰寄りで網羅は保証しない（NFR06） |
| TH12 | 予算不明・超過での AI 呼出（D/財務）（v2 改訂） | A6 | AI 初期無効、予算不明・0 以下で拒否、実行中の到達で停止。累計計上額を差し引いた残予算（ADR-015）。エージェント CLI は回数予算（`max_ai_calls`、未設定なら拒否、失敗も 1 回）。AI 監査は承認した予算・最大切り出し数で停止 | 実装済（AL-043/049/050） |
| TH13 | CSRF・別オリジンからの操作（S/T） | A4 | CSRF トークン、Origin 検証、localhost バインド | 実装済（AL-005） |
| TH14 | 監査記録の改ざん・欠落（R） | A4 | アプリ経由は追記のみ、状態更新と同一トランザクション。DB 管理者による改変耐性は未保証 | 実装済（AL-004）・残余 |
| TH15 | 検査失敗・未検査を合格扱い（T）（v2 改訂） | A9 | 失敗・不明は verified/resolved にしない、safety 試験の SKIP は CI 失敗。依存導入・テスト実行の失敗は unknown | 実装済（静的の再検証）。**能動検査の再検証は一部**（TH24、§8 G2） |
| TH16 | 異常終了で環境・ジョブが残る（D）（v2 改訂） | A1 | 起動時に孤児 run を failed 化し清掃、残留を記録して停止。ラボは `finally` で `docker rm -f`。Codex は時間切れで `docker kill` | 一部: テスト実行・netns 検査器は時間切れでクライアントを止めるだけ（§8 G13） |
| TH17 | ホストカーネル脆弱性経由のコンテナ脱出（E）（v2 改訂） | A1 | 防げない残余リスク。低減策は TH05 の強化設定と使い捨て。対象コードを**実行する**経路は次の 4 つで、いずれも利用者の明示判断が前提: ①能動検査ラボ（ADR-024 で利用者が受容、2026-12-01）②固定テスト・再現テスト（`accept_container_test_boundary`、ADR-013）③依存導入した第三者 wheel の実行（`accept_test_dependency_install`、ADR-014）④Codex コンテナ（ADR-022）。より強い分離が要る対象は VM 方式（未提供）を待つ | 残余（能動検査分は ADR-024 で受容済み、②〜④は ADR が提案のままで要レビュー） |
| TH18 | 時刻の不整合で期限判定を誤る（T） | A1 | UTC 以外の時刻は判定せず拒否（`CLOCK_NOT_UTC`） | 実装済 |
| TH19 | サプライチェーン（ツールイメージ差し替え）（v2 改訂） | A1 | 製品が起動するすべてのコンテナのイメージはダイジェスト固定、可変タグ拒否（T22、AL-052）。すべての `docker run` に `--pull never`（AL-074、`tests/unit/test_components.py` で強制）。利用者の対象イメージもダイジェストのみ・起動前に存在確認（AL-068） | 実装済（2026-12-02）。Trivy DB の取得（コンテナ内の通信）はこの環境では未確認 |
| TH20 | 能動検査で対象アプリ（利用者提供イメージのコード）や検査器が外部・ホスト・メタデータへ到達（E/I） | A1,A4,A7 | 対象は `--network none`＋`_LAB_HARDENING`。検査器・プローブは対象 netns のみに参加。境界は 6 プローブで実測（§2.1） | 部品のみ（API・CLI 未配線）。プローブは名前解決に依存（§8 G4） |
| TH21 | 能動検査の宛先が登録対象以外を向く・AI 計画がペイロード／コマンド／宛先を操る（スコープ C、E/T） | A7,A1 | netns 内検査器は宛先を `http://127.0.0.1:<port>` に固定（`active_netns._script`）。AI の計画は `active_plan.plan_to_specs` で (path, param, class) の固定語彙に検証（絶対 URL・空白・改行・未知クラス・非識別子を捨てる、上限 500）。ProbeSpec は JSON を `repr` で埋め込みコードにならない。リダイレクトは追わない。ペイロードは固定 | 一部: `run_unattended_active_audit` の `base_url` は無検証で、既定の検査器は**ホストのプロセス内**で送信する（§8 G1）。AI 計画のモデル呼び出し経路は未実装（候補は呼び出し側が渡す） |
| TH22 | ラボ起動設定の悪用（任意イメージの取得・ホストパスのマウント・引数注入）（E/I/T） | A1,A5 | `_validate_app_launch`: イメージ参照の文字種、ポート範囲、コマンド要素の NUL・長さ、マウントは既存の絶対パスを読み取り専用のみ、コンテナ側パスの文字種。ビルドしない | 一部: タグ指定・暗黙の pull を許す、マウント元をスナップショットに限定しない（§8 G3） |
| TH23 | 無人キャンペーンが止まらない・二重実行・上限超過（D/E） | A1,A7 | `campaign.campaign_step` が反復前ごとに、無人設定・反復/送信回数上限・時間・ログ・停止要求・ポリシー失効・境界喪失を全て評価し、1 つでもあれば停止（`stop_reasons(START_DYNAMIC_SCAN)` に委譲）。対象ごとの排他リース | 部品のみ。停止の粒度は反復単位、送信上限は反復の途中で超えうる、リースはメモリ上の写像（§8 G11） |
| TH24 | 能動検査の修正の再検証で、検査できなかったことを「直った」と扱う（T） | A9 | `verification.verify_active_fix`: 承認済み・同一プローブ・修正前に再現・修正後に不成立・新規の悪用なしをすべて満たすときだけ PASS | **一部（穴あり）**: 修正後の対象が応答しない場合も「悪用不成立」として PASS になる（実測で確認）。プローブのダイジェストは同じ入力から 2 回計算しており比較が常に一致（§8 G2）。部品のみ |
| TH25 | 未信頼 SARIF による資源枯渇・パス脱出・コード片や秘密の保存・表示への注入（T/I/D） | A4,A5 | 認証・CSRF の後に本文を読む、上限（10 MB・入れ子 64・run 50・結果 20,000・URI 4,096・ルール ID 120）、復号前に入れ子を数える。URL を取得しない・`snippet`/`contextRegion`/`fixes`/`codeFlows` 等を読まない。パスは相対か基準配下の `file:` のみで `..`・絶対・他スキーム・制御文字を拒否し、対象コミットの木（`gitsafe` の ls-tree）に無いパスは捨てて数える。要約は 1 行 200 字以内かつ秘密除去で変化しない場合だけ、他は固定文。ルール ID は安全な文字か hash 形。説明キーは `external:<名前>/<ルール>` で内蔵の説明を借りられない。取り込みは run（trigger=import）として監査に件数・sha256 だけを残す | 実装済（AL-044） |
| TH26 | SARIF の出所の偽装・重大度/精度の水増し（S/T） | A9,A4 | 取り込まれた指摘は状態「new」から始まり、確認済みにするには人の判定と検証ループ（ADR-020）が要る。AI 仮説の SARIF は自分では精度 low・warning 止まり | 一部: `source_name` は送信者が自由に選べ、`active-test`（能動検査の確認済みを示す名前空間）や `ai-audit` を名乗れる。`level`・`precision` は文書の値をそのまま使う（§8 G5） |
| TH27 | 依存導入でのサプライチェーン攻撃・取得先の差し替え（T/E） | A1,A9 | 既定無効、3 条件が揃ったときだけ。requirements.txt を自前の厳密解析（オプション行・URL・VCS・パス・直接参照・行継続・環境変数展開・許可外マーカーを拒否、1 行でも拒否なら全体拒否）、正規化した別ファイルだけを渡す。`uv pip install --no-config --no-sources --no-python-downloads --only-binary :all: --default-index https://pypi.org/simple`、作業ディレクトリは対象外、環境変数は許可リスト。導入物のダイジェストを各実行直前に再計算、通常ファイル以外・容量・件数・時間超過は unknown。導入は元スナップショットから 1 回 | 実装済（AL-042）。残余: 悪意ある wheel はテスト実行時に隔離コンテナ内で動く（TH17）、ハッシュ固定なし、導入器はホスト上でネットワークを使う |
| TH28 | 外部モデルへの送信で情報が漏れる・送信先を差し替えられる（I/S） | A5,A6 | 送信先・モデル・キー名は運用者設定のみ（`ModelConfig`、未知キー拒否）。http はループバックのみ、他は https・資格情報/クエリ付き URL 拒否・リダイレクト不追跡・応答 1 MiB・時間上限。キーは環境変数から読みヘッダーだけに載せる。承認ダイジェストに送信先（provider・host・model・data_location・プロンプト版）を含め、送信時に承認した内容の再提示とダイジェスト一致を要求 | 実装済（AL-043）。残余: `external` ではマスク済みコードが端末外に出る、ループバック先が外部へ中継する構成は検出不可（ADR-015） |
| TH29 | エージェント CLI が道具（シェル・ファイル・Web・MCP）を使う、利用者の資格情報やファイルへ到達する（E/I） | A1,A5,A8 | 既定無効。実行ファイルは絶対パス・通常ファイル・実行可・誰でも書けない・検査対象とデータディレクトリの外（`ensure_outside_roots`、起動直前も再検証）。空の一時作業ディレクトリ、環境変数の許可リスト（AEGIS の API キーは渡さない）、プロンプトは標準入力、シェル不使用。Claude Code は `--tools=`・`--disallowedTools`・`--permission-mode dontAsk`・空の MCP 設定・設定/フック/スキル無効などで起動し、結果は `num_turns == 1` かつ `permission_denials` が空でなければ失敗。Codex は強化コンテナ内のみ（読み取り専用の認証ファイル 1 つだけをマウント、イメージ ID 固定・`--pull never`）、道具利用のイベントが 1 つでもあれば失敗。回数予算 | 実装済（AL-050、偽の実行ファイルとコンテナで確認）。残余: 実 CLI 未確認、Claude Code はホスト上で `HOME` を読み道具無効化は CLI 依存、Codex の外向き通信は無制限で認証ファイルを持ち出されうる（ADR-022） |
| TH30 | AI 深掘り監査（コード地図・切り出し・仮説）でのコード漏えい・解析器への攻撃・偽の仮説（I/T/E） | A1,A5,A9 | 解析器は固定 Semgrep イメージ（digest 固定）で `python3 -I -B` の固定 argv、静的コンテナの隔離、対象は `ast` で解析するだけで import しない。出力は `parse_codemap` で全項目検証（本文を運ぶ余地のあるキーは拒否）。本文の読み出しは `O_NOFOLLOW`・通常ファイル・1 MB 以下・**秘密除去関数が必須引数**。AI への入力は固定プロンプト・`UNTRUSTED_DATA`・ツール定義なし、出力は厳密検証して不正項目を捨てる。AI の repro_test は実行しない（モジュールはプロセス起動・動的評価を使わないことを静的試験で確認）。仮説は未検証の SARIF（精度 low、自由文・repro_test を含めない）として外部取り込みに入るだけ。運用者の承認（送信先・最大切り出し数・予算）が無ければ開始しない | 部品のみ: 製品の API・CLI に経路が無く、`scripts/ai_audit_bench.py` の `--yes` が承認。プロジェクト登録・所有確認・ポリシー・`ai_enabled` の判定を通らない（§8 G10）。ADR-023 は未実装 |
| TH31 | 固定テスト・再現テストの実行で対象コードが動く／結果を偽装する（E/T） | A1,A9 | 既定無効（TH17②）。使い捨てコンテナ（network none・read-only・非 root・資源上限・時間上限）、固定の実行スクリプトが合言葉付きの結果を出したときだけ有効、件数・スキップを比較。再現テストは人がコミットした `security_tests/` のみで、差分の禁止パス。元で失敗し候補で合格のときだけ判定材料。差分は自前の厳密適用器で作業コピーに当て、対象リポジトリに書かない。承認時の patch_digest と照合 | 実装済（AL-038/045）。残余: テストは対象と同じプロセスで動くため、実行スクリプトに合わせた偽装（スタックから合言葉を読む等）は原理的に防げない（redteam-inputs §3） |
| TH32 | 画面操作で未信頼データ（AI の差分・SARIF の要約）が実行される・誤承認される（T/S） | A2,A4 | 差分は React のテキストとして描画し `dangerouslySetInnerHTML` を使わない（`DiffView.tsx`）。CSP `default-src 'self'`、`frame-ancestors 'none'`。変更操作は CSRF ヘッダー付きの既存 API だけ。送信・承認は確認チェック後のみ有効で、サーバー側でダイジェストを照合。公開・マージのボタンを出さない | 実装済（AL-046/047、Playwright の煙試験は代役で実施）。残余: CSP は `script-src 'unsafe-inline'`、読者表示は権限ではない、実コンテナ・実モデルでの画面操作は未確認 |
| TH33 | 境界の受け入れ設定の結合により、静的検査だけを望む利用者も対象コードの実行を受け入れざるを得ない（E、運用上の誤誘導） | A1 | 受け入れ設定を `accept_static_container_boundary`（静的境界・静的検査）と `accept_target_test_execution`（対象のテスト実行。境界 VERIFIED も必要）に分割、どちらも既定 false。旧キーは 1 リリースの間だけ静的設定の別名（警告・監査）、矛盾は起動拒否（AL-075、ADR-028） | 実装済（2026-12-02） |

### 3.1 追加機能ごとの対応（境界・脅威・実装・試験）
| 機能（Issue / ADR） | 境界 | 脅威 | 主な実装 | 主な試験（`safety` は safety マーカー付き） |
|---|---|---|---|---|
| コンテナ隔離の能動検査（AL-034〜036 / ADR-024, ADR-012） | TB3, TB8 | TH06, TH17, TH20〜TH22 | `boundary_check.check_dynamic_container_boundary`・`docker_app_lab`・`_validate_app_launch`、`active_netns.run_active_tester_in_netns`、`aegis_adapters.active_tester`、`active_plan.plan_to_specs`、`safety.REQUIRED_BOUNDARY`、`isolation.REQUIRED_PROBES` | `test_safety_policy.py`（safety）、`test_isolation.py`（safety）、`test_boundary_check.py`（safety）、`test_app_lab.py`（safety）、`test_active_plan.py`、`integration/test_boundary_docker.py`、`test_app_lab_docker.py`、`test_active_tester_vulnlab.py`（Docker 依存、safety なし） |
| 無人キャンペーン・自動停止（AL-037） | TB8 | TH23, TH06 | `aegis_core.campaign.campaign_step`・`acquire_lease`、`active_campaign.run_active_campaign`、`active_worker.run_unattended_active_audit`、`active_sarif` | `test_campaign.py`（safety）、`test_unattended_setting.py`、`integration/test_active_campaign.py`、`test_active_worker_e2e.py` |
| 能動検査での修正の再検証（AL-037） | TB8 | TH24 | `verification.verify_active_fix`、`active_reverify.reverify_active_fix` | `test_verify_active_fix.py`、`integration/test_active_reverify.py`（いずれも safety なし） |
| SARIF 取り込み（AL-044 / ADR-020 §2） | TB1, TB9 | TH25, TH26, TH11 | `routes/imports.py`（`_limited_body`・判定）、`imports.py`（`json_depth_exceeds`・`tree_paths`・`record_import`）、`aegis_adapters.sarif.parse_sarif` | `test_sarif_parser.py`（safety。`test_path_attacks_rejected`・`test_code_fields_never_read`・`test_unsafe_messages_replaced_with_fixed_summary` 等）、`integration/test_sarif_import_api.py`（safety。`test_body_limits`・`test_requires_csrf`・`test_swapped_target_path_denied`・`test_external_rule_cannot_borrow_aegis_explanation` 等） |
| 依存導入（AL-042 / ADR-014） | TB10, TB3 | TH27, TH17 | `test_deps.parse_requirements`・`UvInstaller`・`inspect_dependencies`、`test_runner.select_test_runner`・`PreparedDependencyRunner` | `test_test_deps.py`（safety）、`integration/test_verify_worker_deps.py`（safety）、`test_test_deps_container.py`（Docker・PyPI 依存） |
| 外部モデル（AL-043 / ADR-015） | TB5 | TH28, TH07, TH12 | `aegis_adapters.model_remote`（`ModelConfig`・`post_json`・`parse_proposal_text`）、`model_openai`、`model_anthropic`、`repairs.send_to_model` | `test_model_providers.py`（safety。`test_rejects_unsafe_base_url`・`test_redirect_is_not_followed`・`test_openai_ignores_tool_calls`）、`integration/test_model_providers_api.py`（safety。`test_destination_change_invalidates_approval`・`test_real_provider_requires_resending_approved_content`） |
| エージェント CLI（AL-050 / ADR-022） | TB11 | TH29, TH12 | `aegis_adapters.model_agent_cli`（`validate_cli_config`・`ensure_outside_roots`・`scrubbed_env`・`claude_argv`・`codex_container_argv`・`parse_claude_envelope`・`parse_codex_events`）、`repairs.ai_calls_used` | `test_model_agent_cli.py`（safety）、`integration/test_agent_cli_api.py`（safety。`test_send_refused_without_call_budget`・`test_tool_use_envelope_gives_no_proposal`）、`test_codex_container_docker.py`（Docker 依存） |
| AI 深掘り監査（AL-048〜051 / ADR-021, ADR-023） | TB3, TB4, TB5 | TH30, TH11, TH26 | `codemap/runner.py`・`analyzer.py`・`model.parse_codemap`・`spans.read_slice_text`、`audit_review`（`AuditApproval`・`AuditRun`・`parse_hypotheses`）、`audit_sarif`、`codemap_diff` | `security/test_codemap_untrusted.py`（safety）、`test_audit_review.py`（safety。`test_prompt_injection_in_code_stays_inside_untrusted_data`・`test_repro_test_is_never_executed`・`test_review_stage_has_no_execution_paths_static`）、`test_audit_sarif.py` |
| 隔離適用・再検証・再現テスト（AL-038, AL-045 / ADR-013, ADR-020 §3） | TB3 | TH09, TH15, TH17, TH31 | `verify_worker.run_repair_verification`、`aegis_core.applier`、`test_runner`（`_WRAPPER_TEMPLATE`・`parse_wrapper_result`・`repro_outcome`） | `test_applier.py`、`test_repro_runner.py`、`test_repro_verification.py`、`integration/test_verify_worker.py`、`test_verify_worker_repro.py`（いずれも safety）、`security/test_repro_docker.py`（Docker 依存） |
| 画面操作（AL-047） | TB1, TB7 | TH32, TH13 | `apps/web/components/DiffView.tsx`・`RepairSteps.tsx`、`apps/web/next.config.ts` | `apps/web/e2e/actions.mjs`（代役の API `scripts/ui_smoke_api.py` を使う煙試験。CI の safety 試験ではない） |

## 4. 判定ルール（`evaluate`）
既定拒否。以下を **全て** 満たすときだけ許可し、満たさない理由は全て列挙して監査に残す。
1. 既知の操作である（`Operation` 列挙。任意コマンド・任意 URL に相当する操作は定義しない）
2. 判定時刻が UTC（満たさない場合は他を判定せず拒否）
3. 対象が登録済みかつ所有確認済み
4. ポリシーが存在し、有効、期限（UTC）付きで未到来
5. 操作がポリシーで許可され、要求プロファイルが許可プロファイルと一致
6. 必要な隔離境界のいずれかが `VERIFIED`（`unverified/failed/unknown`・未登録は全て拒否）（v2 改訂）
   - 静的検査・再検証: `static_container`
   - 動的・能動検査: `dynamic_vm` **または** `dynamic_container`（ADR-024）。VM は方式未提供のため VERIFIED にならない。
     コンテナラボは §2.1 の 6 プローブ全成功で VERIFIED。現在の API は `dynamic_container` の状態を渡さないため、API 経由では常に拒否
   - SARIF の取り込み: 現状は `START_STATIC_SCAN` を流用（静的境界を要求。ADR-020 の注記、§8 G7）
7. AI 修正要求: AI 有効、予算が既知かつ正（エージェント CLI はさらに回数予算、`repairs` 側で判定）
8. AI 修正要求・適用・検証・公開: 人間の承認あり。無人キャンペーン（`START_DYNAMIC_SCAN`）は人間承認を要求しない（ADR-012）が、§5 の常時強制の停止条件を外せない

## 5. 停止条件（`stop_reasons` / `campaign_step`）
実行中も開始時の判定（承認以外）を再評価し、次のいずれかで停止する。停止後の状態は合格にしない（canceled / failed / blocked）。
- キャンセル要求、実行時間 30 分到達、ログ 50 MiB 到達（NFR04 初期値）
- ポリシー失効・取消・期限到達、隔離境界の喪失、時刻不整合
- AI 費用が残予算に到達
- （v2 追加）無人キャンペーン（`campaign.campaign_step`）: 無人設定が無効（`UNATTENDED_DISABLED`）、反復上限（`ITERATION_LIMIT`）、
  送信回数上限（`REQUEST_LIMIT`）。境界は**各反復の前に**再確認する（反復の途中では止めない）。同じ対象が別キーで実行中なら開始しない（`CAMPAIGN_LEASE_HELD`）。
  試験: `test_campaign.py::test_stops_when_boundary_lost`・`test_all_stop_reasons_listed_together`、`integration/test_active_campaign.py::test_campaign_stops_immediately_when_boundary_lost_midway`
- （v2 追加）AI 監査: 承認した最大切り出し数・予算に達したら以降を `skipped_max_slices` / `skipped_budget`（`audit_review.AuditRun.run`）

異常時の運用（02-design §10）: 新規ジョブ停止 → 実行中停止 → 環境破棄 → 資格情報の失効確認 → 原因調査 → 人間承認後に再開。

## 6. 権限表（`permissions.py`）
`permissions.py` の表（宣言。v1 から変更なし）:

| 構成要素 | 与える権限 | 与えないもの（代表） |
|---|---|---|
| 人間（操作者） | 承認 | — |
| 管理 API | 管理 DB、修正用ローカルブランチへの適用 | コンテナ実行、外部通信、Git 公開資格情報 |
| ワーカー制御 | コンテナ/VM ランタイム（固定テンプレートのみ） | 管理 DB、Git 資格情報、AI API |
| 検査コンテナ | 承認済みスナップショットの読み取り | ネットワーク、DB、ランタイム、資格情報 |
| モデルアダプター | 承認済み AI API への送信 | シェル、一般ネットワーク、Git、DB |
| 検証環境 | 承認済みスナップショットの読み取り | ネットワーク、DB、資格情報 |
| 公開アダプター | Git 公開資格情報（承認済みブランチのみ） | DB、ランタイム、AI |

任意コマンド実行（`shell_exec`）と一般的な外向き通信（`network_egress`）は表の上で誰にも与えない（`test_permissions.py`）。

（v2 追加）**実態**: 次の実行主体は `permissions.py` に Principal が無い。表は宣言であり、起動時に資源を絞る実装は各モジュールに個別に書かれている（§8 G6）。

| 実行主体（実装） | 実際に持つもの | 持たないもの（実装で確認した範囲） |
|---|---|---|
| 能動検査ラボの対象コンテナ（`docker_app_lab`） | 利用者提供イメージのコード実行、読み取り専用マウント、ループバック | ネットワーク（`none`）、root、capability |
| 固定検査器（`run_active_tester_in_netns`） | 対象 netns のループバックへの HTTP（固定ペイロード） | 外部・ホスト・メタデータ（プローブで確認）、root |
| 依存導入器（`UvInstaller`、**ホスト上**） | PyPI への外向き通信（運用者のプロキシ経由）、作業ディレクトリへの書き込み | 利用者・対象の uv/pip 設定、`UV_*`/`PIP_*` の取得先指定、秘密の環境変数 |
| Claude Code CLI（`ClaudeCodeCliModel`、**ホスト上**） | 利用者のログイン情報（`HOME`）、提供元への通信（CLI 自身） | 組み込みの道具（引数で無効化、CLI 依存）、AEGIS の API キー、対象リポジトリ（作業ディレクトリは空） |
| Codex CLI（`CodexCliModel`、コンテナ） | 外向き通信（ブリッジ、無制限）、読み取り専用の認証ファイル | 対象リポジトリ・AEGIS データ・利用者のホーム、root、capability |
| コード地図の解析器（`codemap/runner.py`） | スナップショットの読み取り | ネットワーク、書き込み、root（静的コンテナの隔離） |

## 7. 既知の制限・未決事項
- 本書の判定は純粋関数。永続化されたポリシー・承認・静的境界の状態は API・ワーカーから渡される（AL-004〜009 で実装済み）。
  動的境界（`dynamic_container`）の状態を API に渡す配線は無い（§2.1）。
- 静的境界は API とワーカーの起動時に 1 回実測する（`measure_static_boundary`。受け入れ設定が無ければ測らない）。動的境界の測り方は §2.1。
  プローブは代表的な到達経路のみを確認し、全経路の網羅は保証しない（AL-009）。
- 監査ログの DB 管理者による改変耐性は保証しない。
- TH17（カーネル経由の脱出）は残余リスク。能動検査の分は ADR-024 で利用者が受容したが、テスト実行・依存導入・Codex の分は ADR-013/014/022（提案）のまま。
- 2026-11-30 以降の安全関連の変更（AL-034〜051）は独立レビュー（AL-030）の対象外。再レビューは AL-054。
- 本書の改訂（v2）は案。採用は人間のレビューで決める。

## 8. 未解決・要判断（v2 追加。コードは変更していない）
AL-053 の作業中に、コードと ADR・安全上の主張の食い違い、または対策の穴として見つけたもの。いずれも現時点で API・CLI から到達できるかを併記する。

| ID | 内容 | 根拠（コード・実測） | 到達性 | 提案 |
|---|---|---|---|---|
| G1 | **能動検査の宛先が無検証、既定の検査器がホストのプロセス内で送信する**。ADR-024 は「固定検査器を対象の netns だけに参加させる」とするが、`active_worker.run_unattended_active_audit` と `active_campaign.run_active_campaign`・`active_reverify.reverify_active_fix` は `base_url` を検証せず、`tester` の既定値が `run_active_tester`（API プロセス内、ホストのネットワーク）。netns 内実行は呼び出し側が `tester=` で差し替えた場合だけ | `apps/api/src/aegis_api/active_worker.py`、`packages/adapters/src/aegis_adapters/active_campaign.py`・`active_reverify.py`。`tests/integration/test_active_worker_e2e.py` は境界を VERIFIED に固定し、ホスト上の合成アプリへプロセス内検査器で送っている | ライブラリのみ | 配線前に、既定を netns 実行にする・宛先をラボの `127.0.0.1:<port>` に限定する（ADR か Issue） |
| G2 | **能動検査の再検証で、修正後の対象が応答しないと PASS になる**（「検査不能を合格にしない」に反する）。`run_active_tester` は接続失敗を握りつぶして所見なしを返し、`verify_active_fix` は「修正後に悪用不成立」と区別しない。プローブのダイジェストは `reverify_active_fix` 内で同じ specs から 1 回計算して両側に渡すため、比較は常に一致する | 一時スクリプトで実測: 修正前は確認済み、修正後は閉じたポート（`127.0.0.1:9`）→ `VerificationResult.PASS (ok)`（[証跡](../evidence/AL-053-threat-model.md)） | ライブラリのみ | 修正後の生存確認（到達性・正常応答）と、検査器の送信成否の記録を必須にする。判定を変えるため ADR-020 の追補で決める |
| G3 | **ラボの対象イメージがタグ指定可・暗黙の pull あり、マウント元が無制限**。`_IMAGE_REF` はタグを許し、`docker run` に `--pull never` が無い（未取得なら実行時に取得する）。マウント元は「存在する絶対パス」なら何でも読み取り専用で渡せる（データディレクトリ・`~/.ssh` 等も可、シンボリックリンクを解決しない） | `boundary_check._validate_app_launch`・`docker_app_lab`、`tests/unit/test_app_lab.py`（タグの `python:3.13-slim` を正として受理） | ライブラリのみ | ダイジェスト必須・`--pull never`、マウント元を書き出したスナップショット配下に限定（AL-052 は境界プローブと検査器だけが対象なので範囲を広げるか別 Issue） |
| G4 | **境界プローブの粒度**。外部・ホストのプローブは名前（`example.com`・`host.docker.internal`）への `wget` で、名前解決の失敗も「到達不可」として合格になる。ホストの IP（Docker ブリッジのゲートウェイ等）は試していない。`--network none` では実害は無いが、プローブ単体の証明力は弱い。静的境界は起動時 1 回、動的境界は反復前ごとで、実行途中には測らない | `boundary_check._probe`・`check_dynamic_container_boundary`、`boundaries.measure_static_boundary` | 静的は製品経路、動的はライブラリのみ | IP 宛てのプローブ追加、再測定の時機を ADR で決める（AL-054 で評価） |
| G5 | **SARIF の出所を偽装できる**。`source_name` は取り込み要求の自由入力（英数字 `-_.`）で、`active-test`（能動検査の確認済み）や `ai-audit` を名乗れる。`level`・`precision` は文書の値で、精度 high・重大度 high を付けられる。指摘は「new」から始まり検証ループを経ないと確認済みにならないが、一覧の重大度・確度の表示は文書に従う。また能動検査の SARIF は URL のパス（例 `/search` → `search`）をファイルの位置に使うため、実際の取り込み（`record_import` の `tree_paths` 照合）では「不明なパス」として捨てられうる（試験は `parse_sarif` までで、取り込み API を通していない） | `routes/imports.py`（`SarifImportIn.source_name`）、`aegis_adapters/sarif.py`（`_severity`・`_confidence`）、`active_sarif.active_findings_to_sarif` | SARIF 取り込みは API から到達可（静的境界 VERIFIED が前提） | 予約名（`active-test`・`ai-audit` 等）を API から拒否、外部取り込みの確度・重大度の上限、能動検査の位置の表し方を決める |
| G6 | **権限表が実態を表していない**。`permissions.py` は「`network_egress` を誰にも与えない」とするが、依存導入器（ホスト上で PyPI へ通信）、Codex コンテナ（ブリッジ）、Claude Code（ホスト上で CLI 自身が通信）が外向き通信を持つ。能動検査ラボの対象・検査器、解析器にも Principal が無い。表は宣言で、起動時に資源を絞る処理は各モジュールに個別実装 | `packages/core/src/aegis_core/permissions.py`、`tests/unit/test_permissions.py::test_network_egress_granted_to_nobody` | — | Principal の追加か、「宣言表であり強制しない」と明記するかを決める（試験を弱める変更は不可） |
| G7 | **境界の受け入れ設定の結合（TH33）**。`accept_container_test_boundary` が false だと静的境界を測らず UNVERIFIED になり、静的検査・SARIF 取り込み・再検証もすべて拒否される。true にするとテスト実行（対象コードの実行）も許可される。静的検査だけを使いたい利用者にも対象コードの実行の受け入れを求める形になっている。SARIF 取り込みは境界を使わないのに `START_STATIC_SCAN` を流用（ADR-020 の注記） | `boundaries.measure_static_boundary`、`test_runner.select_test_runner`、`routes/imports.py` | 製品経路 | 「静的検査の境界」と「テスト実行の受け入れ」を別設定にするか、取り込み用の操作 `import_findings` を設けるかを ADR で決める |
| G8 | **文書・コメントの記述が古い**（ADR-024 と矛盾）。`safety.py` の冒頭（「動的検査は VM 境界の確認が必須」）、`boundary_check.py` の冒頭、ADR-009 決定 4（「動的検査は専用 VM の境界検証が合格するまで無効」、状態は提案）、ADR-012「既知の制約」、AL-009 の証跡（「VM 隔離方式の導入まで無効」） | 各ファイル | — | ADR-009 の状態・本文を人が更新（コードのコメントは別の変更で） |
| G9 | **能動検査関連の試験に safety マーカーが無い**。`test_active_plan.py`（AI 計画の固定語彙化）、`test_active_sarif.py`、`test_verify_active_fix.py`、`integration/test_active_campaign.py`、`test_active_worker_e2e.py`、`test_active_reverify.py`、`test_audit_sarif.py` は `@pytest.mark.safety` が無く、SKIP しても CI は失敗しない | 各試験ファイル | — | 配線前に safety マーカーを付ける（試験を弱めない変更） |
| G10 | **AI 深掘り監査は製品の判定を通らない**。経路は評価用スクリプト `scripts/ai_audit_bench.py` だけで、承認は表示した承認のダイジェストを渡す `--approve-digest`（AL-119。以前は `--yes`）、プロジェクト登録・所有確認・ポリシー・`ai_enabled` は判定しない（対象は合成・OSS のベンチ）。AI 攻撃計画（FR21）のモデル呼び出し経路も無い | `scripts/ai_audit_bench.py`、`audit_review.build_review_model`、`active_plan.plan_to_specs` | スクリプトのみ | 製品へ入れるときは `REQUEST_AI_REPAIR` 相当の操作と送信承認を通す |
| G11 | **キャンペーンの上限・排他の粒度**。送信回数の上限は反復の前に判定し、1 反復で `len(specs)`（最大 500）件を送るため上限を超えうる。境界喪失も次の反復の前まで検知しない。排他リースは呼び出し側が渡す写像で、永続化もプロセス間の排他もない | `aegis_core/campaign.py`、`active_campaign.py`、`active_worker.py` | ライブラリのみ | 配線時に DB の排他（既存の run の冪等キー等）と、spec 単位の停止判定を入れる |
| G12 | **能動検査で「検査できなかった」と「所見なし」を区別しない**。netns 内検査器・プロセス内検査器とも、対象に届かない場合は所見 0 件を返す。キャンペーンの結果は「所見の一覧」で合格を主張しないが、報告で「穴なし」と読まれうる | `active_tester.run_active_tester`、`active_netns.run_active_tester_in_netns` | ライブラリのみ | 送信の成否・到達件数を結果に残す（G2 と同時に） |
| G13 | **時間切れ時にコンテナを止めない経路がある**。固定テスト実行（`ContainerUnittestRunner._invoke`）と netns 検査器（`run_active_tester_in_netns`）は `subprocess.run(timeout=...)` で docker クライアントを止めるだけで、コンテナに名前を付けて `docker kill` しない（Codex の経路は `docker kill` する）。コンテナが動き続けるかは未実測 | `apps/api/src/aegis_api/test_runner.py`、`active_netns.py`、比較: `model_agent_cli.CodexCliModel` | テスト実行は製品経路（受け入れ時）、検査器はライブラリのみ | 実測したうえで、名前付き起動と時間切れ時の停止を入れる（TH16） |

### 8.1 対応状況（2026-12-02 時点の事実の注記、AL-067）
上の表（AL-053 時点の記述）は変えずに、その後の Issue・PR で何が変わり何が残るかだけを記す。各行の根拠は該当 Issue の記録。
「対応済」はライブラリ・製品コードの変更が main に統合済みであることだけを意味し、安全境界の記述としての採否（本書の採用を含む）は人間のレビューで決める。
作業中（AL-065・AL-066・AL-067）は main に未統合。能動検査は引き続き API・CLI に配線されていない（G1・G2・G4・G11・G12 の「到達性」は「ライブラリのみ」のまま）。

| ID | 対応状況 | 対応（Issue・PR） | 残り（未解決・要判断） |
|---|---|---|---|
| G1 | 対応済（ライブラリ） | AL-058（PR #11、AL-054 M-1）: 連続検査・無人実行・再検証は宛先 URL・境界のコールバック・検査器を受け取らず、境界を測ったラボ（`ActiveLab`、製品の実装は `docker_app_lab` が渡す `AppLab`）を 1 つ受け取る。境界の測定と送信は同じ対象の netns から行い、宛先はその対象のループバックの固定ポート。同じプロセス（ホストの網）から送る既定の検査器は製品コードから除いた（代役は tests/ だけ）。ADR-024 に追記 | `ActiveLab` は Protocol で、呼び出し側が自前の実装を書けば渡せる（AL-058 の既知の制限）。API に配線するときは `AppLab` に限定する |
| G2 | 対応済（ライブラリ） | AL-056（PR #7、AL-054 H-1）: 送信ごとの到達の有無を記録し、修正前・修正後のどちらかに届かない送信がある・1 本も送っていない再検証は PASS にしない（`baseline_unreachable`・`candidate_unreachable`・`no_probes_replayed`、いずれも unknown）。マニフェストのダイジェストは各側で実際に再生したプローブから計算。`docker_app_lab` は応答しない対象を渡さない（`AppLabNotReadyError`） | 応答本文の読み取り中の `http.client.HTTPException` は「届かない」として記録せず例外で終わる（PASS にはならない）。`docker_container_lab` は待ち時間切れでもランナーを渡す（後続のプローブで VERIFIED にならず fail-closed）。いずれも AL-056 の既知の制限 |
| G3 | 対応済 | AL-052（PR #5）: 検査用イメージをダイジェスト固定。AL-068（PR #20）: 利用者の対象イメージはダイジェスト参照のみ・`--pull never`・起動前に存在確認、マウント元はスナップショット配下に限定。AL-074（PR #27）: すべての `docker run` に `--pull never` | `snapshot_root` は呼び出し側を信頼（配線時に作業領域配下の実行ごとの書き出し先を渡す）。検査とマウントの間のシンボリックリンク差し替えの競合は防げない（AL-068 の既知の制限） |
| G4 | 一部対応 | AL-058（PR #11、AL-054 L-1）: 「到達不可」の根拠に名前解決の失敗を使わない。netns のインターフェースが `lo` だけで経路が無いこと（`netns_loopback_only`、静的コンテナ・コンテナラボの境界とも必須）と、ホスト（Docker ブリッジのゲートウェイ）・メタデータ・192.0.2.1 へ IP で接続して経路が無いことで測る。動的境界（コンテナラボ）は送信の束（既定 10 件・最大 25 件）の前ごとに測り直す | 静的境界は起動時（API・CLI のワーカー）に 1 回測るだけで、実行の途中には測らない。再測定の時機の ADR は無い。IPv6 の経路の分岐は実 Docker で未確認（AL-058 の既知の制限） |
| G5 | 対応済（一部残り） | AL-065（PR #18）: 内部の取り込み元名（`active-test`・`ai-audit`・`aegis`）を外部取り込みで拒否、外部の指摘の確度は medium まで。AL-075（PR #26）: 取り込みは独立した操作 `import_findings` | 能動検査の SARIF が URL のパスをファイル位置に使い、取り込みで捨てられる件は未修正 |
| G6 | 対応済（宣言と台帳） | AL-074（PR #27、ADR-027 採用）: `permissions.py` は宣言であり実行時に強制しないと明記（`ENFORCED_AT_RUNTIME = False`）。実際に動く部品の台帳 `aegis_core/components.py`（22 件）を作り、表と異なるものは根拠 ADR つきの例外として登録。全 subprocess 呼び出し箇所・起動引数を台帳と照合するテスト | 表からの実行時の強制、Codex の中継、依存導入器のコンテナ化、API と worker のプロセス分離は後続（未起票） |
| G7 | 対応済 | AL-075（PR #26、ADR-028 採用）: 受け入れ設定を静的境界とテスト実行に分割（TH33）、SARIF 取り込みを `import_findings` に（境界不要、登録・所有確認・明示的な許可は必要）。既存のポリシーは書き換えず、取り込みは新しいポリシー版で許可するまで拒否 | 旧キーの起動拒否は次のリリース（未実装）。設定とポリシーを編集する画面は無い |
| G8 | 対応済（コード・利用者に見える文）・一部残り | AL-067（PR #17）: コード内のコメント・docstring を ADR-024 と現行コードに合わせた。ADR-009・ADR-012 に ADR-024 による一部置き換えの注記（2026-12-02）。AL-078（PR #30）: レポート・まとめ・`passive_http.py` の notes・`check_dynamic_vm_boundary` の detail・`scanners.lock.json` の ZAP の notes を現状に合わせた（挙動は不変） | ADR（ADR-007・009・012）、要件・設計・試験仕様（`01-requirements.md` FR19・NFR01、`02-design.md`、`03-testing.md` T28）、旧証跡の「VM」の記述は未更新（人が更新） |
| G9 | 対応済 | AL-056・AL-058・AL-067・以降の Issue で、安全上の約束を守る試験に safety を付与 | ~~Docker と固定イメージを要する試験（`*_docker.py` 等）は safety を付けない方針~~ → AL-115 で変更: 固定イメージで動く実 Docker 試験は safety を付け、CI が固定イメージをダイジェストで事前に取得して実行する（SKIP は関門で失敗）。例外は外部到達またはローカル作成のイメージが要る 4 ファイル（Trivy DB・PyPI・Bandit・Opengrep、[AL-115 の証跡](../evidence/AL-115-ci-safety-gate.md)）。CI での実行結果は未確認 |
| G10 | 一部対応 | AL-063（PR #14）: `scripts/ai_audit_bench.py` を評価専用と明記し、モデル呼び出しには `--acknowledge-evaluation-only` を必須にした。対象は固定のベンチマーク集合だけ。承認を実際に送る本文のダイジェストに結び付け、送信本文のパス・slice_id を仮名にした | 製品の API・画面から AI 監査を使う経路は未設計（登録・所有確認・ポリシー・`ai_enabled`・人の承認の設計が要る）。AI 攻撃計画（FR21）のモデル呼び出し経路も無い |
| G11 | 対応済（ライブラリ） | AL-058（PR #11）: 送信上限を超えない束、対象ごとの排他リース（ファイルロック）。AL-069（PR #23）: 送信上限・停止要求・時間・ポリシー失効・リースは送信ごとに判定、境界の再測定は束ごと（喪失の検知遅れは最大 1 束、ADR-024 に明記） | リースはローカルの FS 前提。配線時のリースの置き場所は未決 |
| G12 | 対応済（ライブラリ） | AL-056（PR #7）: 検査器は送信ごとの到達の有無を返し、連続検査の結果に `sends_unreached`・`unreached_specs`・`all_sends_reached` を残す。再検証は届かない送信があれば unknown（G2） | 連続検査は届かなかった送信を記録するだけで、停止条件・SARIF・画面には反映しない。扱いは後続で決める（AL-056 の既知の制限）。所見のリストだけを返す検査器は AL-058 以降ラボの契約（`active_lab.checked_run`）で拒否される |
| G13 | 作業中 | AL-066（起票済み・作業中、main に未統合）: 名前付きで起動し、時間切れ・例外時にコンテナを止めて残らないことを実 Docker で確かめる | 統合までは上の表の記述のまま（時間切れ後にコンテナが動き続けるかは AL-053 時点で未実測） |
