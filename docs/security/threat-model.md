# 脅威モデルと安全ポリシー（AL-003 / 改訂 AL-053・AL-123）

- 版: **v2.1（2026-12-03、AL-123）**。v2 = 2026-12-01 作成（AL-053）、2026-12-02 採用（利用者「推奨で進めて」）。v1 = 0.1（2026-11-30、AL-003）。
- v2.1 は、P0 の AI レビュー（ADR-034、2026-12-03。**人間のレビューではない**）の指摘 G1-F2・G1-F3 を受けた改訂。本文を、コードと採用済みの ADR
  （ADR-024 とその追記 AL-058・AL-068・AL-069、ADR-027、ADR-028、ADR-031〜033）に合わせた。**安全境界の判断は変えていない（緩めた箇所は無い）**。
  記述が実装と合っているかは、ADR-034 条件 4 の再レビュー（別の新しい文脈のエージェント）で確かめる（未実施）。
- 関連: FR02, FR03, FR19〜FR21, NFR01, NFR02, NFR05, NFR06, NFR12 / T02, T03, T06, T10, T11, T17, T18, T22, T23, T28〜T30 /
  ADR-004, ADR-005, ADR-009, ADR-012, ADR-013, ADR-014, ADR-015, ADR-020, ADR-021, ADR-022, ADR-023, ADR-024, ADR-026, ADR-027, ADR-028,
  ADR-031, ADR-032, ADR-033, ADR-034
- 実装（判定）: `packages/core/src/aegis_core/safety.py`（判定）、`permissions.py`（権限表。宣言だけ）、`components.py`（実態の台帳）、
  `isolation.py`（境界の必須プローブ）、`campaign.py`（無人キャンペーンの停止判定）
- 試験（判定）: `tests/unit/test_safety_policy.py`、`tests/unit/test_permissions.py`、`tests/unit/test_components.py`、`tests/unit/test_isolation.py`、
  `tests/unit/test_campaign.py`（いずれも `@pytest.mark.safety`）
- 各脅威の実装箇所・試験は §3 の表と §3.1 に記す。「状態」の語: **実装済**（製品の経路で効く）／**部品のみ**（ライブラリと試験にあり、API・CLI から呼ばれない）／
  **一部**（対策に穴・未達がある）／**残余**（防げないものを明示して受容を求める）。
- 本書でいう「統合済み」は、作業の基点のブランチ（`claude/eager-pascal-n4sy35`、2026-12-03 時点 `8bf62f8`）に入っていることを指す。
  AI レビューの修正（AL-114〜122）はすべて統合済みだが、ADR-034 条件 4 の再レビューは済んでいない（「再レビュー待ち」）。

## 0. 変更履歴
| 版 | 日付 | 内容 |
|---|---|---|
| v2.1 更新 | 2026-12-03 | AL-123。AL-117・118・119・122 の統合（`8bf62f8`）を反映。該当する TH・§2.1・§5・§8.2 を、統合後のコードで確かめて更新。残りの Issue を AL-124〜126 に結び付けた |
| v2.1 | 2026-12-03 | AL-123。AI レビュー（ADR-034）の G1-F2・G1-F3 の修正。下の「v2 からの変更点（v2.1）」 |
| v2 更新 | 2026-12-03 | AL-115。§8.1 の G9 を、実 Docker の試験を safety にした後の状態に更新 |
| v2 更新 | 2026-12-02 | TH19・TH33 と §8.1 の G3・G5〜G9・G11 を AL-065〜075 の統合後の状態に更新 |
| v2 採用 | 2026-12-02 | 利用者の判断（推奨案の採用）で改訂案 v2 を採用。§8.1 に対応状況（AL-065〜AL-071 を含む） |
| 0.1（v1） | 2026-11-30 | AL-003 初版 |
| 改訂案 v2 | 2026-12-01 | AL-053。下記「v1 からの変更点」 |
| 改訂案 v2（注記） | 2026-12-02 | AL-067。§8.1 に G1〜G13 の対応状況（対応した Issue・PR と残り）を事実として注記 |

### v2 からの変更点（v2.1）
1. **本文と採用済み ADR の矛盾を解消した（G1-F2）**。v2 の本文は AL-053 時点の動作のままで、§8.1 の注記だけが新しかった。次を本文に移した。
   - §2.1・TH20〜TH24: 送信元はラボだけ（AL-058）、境界プローブは IP と構造で測る（AL-058）、対象イメージはダイジェストだけ・`--pull never`・
     マウント元はスナップショット配下（AL-068）、停止判定は送信ごと・境界の再測定は束ごと（AL-069）、到達しない送信は unknown（AL-056）。
   - §2.2・§4・TH17・TH33: 受け入れ設定は `accept_static_container_boundary` と `accept_target_test_execution` の 2 つ（ADR-028）。
     SARIF の取り込みは独立した操作 `import_findings` で、隔離境界を要求しない（ADR-028）。
   - §5: 「境界は各反復の前に確かめ、反復の途中では止めない」は誤り。送信ごとの判定と束ごとの境界の再測定（ADR-024 の AL-069 の追記）に直した。
   - TH16・§8.1 G13: 名前付きの起動と時間切れ・例外時の停止は AL-066 で統合済み。
   - §6: 権限表は宣言で、実行時に強制しない（ADR-027、`ENFORCED_AT_RUNTIME = False`）。実態は台帳 `components.py`。
   - §7: v2 は採用済み。「v2 は案」の行を消した。
2. **ADR-031〜033 を扱った（G1-F3）**。信頼境界 TB12 と脅威 TH34〜TH36 を追加し、TH21 を ADR-032 以降の経路（`ids_to_specs`）に直した。
3. **コードで確かめた穴を本文に書いた**。AI レビューで見つかった穴を、該当する TH の「状態」と §8.2 に書いた。最初の v2.1 の時点で未統合だった
   AL-117〜119・122 は同じ日に統合され、統合後のコードで確かめて「実装済み（再レビュー待ち）」に改めた（v2.1 更新）。各修正の既知の制限は残余として書いた。
4. §8 の表（AL-053 時点の G1〜G13）は履歴として残し、§8.1 を 2026-12-03 時点に更新し、§8.2 を足した。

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
     外部ツール・人・AI の SARIF --(TB9: 未信頼文書の取り込み、操作 import_findings)--^   |
                                                       |  TB2: 固定テンプレートの起動要求のみ
                                                       v
                                                  [ワーカー制御] --(TB3: 隔離実行環境の起動)--> [静的コンテナ（検査・地図・テスト）]
                                                       |                                    --> [能動検査ラボ: 対象コンテナ(network none)
                                                       |                                         + 固定検査器（対象 netns に参加）] (TB8: ラボ内)
                                                       |                                    --> [検証 VM（未提供）]
                                                       ^                                        | 出力（未信頼）
                                                       +---------------- TB4: 結果ファイル -------+
[AI の選択（id の組だけ）] --(TB12: 未結線)--> [計画 = 登録済みの入口 × 固定のカタログ] --> 固定検査器（TB8）
[依存導入器(ホスト上の uv)] --(TB10: wheel の取得)--> PyPI（固定）
[管理API] --(TB5: 承認済み送信内容のみ)--> [モデルアダプター(HTTP)] --> ローカル/外部 AI API
[管理API] --(TB11: 承認済み送信内容のみ)--> [エージェント CLI: Claude Code(ホスト) / Codex(コンテナ)] --> 提供元
[管理API] --(TB6: 承認済みブランチのみ)--> [公開アダプター] --> Git リモート
対象リポジトリの内容・対象アプリの応答・スキャナー/解析器の出力・SARIF・AI 出力 = 全て未信頼データ（TB7）
```

| 境界 | 内側→外側に流れるもの | 主な制御（実装箇所） | 実装 Issue |
|---|---|---|---|
| TB1 | 操作要求 | 127.0.0.1 バインド、ローカル認証、CSRF、Origin 検証、不透明 ID のみ受付。画面は CSP・`X-Frame-Options: DENY`（`apps/web/next.config.ts`） | AL-005, AL-047, AL-116 |
| TB2 | 検査開始要求 | `evaluate()` で既定拒否判定（run の作成時と、ワーカーが run を取るとき）、プロファイルは固定テンプレート。実行中の再評価は §5 | AL-007, AL-008 |
| TB3 | 不変スナップショット・対象イメージ | 境界種別ごとの必須プローブ（`isolation.REQUIRED_PROBES`）が全成功のときだけ VERIFIED。静的: `static_container`（ADR-009）。動的・能動: `dynamic_vm` **または** `dynamic_container`（ADR-024）。VM は未提供で VERIFIED にならない。すべての `docker run` に `--pull never`、イメージはダイジェスト固定（AL-052・AL-074）。§2.1 | AL-009, AL-011, AL-034, AL-052, AL-074 |
| TB4 | 検査結果・コード地図・コードのグラフ | 共通スキーマで検証、秘密値の破棄、命令文を解釈しない。地図（グラフを含む、ADR-031）は `codemap.model.parse_codemap` で 1 項目でも不正なら全体拒否 | AL-010, AL-011, AL-016, AL-048, AL-088 |
| TB5 | マスク済みの指摘と最小コード範囲 | 送信プレビューと人間承認（送信先込みのダイジェスト）、予算、AI 初期無効、送信先は運用者設定のみ（ADR-015）。深い分析モード（ADR-033）は未結線 | AL-019, AL-043 |
| TB6 | 承認済み・検証済み差分のブランチ | main 禁止、SHA・差分ハッシュ一致、承認時のポリシーのダイジェスト・期限（AL-120）、公開用資格情報の分離 | AL-022, AL-120 |
| TB7 | 未信頼テキスト | 実行しない、ツール権限に影響させない、画面ではテキストとして描画 | AL-019, AL-020, AL-047, AL-049 |
| TB8 | ラボ内: 固定検査器 ⇄ 対象アプリ | 対象は利用者提供イメージ（ダイジェスト参照のみ）のコード（未信頼）を `--network none` で実行。検査器は対象 netns のみに参加し、宛先はラボが組み立てる `127.0.0.1:<port>`。送るのは固定ペイロード、判定は固定オラクル。§2.1 | AL-034〜037, AL-056, AL-058, AL-068, AL-069 |
| TB9 | 外部の SARIF | 認証・CSRF の後で本文を読む。10 MB・入れ子 64 段・run 50・結果 20,000 の上限、パス検証、コード片を読まない、要約は秘密除去・固定文化。操作は `import_findings`（境界は不要、登録・所有確認・ポリシーの明示の許可は必要。ADR-028） | AL-044, AL-065, AL-075 |
| TB10 | 依存の取得（ホスト → PyPI） | 既定無効。取得先は PyPI 固定、wheel のみ、要件は厳密解析して正規化した別ファイルだけを渡す。導入物はダイジェストで固定 | AL-042 |
| TB11 | 承認済み送信内容（エージェント CLI） | **既定で使えない**（AL-119）。`[model] provider` に CLI を選ぶには最上位の `accept_agent_cli_providers = true` が要り、無ければ起動時に拒否（`settings.py:114-123`）。了承があっても、隔離（外向き通信の許可リストと本物の CLI での試験）が未検証の間は下書き・送信を 403 で拒否する（`model_agent_cli.py:98` `agent_cli_refusal`、`routes/repairs.py:226`）。製品には隔離の実測が無いため常に未検証（試験専用の `test_only_agent_cli_isolation_verified` は `config.toml` から設定できない、`settings.py:268-270`）。**ADR-022 は 2026-12-03 に差し戻し**。以下は使う場合の既存の多重防御: 実行ファイルの検証、空の作業ディレクトリ、環境変数の許可リスト、道具を無効化する引数、出力の厳密解析、回数予算、Codex はコンテナ内のみ | AL-050, AL-119 |
| TB12（v2.1 新） | AI の選択 → 能動検査の計画（ADR-032） | AI が出すのは id の組（仮説・固定のカタログの項目・人が登録した入口）だけ。要求は登録済みの入口とカタログから組み立て、AI の文字列は要求に入らない（`active_plan.ids_to_specs`、`active_confirm.validate_selection`・`build_plan`）。**製品の API・CLI・画面に未結線**（評価用の `scripts/al091_confirm.py` だけ） | AL-091, AL-093, AL-095 |

### 2.1 動的・能動検査の境界（TB3/TB8、ADR-024 とその追記に合わせた記述）
- **境界種別**: `BoundaryKind.DYNAMIC_CONTAINER`（コンテナラボ、ADR-024 採用）と `BoundaryKind.DYNAMIC_VM`（ADR-012、将来）。
  `safety.REQUIRED_BOUNDARY[START_DYNAMIC_SCAN] = {DYNAMIC_VM, DYNAMIC_CONTAINER}` で、いずれかが VERIFIED なら境界条件を満たす。
  `STATIC_CONTAINER` だけでは満たさない（`test_safety_policy.py::test_t03_container_boundary_does_not_satisfy_dynamic`、
  `test_t03_dynamic_allowed_with_verified_container_lab`、`test_t03_unverified_container_lab_does_not_allow_dynamic`）。
- **送信元はラボだけ**（ADR-024 の AL-058 の追記）: 連続検査・無人実行・修正の再検証（`active_campaign.run_active_campaign`・
  `active_worker.run_unattended_active_audit`・`active_reverify.reverify_active_fix`）は宛先 URL・検査器を受け取らず、境界を測ったラボ
  （`aegis_adapters.active_lab.ActiveLab`。製品の実装は `docker_app_lab` が渡す `boundary_check.AppLab`）を 1 つ受け取る。境界の測定（`boundary_status`）と
  送信（`run_probes`）は同じ対象の netns から行う（`tests/unit/test_active_lab_binding.py`）。
  ただし、ホストの網から送る関数 `active_tester.run_active_tester(base_url)`・`run_active_probes` は今もパッケージにある。製品コードからは呼ばれない
  （`test_active_lab_binding.py::test_product_code_has_no_host_network_default`）。
- **コンテナラボの構成**（`apps/api/src/aegis_api/boundary_check.py`）: 対象アプリを `--network none` と `_LAB_HARDENING`
  （`--pull never`、`--read-only`、`--tmpfs /tmp:rw,nosuid,size=16m`、`--cap-drop ALL`、`no-new-privileges`、`--user 65534:65534`、`--pids-limit 128`、
  `--memory 256m`、`--cpus 1`）で起動し（`docker_app_lab`。ビルドしない）、検査器・プローブを `--network container:<対象>` で対象の netns にだけ参加させる。
- **対象イメージとマウント**（ADR-024 の AL-068 の追記）: 対象イメージはダイジェスト参照だけ（タグは起動前に拒否）。起動前に `docker image inspect` でローカルにあることを
  確かめ、無ければ起動しない（`AppLabImageUnavailableError`）。マウント元は呼び出し側が渡す `snapshot_root` の配下に限り、リンクを解決した実体を読み取り専用で渡す
  （`tests/unit/test_app_lab.py`・`test_app_lab_paths.py`・`test_app_lab_paths_runtime_state.py`）。
- **順序**: 対象（利用者のイメージのコード）は固定の隔離設定で先に起動し、その netns を測ってから送る。対象のコードは境界の測定より前に動く
  （ADR-024 の AL-068 の追記に明記）。
- **VERIFIED の条件**（`isolation.REQUIRED_PROBES[DYNAMIC_CONTAINER]`）: 外部不可（`NO_EXTERNAL_NETWORK`）・ホスト不可（`NO_HOST_LOOPBACK`）・
  メタデータ不可（`NO_CLOUD_METADATA`）・非 root（`DROPPED_PRIVILEGES`）・使い捨て（`EPHEMERAL_CLEANUP`）・対象ポートへ到達可（`EGRESS_PINNED_TO_TARGET`）・
  netns が `lo` だけで経路が無い（`NETNS_LOOPBACK_ONLY`）の 7 つ全成功。「到達不可」の根拠に名前解決の失敗を使わず、IP への接続が
  「Network is unreachable」になることと netns の構造で測る（AL-058。`tests/unit/test_boundary_probe_cmds.py`、`test_boundary_check.py`）。
  マーカーが出ない・時間切れは不合格。`READONLY_INPUT` は必須でない（検査器が書けてよいため、`isolation.py` の注記）。
  - **`EPHEMERAL_CLEANUP` の実測**（AL-122、G3-F3。2026-12-03 統合、再レビュー待ち）: 以前は測らずに合格としていた。今は `--rm` の確認用コンテナが印を書いて
    終了した後、デーモンに削除されたことを消さずに確かめる（`boundary_check.py:169-197` `_measure_cleanup`、`containers.py:229` `confirm_removed`）。
    測れないランナーは未測定（UNVERIFIED、`boundary_check.py:200-209`）、残っていれば FAILED。静的境界も同じ。
  - 読み取り専用・非 root のプローブは、コマンドが無い・出力が無い場合も違反とする（肯定の証拠が要る。AL-122、G7-F6。`boundary_check.py:146-152`）。
  - `DROPPED_PRIVILEGES` は `id -u` が 0 以外の数字であることだけを見る。`no-new-privileges`（NoNewPrivs）と capability（CapEff）は測っていない
    （G3-F10、low）。直す Issue は **AL-124**（TODO）。
  - 実 Docker の試験: `tests/integration/test_boundary_docker.py`、`test_app_lab_docker.py`（safety。AL-115 で CI でも固定イメージを取得して実行する）。
- **停止判定の粒度**（ADR-024 の AL-069・AL-122 の追記）: 送信上限・停止要求・時間上限・ポリシー失効・リースの喪失は**各送信の直前**に確かめる。
  **境界も送信ごとに測る**（AL-122、G3-F2）: 束の最初の送信は束の前の測定、2 本目以降は各送信の直前に測り直す（`active_campaign.py:75` `_SendGate`）。
  境界を失った後の送信は 0 本（AL-069 の「高々 1 束」を改めた）。束（既定 10 件、1〜25）は検査器のコンテナ 1 つで送る数だけを決める。送信上限は境界とは独立に厳密
  （`tests/unit/test_active_stop_granularity.py`・`test_active_campaign_stops.py`、`tests/integration/test_netns_send_gate.py`）。
  残る隙間: 測定と送信の間の短い時間の喪失は検知できず、送信中の 1 本は取り消さない（AL-122 の既知の制限）。
- **測った境界はライブラリ自身が強制する**（AL-122、G3-F1。2026-12-03 統合、再レビュー待ち）: 判定に使う境界は、ラボで測った値（`DYNAMIC_CONTAINER`）
  だけに置き換える（`active_campaign.py:170` `replace(make_ctx(boundary, at), boundaries={...: boundary})`）。`make_ctx` が VERIFIED と言っても、測った値が
  VERIFIED でなければ送らない（`test_active_stop_granularity.py::test_lying_make_ctx_cannot_override_the_measured_boundary`）。
  **ただし登録・所有確認・ポリシーは、今も `make_ctx` が返す文脈で判定する**（`active_campaign.py:149`。呼び出し側が DB から組み立てる前提）。
  配線するときは、呼び出し側を製品の DB の判定に限ることが要る。
- **VM**: `check_dynamic_vm_boundary` は `EGRESS_PINNED_TO_TARGET` を常に不合格にし、VERIFIED にならない（`test_boundary_check.py::test_dynamic_vm_never_verified_without_backend`、
  `test_boundary_docker.py::test_real_dynamic_vm_boundary_not_verified`）。より強い分離が要る対象向けに将来提供する（ADR-024）。
- **現在の到達性（事実、2026-12-03 に `grep` で確認）**: 能動検査の実行部品（`active_worker.run_unattended_active_audit`、`active_campaign.run_active_campaign`、
  `active_netns.run_active_tester_in_netns`、`active_reverify.reverify_active_fix`、`active_confirm.execute_plan`、`docker_app_lab`）は**ライブラリと試験・評価用スクリプトからだけ呼ばれ、
  API・CLI・スケジューラーから呼ばれない**。API のルートは `START_DYNAMIC_SCAN` を使わず、`boundaries.current_boundaries()` は `DYNAMIC_CONTAINER` を含まない
  （`DYNAMIC_VM` は常に UNVERIFIED）ため、ポリシーの事前確認（`POST /preflight`）で `start_dynamic_scan` を評価しても `boundary_not_verified` で拒否される。
  設定 `unattended_active_testing`（既定 false、`settings.py`）は読み込まれるが、製品コードで参照する箇所はない。
  → **現状は v1 の「動的は常に拒否」と同じ結果になるが、それは配線が無いためであり、判定規則としてはコンテナラボで許可されうる**。
  配線する前に、§8.2 の修正（AL-122 ほか）の再レビュー（ADR-034 条件 4）を済ませ、P0 がすべて DONE になり、ADR-024・032 の条件を満たす（ADR-034 条件 8）。

### 2.2 既定で無効な機能と有効化の設定（`apps/api/src/aegis_api/settings.py`、config.toml）
| 設定 | 既定 | 有効にすると | 備考 |
|---|---|---|---|
| `accept_static_container_boundary` | false | 静的コンテナ境界を起動時に実測し、VERIFIED なら静的検査・修正の再検証（検査器の部分）を許可 | false のとき静的境界は測らず UNVERIFIED（`boundaries.measure_static_boundary`）。ADR-028 |
| `accept_target_test_execution` | false | 上記の境界が VERIFIED のときに限り、固定テスト・再現テスト（対象コードの実行）を許可 | 静的境界の受け入れとは別に要る（`test_runner.select_test_runner`）。ADR-028 |
| `accept_container_test_boundary`（旧キー） | — | `accept_static_container_boundary` の別名として読む（テスト実行の受け入れにはならない）。起動時に注意を監査とログに残す。新旧のキーが食い違えば起動を拒否 | 1 版の間だけ。次の版で起動拒否にする予定（ADR-028。未実装） |
| `accept_test_dependency_install` | false | 上記 2 つに加え、PyPI から wheel を導入してテストに使う | 境界 VERIFIED・2 つの受け入れ・本設定が揃ったときだけ（`test_runner.select_test_runner`）。ADR-014 |
| `unattended_active_testing` | false | 無人キャンペーンの許可（`campaign_step` に渡す値） | 製品コードから未参照（§2.1） |
| `[model] provider` | `mock` | `openai_compatible` / `anthropic` / `claude_code_cli` / `codex_cli` への送信 | 運用者設定のみ。未知キーは起動時拒否。端末外の HTTP 提供元で単価が 0 なら起動時に拒否（AL-119、`settings.py:124-129`）。エージェント CLI は下の設定が要る |
| `accept_agent_cli_providers` | false | エージェント CLI の提供方式を設定として受け付ける | 了承だけでは使えない。隔離が未検証の間は下書き・送信を拒否（AL-119、TB11）。ADR-022 は差し戻し |
| `accept_host_judged_repro` | false | ホスト判定の再現テスト（AL-073。外部の指摘が verified になる唯一の経路）を使う | 真偽値以外は起動拒否（`settings.py:263-265`）。無効なら実行せず監査に denied（AL-122、G6-F5。`verify_worker.py:511`、`routes/repairs.py:548`） |
| `test_only_agent_cli_isolation_verified` | false | — | config.toml からは設定不可（AL-119。試験専用） |
| `enable_bandit` / `enable_opengrep` | false | 追加の静的解析器（固定イメージ） | 本書の範囲外（ADR-017/019） |
| `test_only_manual_verify` | false | — | config.toml からは設定不可（ADR-016） |

深い分析モード（ADR-033 の `deep_analysis.*`）の設定は**コードに存在しない**（未結線。TH36）。

## 3. 脅威と対策
v1 の ID は変えない。v2 で変更した行は「（v2 改訂）」、v2.1 で変更した行は「（v2.1 改訂）」、追加は TH20 以降。

| ID | 脅威（STRIDE） | 対象 | 対策 | 状態 |
|---|---|---|---|---|
| TH01 | 任意 URL・第三者を検査対象にされる（E/T）（v2.1 改訂） | A7 | API は URL を受け付けない。対象は登録済みプロジェクトの不透明 ID のみ（`TARGET_NOT_REGISTERED`）。登録は許可ルートの配下だけで、`.git` の間接参照（`commondir`・`alternates`・`gitdir` 等）とリンクを拒否し、使用直前にも確かめる。設定から外したルートは使用直前に拒否（AL-114、`registration.git_indirection`・`registered_root_intact`） | 実装済（AL-006、AL-114）。検査と Git の実行の間の TOCTOU は残る（AL-114 の既知の制限） |
| TH02 | 所有確認のない対象を検査（E） | A7 | `OWNER_NOT_ATTESTED` で拒否 | 実装済 |
| TH03 | 期限切れ・取消済み・期限なしポリシーで実行（E）（v2.1 改訂） | A1,A7 | 期限必須、`POLICY_EXPIRED/REVOKED/UNKNOWN`。run の作成時とワーカーが run を取るときに判定 | 実装済（AL-117、2026-12-03 統合、再レビュー待ち）: 静的検査は検査器の前ごとと最後の検査器の後に `stop_reasons` で実行時間の上限（`max_runtime_sec`）・ポリシーの失効や取消・境界・登録を再評価し、該当すれば次の検査器を動かさず failed（`scan_worker.py:361`）。修正の再検証も同じ（`verify_worker.py:395`、`RepairError("verify_stopped")` `:577`）。残余: 検査器 1 つの実行中は止まらない（各コンテナの時間切れは run の残り時間まで縮む） |
| TH04 | 許可外プロファイル・操作の実行（E） | A1 | 操作・プロファイルの完全一致のみ許可 | 実装済 |
| TH05 | 検査対象コードがコンテナから脱出・外部通信（E/I）（v2.1 改訂） | A1,A5 | network none、read-only、cap-drop ALL、no-new-privileges、非 root（65534）、検査器ごとの資源上限、`--pull never`。境界未確認なら拒否。静的境界は API・ワーカーの**起動時に 1 回**実測（`boundaries.measure_static_boundary`）し、`accept_static_container_boundary` が無ければ測らない | 実装済。`ephemeral_cleanup` は実測する（AL-122、§2.1）。残り: 静的境界は起動後に再測定しない（§8.1 G4。時機を決めるのは **AL-124**）。非 root のプローブは NoNewPrivs・CapEff を測らない（G3-F10、**AL-124**） |
| TH06 | 動的検査で対象アプリが外部・管理面へ到達（E/I）（v2.1 改訂） | A1,A4,A7 | `dynamic_vm` または `dynamic_container` が VERIFIED のときだけ許可（§2.1）。コンテナラボは対象を network none で起動し、検査器を対象 netns にだけ参加させ、7 プローブ全成功で VERIFIED。境界は送信ごとに測り直し、測った値が VERIFIED でなければ送らない（AL-122）。VM 境界は未提供で VERIFIED にならない | 判定・部品は実装済、API・CLI 未配線（現状は常に拒否と同じ結果）。カーネル共有は TH17。測った境界の強制（G3-F1）・送信ごとの測定（G3-F2）・`ephemeral_cleanup` の実測（G3-F3）は AL-122 で実装済み（再レビュー待ち）。登録・所有確認・ポリシーは呼び出し側の `make_ctx` に頼る（§2.1） |
| TH07 | リポジトリ内やスキャナー出力の命令文で AI や処理が操られる（T/E）（v2 改訂） | A2,A3 | 未信頼データとして扱い、固定システムプロンプト・`UNTRUSTED_DATA` の JSON として渡す。HTTP のモデルにはツール定義を送らず `tool_calls` 等を読まない（ADR-015）。エージェント CLI は TH29 | 実装済（AL-019/043/049）。権限表は宣言のみ（§6） |
| TH08 | AI 出力の実行・無承認適用（T/E）（v2.1 改訂） | A1,A2 | AI 出力は差分テキスト・仮説・選択（id の組）のみ。差分の適用・検証・公開は人間承認必須（`HUMAN_APPROVAL_MISSING`）。AI の repro_test は実行しない（TH30）。AI の能動検査の選択は id の組だけ（TH35） | 実装済（AL-020/036/049/091） |
| TH09 | 固定テスト・CI・設定を弱める差分（T）（v2.1 改訂） | A2 | 変えてよいファイルの許可の一覧（拡張子 py・pyi・html・htm・jinja・jinja2・md・txt だけ。拡張子なし・設定・スクリプトの拡張子、`.` で始まる要素は拒否。AL-120 再レビュー R4-N1）と、その上の禁止パス（`tests/`・`security_tests/`・CI の定義・コンテナの定義・環境と依存のファイル・入れ子のテスト等。木のどこにあっても、大文字小文字・全角・末尾の点を畳んだ形でも拒否。`patching.FORBIDDEN_*`、AL-120）、弱める語（`_WEAKEN_TERMS`、AL-072 で内省の語を追加）、テスト・再現テストのマニフェスト比較 | 実装済（AL-020/021/038/045/072/120）。許可の一覧の中で、役割を別の設定が決める `.py`・`.txt`・`.md`・`.html`（CI が呼ぶスクリプト、`-r` で読む別名の依存の一覧、独自のテスト名）はパスで見分けられない（low、AL-120 の既知の制限）。yml・json・toml 等の指摘は差分で修理できない（安全側） |
| TH10 | main や別 SHA への公開（T）（v2.1 改訂） | A2,A3 | main 禁止、承認時 SHA と差分ハッシュの一致。承認時のポリシーのダイジェストが今と違う・期限切れなら 409 `approval_stale`（AL-120、`repairs.require_patch_approval`） | 実装済（AL-022、AL-120） |
| TH11 | 秘密値が DB・ログ・レポート・AI 入力に残る（I）（v2.1 改訂） | A5 | 共通マスク処理、Gitleaks は完全マスク必須、アダプターで値フィールド破棄。SARIF の要約・AI 監査の入力・仮説の文字列も `redact_text` を通す。AI 送信用の緩和案 ADR-023 は**未実装で、2026-12-03 に差し戻し** | 実装済（AL-118、2026-12-03 統合、再レビュー待ち）: 秘密らしい名前に付いた値（`secret_assignment`、`redaction.py:182`）・分けて書いたトークン・短い base64 を伏せる。`observations.relative_path` は区切りごとにマスクして保存（`ingest.py:126` `stored_path`）。秘密を含む差分は承認・保存しない（422 `diff_contains_secret`、`repairs.py:835`・`:854`）。差分の承認は、マスクの規則に加えて、差分の行に秘密らしい名前と値（リテラル）が同じ行・値を開く行の次の行にあれば値が秘密かどうかを問わず拒否する保守的な判定（`redaction.diff_contains_secret`、`redaction.py:1509`。再々レビュー N1）。ログは整形済みの行全体をマスクし、8 KB を超える文字列の引数は整形の前に切り詰めて伏せる。`handleError`・`warnings.showwarning` もマスクを通す（`logging_redaction.py`。再々レビュー N2・N4）。全規則は入力長に線形の時間（列挙した 82 の正規表現・33 の手続きを 20 万文字で試験）。JSON のレポート・判断理由も再マスク。残余: 規則による推定で網羅しない（名前に付かない短い・低エントロピーの値、名前と値が離れた書き方、符号化した名前は通る。再々レビューの 147 形式で `redact_text` は 21 形式、差分の判定は 10 形式を通す。NFR06）。差分の判定は名前と値が同じ行の普通のコードも承認しない（誤った拒否。安全側）。AL-118 より前に保存された値は書き換えない。週刊まとめは再マスクしない（AL-118 の既知の制限） |
| TH12 | 予算不明・超過での AI 呼出（D/財務）（v2.1 改訂） | A6 | AI 初期無効、予算不明・0 以下で拒否、実行中の到達で停止。累計計上額を差し引いた残予算（ADR-015）。計上は見積もりと報告値の大きい方（AL-059）。エージェント CLI は回数予算（`max_ai_calls`、未設定なら拒否、失敗も 1 回）。AI 監査は承認した予算・最大切り出し数で停止 | 実装済（AL-119、2026-12-03 統合、再レビュー待ち）: 端末外の HTTP 提供元で単価 0 は起動時と送信時に `ai_price_unknown` で拒否（`settings.py:124-129`、`model_remote.py:391`、`routes/repairs.py:290`）。送信の承認は 1 回限り（`send_approvals`、`repairs.py:57`・`:355`）、30 分の期限。予算は書き込みロックの後に数え直し、見積もり額を予約してから送る。残余: 送信中にプロセスが止まると予約が見積もり額のまま残る（多めに数える方向）。ループバックの中継が外部の有料 API へ転送する構成では、単価 0・`local` 扱いで金額の予算が減らない（AL-101 再レビュー R3-N6、low。運用者は単価を設定する） |
| TH13 | CSRF・別オリジンからの操作（S/T） | A4 | CSRF トークン、Origin 検証、localhost バインド | 実装済（AL-005。全経路の試験は AL-116） |
| TH14 | 監査記録の改ざん・欠落（R）（v2.1 改訂） | A4 | アプリ経由は追記のみ、状態更新と同一トランザクション。UPDATE・DELETE に加え、`INSERT OR REPLACE` 等の衝突する書き込みと終端 run の DELETE もトリガーで拒否（0007）、接続は `recursive_triggers=ON`（AL-116、`tests/integration/test_db_no_replace.py`）。DB 管理者による改変耐性は未保証。素の sqlite3 接続（再帰トリガー無効）での rowid を指定した REPLACE は 0007 だけでは拒否しない（AL-101 再レビュー R1-N4、low。製品の接続では拒否） | 実装済（AL-004、AL-116）・残余 |
| TH15 | 検査失敗・未検査を合格扱い（T）（v2.1 改訂） | A9 | 失敗・不明は verified/resolved にしない。safety 試験の SKIP は `scripts/check-python.sh` で失敗。実 Docker の安全試験も safety にし、CI で固定イメージを取得して実行する。モジュール単位の SKIP も失敗にする（AL-115）。依存導入・テスト実行の失敗は unknown | 実装済（静的の再検証、AL-115）。GitHub Actions 上での実行は 2026-12-03 に確認（run 47038188243、safety の SKIP 0。AL-101 再レビュー R1-N7）。別名・`getattr` の safety も関門が見る（R1-N5）。能動検査の再検証は TH24 |
| TH16 | 異常終了で環境・ジョブが残る（D）（v2.1 改訂） | A1 | 起動時と巡回で孤児 run を終端化（`runs.reap_orphans`、AL-117）。検査器・テスト実行・境界プローブ・Trivy の DB の取得は名前付きで起動し、時間切れ・例外ならコンテナを止めて消す（AL-066、`containers.run_container`）。netns の検査器も名前で止める（`active_netns`）。ラボは `finally` で `docker rm -f` | 実装済（AL-117、2026-12-03 統合、再レビュー待ち）: 生存の印（`run_leases`、期限 120 秒、`runs.py:32`）が切れた実行中の run だけを、serve・ワーカーの起動時とワーカーの巡回ごとに終端化（`lifecycle.py:209` `startup_cleanup`、`cli.py:128-133`、`main.py:170`）。持ち主のいない作業ディレクトリと、それをマウントしているコンテナを止めて消し、監査に残す。Codex は中断でも `on_abort` で止める（`model_agent_cli.py:360`）。ラボの対象も `stop_container` で確かめる（`boundary_check.py:518-526`）。**残余**: 作業ディレクトリをマウントしないコンテナ（境界プローブ・Codex・ラボの対象）は起動時の清掃の対象外で、ワーカーが SIGKILL で止まると残りうる（それぞれ時間切れ・中断時にだけ止める。AL-117 の既知の制限）。起動時に docker を使えないと作業ディレクトリ（ソースの写し）を先に消し、それをマウントしていたコンテナは後の起動でも見つけられない（AL-101 再レビュー R2-N1、low）。未来の時刻の生存の印は期限切れとみなす（R2-N2） |
| TH17 | ホストカーネル脆弱性経由のコンテナ脱出（E）（v2.1 改訂） | A1 | 防げない残余リスク。低減策は TH05 の強化設定と使い捨て。対象コードを**実行する**経路は次の 4 つで、いずれも利用者の明示判断が前提: ①能動検査ラボ（ADR-024 で利用者が受容、2026-12-01。未配線）②固定テスト・再現テスト（`accept_target_test_execution`、ADR-013・ADR-028）③依存導入した第三者 wheel の実行（`accept_test_dependency_install`、ADR-014）④Codex コンテナ（ADR-022。差し戻しで、AL-119 により既定で使えない）。より強い分離が要る対象は VM 方式（未提供）を待つ | 残余。①は ADR-024 で受容済み。②は ADR-013 を 2026-12-03 に修正つきで採用（ADR-034 の AI レビュー。人間のレビューではない）。③は ADR-014 が提案のまま。④は ADR-022 を差し戻し |
| TH18 | 時刻の不整合で期限判定を誤る（T） | A1 | UTC 以外の時刻は判定せず拒否（`CLOCK_NOT_UTC`） | 実装済 |
| TH19 | サプライチェーン（ツールイメージ差し替え）（v2 改訂） | A1 | 製品が起動するすべてのコンテナのイメージはダイジェスト固定、可変タグ拒否（T22、AL-052）。すべての `docker run` に `--pull never`（AL-074、`tests/unit/test_components.py` で強制）。利用者の対象イメージもダイジェストのみ・起動前に存在確認（AL-068） | 実装済（2026-12-02）。Trivy DB の取得（コンテナ内の通信）はこの環境では未確認。DB の取得のコンテナは強化設定（非 root・cap-drop 等）を持たない（G3-F13、low）。**既知の制限として記録**し、Issue は起票しない（ADR-034 条件 4）。理由: 信頼済みの管理工程で、検査対象をマウントせず、固定イメージ（ダイジェスト・`--pull never`）で公式の DB だけを取得する。`trivy.py:261` `fetch_db` |
| TH20 | 能動検査で対象アプリ（利用者提供イメージのコード）や検査器が外部・ホスト・メタデータへ到達（E/I）（v2.1 改訂） | A1,A4,A7 | 対象は `--network none`＋`_LAB_HARDENING`。検査器・プローブは対象 netns のみに参加。境界は 7 プローブで、IP と netns の構造で実測（§2.1、AL-058） | 部品のみ（API・CLI 未配線）。`ephemeral_cleanup` は実測する（AL-122、再レビュー待ち）。非 root のプローブは NoNewPrivs・CapEff を測らない（G3-F10、AL-124） |
| TH21 | 能動検査の宛先が登録対象以外を向く・AI がペイロード／コマンド／宛先を操る（スコープ C、E/T）（v2.1 改訂） | A7,A1 | 宛先はラボが組み立てる対象のループバックの固定ポートだけ（`ActiveLab`、AL-058）。AI 由来の候補は `active_plan.ids_to_specs` だけで受け付け、値は人が登録した入口の id と固定のカタログの id の組（ADR-032）。`plan_to_specs` は人が登録した・試験の固定の一覧だけに使い、AI 由来の呼び出し元は無い（`tests/unit/test_active_confirm_safety.py::test_plan_to_specs_has_no_ai_caller`）。ProbeSpec は JSON を `repr` で埋め込みコードにならない。リダイレクトは追わない。ペイロードは固定 | 部品のみ（API・CLI 未配線）。ホストの網から送る `run_active_tester(base_url)`（`active_tester.py:324`）は製品コードから呼ばれないがパッケージに残る（G3-F9、low）。**既知の制限として記録**し、Issue は起票しない（ADR-034 条件 4）。理由: 製品コードから呼ばれないことを静的試験が固定している（`test_active_lab_binding.py::test_product_code_has_no_host_network_default`）。代役として試験が使う |
| TH22 | ラボ起動設定の悪用（任意イメージの取得・ホストパスのマウント・引数注入）（E/I/T）（v2.1 改訂） | A1,A5 | `_validate_app_launch`: イメージはダイジェスト参照だけ、起動前の存在確認、`--pull never`。マウント元は `snapshot_root` の配下だけ（リンクを解決した実体、読み取り専用）。ポート範囲、コマンド要素の NUL・長さ、コンテナ側パスの文字種。ビルドしない（AL-068） | 部品のみ。`snapshot_root` は呼び出し側を信頼する。検査とマウントの間のリンクの差し替えは防げない（AL-068 の既知の制限） |
| TH23 | 無人キャンペーンが止まらない・二重実行・上限超過（D/E）（v2.1 改訂） | A1,A7 | `campaign.campaign_step` と送信ごとの判定（`_SendGate`）が、無人設定・反復/送信回数上限・時間・ログ・停止要求・ポリシー失効・リースを確かめ、1 つでもあれば止める。境界は送信ごとに測り直す（AL-122）。送信数は上限を超えない。対象ごとの排他リースはデータディレクトリ配下のファイルロック（`flock`、`active_lease.py`） | 部品のみ。境界の喪失後の送信は 0 本、測った境界をライブラリが強制する（AL-122、再レビュー待ち）。登録・所有確認・ポリシーは `make_ctx` の文脈に頼る（`active_campaign.py:149`）。測定と送信の間の短い隙間の喪失は検知できない。リースはローカルの FS 前提 |
| TH24 | 能動検査の修正の再検証で、検査できなかったことを「直った」と扱う（T）（v2.1 改訂） | A9 | `verification.verify_active_fix`: 承認済み・同一プローブ・修正前に再現・修正後に不成立・新規の悪用なしをすべて満たすときだけ PASS。どちらかの側で届かない送信がある・1 本も送っていない場合は unknown（AL-056）。マニフェストのダイジェストは各側で実際に再生したプローブから計算。AL-122（再レビュー R5 の N1・N2 で改訂）: 各側で入口ごとに無害な対照の要求（再検証ごとに `secrets` で作る 12 桁の数字、入口ごとに 2 つ、両側で同じ値、呼び出し側は選べない）を先に送り、対照の応答の状態コードと要約（Content-Type・値を置き換えた本文と Location の sha256・空か・値を返したか）が修正前と完全に一致しない（open-redirect の入口は Location の有無だけ）なら `candidate_control_mismatch`、対象の入口の対照に入口が動いている手がかりが無ければ `control_not_informative`、修正後の対象の入口への確認が 1xx・5xx・新たな転送（open-redirect を除く）・400・422 以外の新たな 4xx・時間や回数やロックの制限の 4xx（408・423・425・429。修正前にあっても）なら `candidate_target_error`、判定が応答に出る表示に頼り悪用がその前に成立するクラス（`ERROR_OBSERVED_CLASSES`: sql-injection・command-injection・ssti・xxe）で、確認の応答の要約（状態コード・Content-Type・送ったペイロードを置き換えた本文と Location の sha256・空か・値を返したか。検査器が `ProbeSend.response` に記録し、netns の結果でも形を検査する）が、対象の入口の対照（2xx で、2 つの対照どうしも同じ要約）と全項目で一致しなければ `candidate_target_unobservable`（いずれも unknown。`verification.py` `_liveness_reasons`・`_target_unobservable`。再々レビューの M1・L2、3 回目の再レビューの N-A・N-B）。XSS の判定は Content-Type を大文字・小文字を区別せずに比べる（`active_tester.py` `_is_html`、netns の検査器も同じソース。L3）。再検証は各側を `run_active_campaign` で送り、登録・所有確認・ポリシー・無人実行の設定・リース・停止・時間上限・送信ごとの境界を通る（`active_reverify.py:116`、spec は 200 件まで `:43`）。途中で止まれば判定を返さない（`:135` `ReverifyStoppedError`）。製品の入口 `active_worker.py:133` `run_active_reverify` は対象の排他リースを取ってから送る | 部品のみ（API・CLI 未配線）。G7-F2・G3-F8 は AL-122 で実装済み、R5 の N1・N2、再々レビューの M1・L2・L3、3 回目の再レビューの N-A・N-B も修正（N-A・N-B の修正の再レビュー待ち）。**能動の再検証の PASS が示すのは、固定のペイロードが固定の判定で成立しなくなったことだけ**（穴が塞がったことの証明ではない）。**残余**（low）: 固定のペイロードだけを防ぐ部分的な修正（`on…=` を取り除くだけ・長さの制限・固定のペイロードの目印を含む入力を拒む。再々レビュー L1）は PASS になりうる。sql-injection・command-injection・ssti・xxe で、悪用の表示を隠したうえで対照と**本文まで同じ**応答を返す修正後（例: SQL のエラーを捕まえて該当なしの `200 user: []`）は、正しい修正と区別できず PASS になりうる（4xx・200 のエラー本文・空の本文で隠す形は unknown。3 回目の再レビュー N-A）。reflected-xss・path-traversal・open-redirect では、修正していないアプリに回数の制限を足し超えた分に 200・400 を返す修正後は PASS になりうる（3 回目の再レビュー N-C。上の 4 クラスでは unknown）。sql-injection を入力の検査の 4xx で直した正しい修正（合成アプリの双子を含む）、xxe の正しい修正（合成アプリの双子を含む）、command-injection・ssti を 4xx・エラー本文で断る正しい修正は unknown（安全側。ADR-020 の ADR 案）。 対照の値の形（12 桁の数字）は公開で、数字の列だけを従来どおり処理し他の入力をすべて 200 のエラー本文・400 で返す修正後は PASS になりうる。修正前から値を返さない一定の応答の入口で、修正後が全要求に全く同じ応答を返す場合は区別できない。毎回変わる応答のアプリでは正しい修正も unknown（安全側）。正常系の確認は固定テスト・再現テストに頼る（ADR-020 の追記、AL-122 の既知の制限） |
| TH25 | 未信頼 SARIF による資源枯渇・パス脱出・コード片や秘密の保存・表示への注入（T/I/D） | A4,A5 | 認証・CSRF の後に本文を読む、上限（10 MB・入れ子 64・run 50・結果 20,000・URI 4,096・ルール ID 120）、復号前に入れ子を数える。URL を取得しない・`snippet`/`contextRegion`/`fixes`/`codeFlows` 等を読まない。パスは相対か基準配下の `file:` のみで `..`・絶対・他スキーム・制御文字を拒否し、対象コミットの木（`gitsafe` の ls-tree）に無いパスは捨てて数える。要約は 1 行 200 字以内かつ秘密除去で変化しない場合だけ、他は固定文。ルール ID は安全な文字か hash 形（`fullmatch`）。説明キーは `external:<名前>/<ルール>` で内蔵の説明を借りられない。取り込みは run（trigger=import）として監査に件数・sha256 だけを残す | 実装済（AL-044） |
| TH26 | SARIF の出所の偽装・重大度/精度の水増し（S/T）（v2.1 改訂） | A9,A4 | 取り込まれた指摘は状態「new」から始まり、確認済みにするには人の判定と検証ループ（ADR-020）が要る。内部の取り込み元名（`active-test`・`ai-audit`）と製品を名乗る名前（`aegis` とその似た表記）は外部取り込みで拒否（`sarif.RESERVED_SOURCE_NAMES`）。外部の指摘の確度は medium まで（`cap_external_confidence`）（AL-065） | 実装済（AL-065）。`level` による重大度は文書の値を使う。能動検査の SARIF が URL のパスをファイル位置に使い、取り込みで捨てられうる件は未修正（§8.1 G5） |
| TH27 | 依存導入でのサプライチェーン攻撃・取得先の差し替え（T/E） | A1,A9 | 既定無効、3 条件が揃ったときだけ。requirements.txt を自前の厳密解析（オプション行・URL・VCS・パス・直接参照・行継続・環境変数展開・許可外マーカーを拒否、1 行でも拒否なら全体拒否）、正規化した別ファイルだけを渡す。`uv pip install --no-config --no-sources --no-python-downloads --only-binary :all: --default-index https://pypi.org/simple`、作業ディレクトリは対象外、環境変数は許可リスト。導入物のダイジェストを各実行直前に再計算、通常ファイル以外・容量・件数・時間超過は unknown。導入は元スナップショットから 1 回 | 実装済（AL-042）。残余: 悪意ある wheel はテスト実行時に隔離コンテナ内で動く（TH17）、ハッシュ固定なし、導入器はホスト上でネットワークを使う |
| TH28 | 外部モデルへの送信で情報が漏れる・送信先を差し替えられる（I/S）（v2.1 改訂） | A5,A6 | 送信先・モデル・キー名は運用者設定のみ（`ModelConfig`、未知キー拒否）。http はループバックのみ、他は https・資格情報/クエリ付き URL 拒否・リダイレクト不追跡・応答 1 MiB・時間上限。キーは環境変数から読みヘッダーだけに載せる。承認ダイジェストに送信先（provider・host・model・data_location・プロンプト版）を含め、送信時に承認した内容の再提示とダイジェスト一致を要求 | 実装済（AL-043、AL-119）。承認は 1 回限り・期限 30 分で、承認のダイジェストに宛先の全体（scheme・host・port・path。`model_remote.py:244`）を含む（AL-119、2026-12-03 統合、再レビュー待ち）。残余: 承認だけの別の API は無く、認証済みの利用者が下書きと送信を続けて呼べる（AL-119 の既知の制限）。 `external` ではマスク済みコードが端末外に出る、ループバック先が外部へ中継する構成は検出不可（ADR-015） |
| TH29 | エージェント CLI が道具（シェル・ファイル・Web・MCP）を使う、利用者の資格情報やファイルへ到達する（E/I）（v2.1 改訂） | A1,A5,A8 | 運用者が選んだときだけ（既定 `mock`）。実行ファイルは絶対パス・通常ファイル・実行可・誰でも書けない・検査対象とデータディレクトリの外（`ensure_outside_roots`、起動直前も再検証）。空の一時作業ディレクトリ、環境変数の許可リスト（AEGIS の API キーは渡さない）、プロンプトは標準入力、シェル不使用。Claude Code は `--tools=`・`--disallowedTools`・`--permission-mode dontAsk`・空の MCP 設定・設定/フック/スキル無効などで起動し、結果は `num_turns == 1` かつ `permission_denials` が空でなければ失敗。Codex は強化コンテナ内のみ（読み取り専用の認証ファイル 1 つだけをマウント、イメージ ID 固定・`--pull never`）、道具利用のイベントが 1 つでもあれば失敗。回数予算 | **既定で使えない（ADR-022 は 2026-12-03 に差し戻し。AL-119 で既定の拒否を実装、再レビュー待ち）**: 了承の設定が無ければ起動時に拒否、了承があっても隔離が未検証なら下書き・送信を拒否し監査に残す（TB11）。使えるようにするには ADR-022 の再提案が要る。隔離が未解決の理由: Codex の外向き通信は無制限で認証ファイルを持ち出されうる（G4-F8、high）、Claude Code の道具の無効化は実 CLI で未確認、管理者設定のフックは動く。部品の台帳が ADR-022 を例外の根拠に挙げている件は **AL-126** |
| TH30 | AI 深掘り監査（コード地図・切り出し・仮説）でのコード漏えい・解析器への攻撃・偽の仮説（I/T/E） | A1,A5,A9 | 解析器は固定 Semgrep イメージ（digest 固定）で `python3 -I -B` の固定 argv、静的コンテナの隔離、対象は `ast` で解析するだけで import しない。出力は `parse_codemap` で全項目検証（本文を運ぶ余地のあるキーは拒否）。本文の読み出しは `O_NOFOLLOW`・通常ファイル・1 MB 以下・**秘密除去関数が必須引数**。AI への入力は固定プロンプト・`UNTRUSTED_DATA`・ツール定義なし、出力は厳密検証して不正項目を捨てる。AI の repro_test は実行しない（モジュールはプロセス起動・動的評価を使わないことを静的試験で確認）。仮説は未検証の SARIF（精度 low、自由文・repro_test を含めない）として外部取り込みに入るだけ。運用者の承認（送信先・最大切り出し数・予算）が無ければ開始しない | 部品のみ: 製品の API・CLI に経路が無く、評価用の `scripts/ai_audit_bench.py` だけ（`--acknowledge-evaluation-only` と、表示した承認のダイジェストを渡す `--approve-digest` が必要（AL-119。以前は `--yes`）、対象は固定のベンチマーク集合。AL-063）。プロジェクト登録・所有確認・ポリシー・`ai_enabled` の判定を通らない（§8.1 G10）。ADR-023 は未実装・差し戻し |
| TH31 | 固定テスト・再現テストの実行で対象コードが動く／結果を偽装する（E/T）（v2.1 改訂） | A1,A9 | 既定無効（TH17②）。使い捨てコンテナ（network none・read-only・非 root・資源上限・時間上限）、`python -I -B` で標準ライブラリを先に読む（AL-057）、固定の実行スクリプトが合言葉付きの結果を出したときだけ有効、件数・スキップを比較。再現テストは人がコミットした `security_tests/` のみで、差分の禁止パス。元で失敗し候補で合格のときだけ判定材料。ただし対象が元の検査に無い指摘で、プロセス内の再現テストだけが根拠なら unknown（`repro_only_in_process`、AL-072）。差分の禁止語に内省の語を追加（AL-072）。差分は自前の厳密適用器で作業コピーに当て、対象リポジトリに書かない。承認時の patch_digest と照合 | 実装済（AL-038/045/057/072）。残余: テストは対象と同じプロセスで動くため、実行スクリプトに合わせた偽装（スタックから合言葉を読む等）は原理的に防げない（ADR-026）。ホスト判定の再現テスト（AL-073、P1・REVIEW）は設定 `accept_host_judged_repro`（既定は無効）で明示したときだけ使う。無効なら実行せず監査に denied、外部の指摘は unknown（AL-122、G6-F5。2026-12-03 統合、再レビュー待ち） |
| TH32 | 画面操作で未信頼データ（AI の差分・SARIF の要約）が実行される・誤承認される（T/S） | A2,A4 | 差分は React のテキストとして描画し `dangerouslySetInnerHTML` を使わない（`DiffView.tsx`）。CSP `default-src 'self'`、`frame-ancestors 'none'`。変更操作は CSRF ヘッダー付きの既存 API だけ。送信・承認は確認チェック後のみ有効で、サーバー側でダイジェストを照合。公開・マージのボタンを出さない | 実装済（AL-046/047、Playwright の煙試験は代役で実施）。残余: CSP は `script-src 'unsafe-inline'`、読者表示は権限ではない、実コンテナ・実モデルでの画面操作は未確認 |
| TH33 | 境界の受け入れ設定の結合により、静的検査だけを望む利用者も対象コードの実行を受け入れざるを得ない（E、運用上の誤誘導） | A1 | 受け入れ設定を `accept_static_container_boundary`（静的境界・静的検査）と `accept_target_test_execution`（対象のテスト実行。境界 VERIFIED も必要）に分割、どちらも既定 false。旧キーは 1 リリースの間だけ静的設定の別名（警告・監査）、矛盾は起動拒否（AL-075、ADR-028） | 実装済（2026-12-02）。旧キーの起動拒否は次の版（未実装） |
| TH34（v2.1 新） | コードのグラフ（ADR-031）を通した本文の持ち出し・問い合わせの注入・「経路なし」の誤った安心（I/T/E） | A5,A9 | グラフは解析器（TH30 と同じ固定イメージ・隔離）が出し、本文を含まない（位置・識別子・番号・固定の語）。`parse_codemap` で全件検証し、1 項目でも不正なら全体拒否。問い合わせは固定の 6 関数だけで、問い合わせ言語・SQL・シェル・`eval`・動的 import・`getattr` を使わない（`codemap/graph.py`）。引数は型・値域・存在を検証。結果は件数と 8 KiB の上限、修飾名は `redact_text` を通す。欠けに触れた探索は「経路なし」ではなく `unknown`。グラフは永続化しない | 部品のみ: 製品の API・画面に未結線（ADR-031 U3。評価用の `scripts/abc_packets.py`・`abc_query_answer.py`・`al091_confirm.py` だけ）。試験: `tests/security/test_codegraph_untrusted.py`（safety、`test_query_module_has_no_execution_paths_static` を含む）、`tests/unit/test_codegraph.py`（一部 safety）。要約の印（`auth_check`・`input_validation`）は手掛かりで、安全の証明ではない |
| TH35（v2.1 新） | AI の指摘の裏付け（ADR-032）で、AI の選択が登録外の入口・任意のペイロード・宛先を指す、または検査不能・反証を合格や誤検出として扱う（E/T） | A7,A9 | AI が出すのは `{"hypothesis","probe","entry"}` の id の組だけで、自由文・URL・パス・ペイロード・ヘッダー・方法・ポートの欄が無い（`active_confirm.validate_selection`）。送る集合は AI を使わず決定的に作り（`build_plan`、1 仮説 10 件まで）、AI の選択は順序だけを決める。送信は既存の `run_active_campaign`（送信の上限 200・束 10 件、送信ごとの境界測定。ADR-024 の追記のまま）。分類は confirmed / refuted / unknown で、refuted は安全の証明ではなく仮説・重大度・修正の判定を変えない。判定の規則は v2 だけ（AL-093・AL-095）。モジュールはプロセス起動・ネットワーク・動的評価・モデル呼び出しを使わない | 部品のみ: 製品の API・CLI・画面に未結線（ADR-032 §8。評価用 `scripts/al091_confirm.py` が合成フィクスチャにだけ使う）。試験: `tests/unit/test_active_confirm_safety.py`（safety。`test_ai_strings_never_reach_a_request`・`test_module_has_no_execution_or_network_primitives`・`test_not_reachable_from_product_routes_or_cli`）、`test_active_confirm.py`。送信は TH21・TH23 と同じ前提（登録・所有確認・ポリシーは `make_ctx` に頼る）。評価用スクリプトは固定のローカルラボの登録とリースを要する（AL-122、G3-F16） |
| TH36（v2.1 新） | 深い分析モード（ADR-033。対象のコードを全部 AI に読ませる）で、最小範囲の原則を超えて本文が送られる・費用が膨らむ・「仮説 0 件」を安全と読まれる（I/D/T） | A5,A6,A9 | ADR-033 の条件: 既定は無効、対象・実行ごとの人の承認を送る本文のダイジェストに結び付ける、費用の見積もりを承認の前に示す、上限が未設定なら承認できない、遠隔の提供元は提供元ごとの許可（結線までローカルだけ）、通常と同じマスクと仮名化、出力は未検証の仮説、仮説 0 件・未査読の分担を合格にしない | **未実装・未結線**（条件の決定だけ）。`deep_analysis.*` の設定・承認・見積もりの画面はコードに無い。開発時の評価（AL-097）は `scripts/abc_packets.py --experiment al097`（固定のベンチマーク集合、本文は `redact_text` を通す。`tests/unit/test_al097_packets.py::test_secrets_are_redacted_in_d`）だけで、製品の承認経路を使わない。結線は P0 がすべて DONE の後に別の Issue と ADR-033 の追記で決める（ADR-034 条件 8） |

### 3.1 追加機能ごとの対応（境界・脅威・実装・試験）
`safety` は safety マーカー付き。2026-12-03 時点で、下の能動検査・AI 監査の試験はモジュール単位で safety を付けている（§8.1 G9）。
実 Docker の試験も AL-115 で safety にした（例外は `tests/unit/test_docker_safety_marks.py` の `EXEMPT` の 4 ファイル）。

| 機能（Issue / ADR） | 境界 | 脅威 | 主な実装 | 主な試験 |
|---|---|---|---|---|
| コンテナ隔離の能動検査（AL-034〜036・056・058・068・069 / ADR-024, ADR-012） | TB3, TB8 | TH06, TH17, TH20〜TH22 | `boundary_check.check_dynamic_container_boundary`・`docker_app_lab`・`AppLab`・`_validate_app_launch`、`active_lab`、`active_netns.run_active_tester_in_netns`、`aegis_adapters.active_tester`、`active_plan.ids_to_specs`、`safety.REQUIRED_BOUNDARY`、`isolation.REQUIRED_PROBES` | `test_safety_policy.py`、`test_isolation.py`、`test_boundary_check.py`、`test_boundary_probe_cmds.py`、`test_app_lab.py`・`test_app_lab_paths.py`、`test_active_lab_binding.py`、`test_active_plan.py`、`integration/test_boundary_docker.py`・`test_app_lab_docker.py`・`test_active_tester_vulnlab.py`（すべて safety） |
| 無人キャンペーン・自動停止（AL-037・058・069） | TB8 | TH23, TH06 | `aegis_core.campaign.campaign_step`、`active_campaign.run_active_campaign`、`active_lab.checked_run`、`active_lease`、`active_worker.run_unattended_active_audit`、`active_sarif` | `test_campaign.py`、`test_active_stop_granularity.py`、`test_active_campaign_stops.py`、`test_active_lease.py`、`test_unattended_setting.py`、`integration/test_active_campaign.py`・`test_active_worker_e2e.py`・`test_netns_send_gate.py`（safety） |
| 能動検査での修正の再検証（AL-037・056） | TB8 | TH24 | `verification.verify_active_fix`、`active_reverify.reverify_active_fix` | `test_verify_active_fix.py`、`integration/test_active_reverify.py`・`test_active_reachability.py`（safety） |
| SARIF 取り込み（AL-044・065・075 / ADR-020 §2, ADR-028） | TB1, TB9 | TH25, TH26, TH11 | `routes/imports.py`（`_limited_body`・判定、操作 `import_findings`）、`imports.py`（`json_depth_exceeds`・`tree_paths`・`record_import`）、`aegis_adapters.sarif.parse_sarif` | `test_sarif_parser.py`、`test_sarif_source_reserve.py`、`integration/test_sarif_import_api.py`・`test_sarif_source_reserve_api.py`・`test_split_acceptance_api.py`（`test_import_does_not_depend_on_boundary` 等）（safety） |
| 依存導入（AL-042 / ADR-014） | TB10, TB3 | TH27, TH17 | `test_deps.parse_requirements`・`UvInstaller`・`inspect_dependencies`、`test_runner.select_test_runner`・`PreparedDependencyRunner` | `test_test_deps.py`、`integration/test_verify_worker_deps.py`（safety）、`test_test_deps_container.py`（Docker・PyPI 依存。safety の例外） |
| 外部モデル（AL-043 / ADR-015） | TB5 | TH28, TH07, TH12 | `aegis_adapters.model_remote`（`ModelConfig`・`post_json`・`parse_proposal_text`）、`model_openai`、`model_anthropic`、`repairs.send_to_model` | `test_model_providers.py`、`integration/test_model_providers_api.py`（safety） |
| エージェント CLI（AL-050 / ADR-022、差し戻し） | TB11 | TH29, TH12 | `aegis_adapters.model_agent_cli`（`validate_cli_config`・`ensure_outside_roots`・`scrubbed_env`・`claude_argv`・`codex_container_argv`・`parse_claude_envelope`・`parse_codex_events`）、`repairs.ai_calls_used` | `test_model_agent_cli.py`、`integration/test_agent_cli_api.py`・`test_codex_container_docker.py`（safety） |
| AI 深掘り監査（AL-048〜051・063 / ADR-021, ADR-023） | TB3, TB4, TB5 | TH30, TH11, TH26 | `codemap/runner.py`・`analyzer.py`・`model.parse_codemap`・`spans.read_slice_text`、`audit_review`（`AuditApproval`・`AuditRun`・`parse_hypotheses`）、`audit_sarif`、`codemap_diff` | `security/test_codemap_untrusted.py`、`test_audit_review.py`、`test_audit_sarif.py`（safety） |
| コードのグラフと決まった問い合わせ（AL-088 / ADR-031） | TB4 | TH34, TH30 | `codemap/analyzer.py`（グラフの抽出）、`codemap/model.parse_codemap`、`codemap/graph.py`（`CodeGraph`・`QuerySession`） | `security/test_codegraph_untrusted.py`（safety）、`test_codegraph.py`（一部 safety） |
| AI の指摘の能動検査による裏付け（AL-091・093・095・100 / ADR-032） | TB12, TB8 | TH35, TH21, TH23 | `active_confirm`（`validate_selection`・`build_plan`・`execute_plan`・`classify_by_branch`）、`active_ranges`、`active_plan.ids_to_specs` | `test_active_confirm_safety.py`、`test_active_confirm.py`、`test_al093_confirm_rules.py`、`test_al095_retire_v1.py`（safety） |
| 深い分析モード（ADR-033、評価は AL-097） | TB5 | TH36 | 製品の実装なし。評価用 `scripts/abc_packets.py` | `test_abc_packets.py`（一部 safety）、`test_al097_packets.py`（評価用。safety なし） |
| 隔離適用・再検証・再現テスト（AL-038・045・057・072・073・120 / ADR-013, ADR-020 §3, ADR-026） | TB3 | TH09, TH15, TH17, TH31 | `verify_worker.run_repair_verification`、`aegis_core.applier`、`test_runner`（`_WRAPPER_TEMPLATE`・`parse_wrapper_result`・`repro_outcome`）、`repairs.require_patch_approval` | `test_applier.py`、`test_repro_runner.py`、`test_repro_verification.py`、`test_repro_only_in_process.py`、`test_patching_introspection.py`、`integration/test_verify_worker.py`・`test_verify_worker_repro.py`・`test_approval_invalidation.py`、`security/test_repro_docker.py`（safety） |
| 画面操作（AL-047） | TB1, TB7 | TH32, TH13 | `apps/web/components/DiffView.tsx`・`RepairSteps.tsx`、`apps/web/next.config.ts` | `apps/web/e2e/actions.mjs`（代役の API `scripts/ui_smoke_api.py` を使う煙試験。CI の safety 試験ではない） |

## 4. 判定ルール（`evaluate`）
既定拒否。以下を **全て** 満たすときだけ許可し、満たさない理由は全て列挙して監査に残す。
1. 既知の操作である（`Operation` 列挙。任意コマンド・任意 URL に相当する操作は定義しない）
2. 判定時刻が UTC（満たさない場合は他を判定せず拒否）
3. 対象が登録済みかつ所有確認済み
4. ポリシーが存在し、有効、期限（UTC）付きで未到来
5. 操作がポリシーで許可され、要求プロファイルが許可プロファイルと一致
6. 必要な隔離境界のいずれかが `VERIFIED`（`unverified/failed/unknown`・未登録は全て拒否）（v2.1 改訂）
   - 静的検査・再検証: `static_container`
   - 動的・能動検査: `dynamic_vm` **または** `dynamic_container`（ADR-024）。VM は方式未提供のため VERIFIED にならない。
     コンテナラボは §2.1 の 7 プローブ全成功で VERIFIED。現在の API は `dynamic_container` の状態を渡さないため、API 経由では常に拒否
   - SARIF の取り込み（`import_findings`）: 境界を要求しない（`REQUIRED_BOUNDARY` に載せない。対象コードを実行しないため。ADR-028）。
     登録・所有確認・ポリシーの明示の許可は要る。既存のポリシーには自動で足さない（`test_split_acceptance_api.py::test_old_policy_denies_import_until_new_version_allows`）
7. AI 修正要求: AI 有効、予算が既知かつ正（エージェント CLI はさらに回数予算、`repairs` 側で判定）
8. AI 修正要求・適用・検証・公開: 人間の承認あり。無人キャンペーン（`START_DYNAMIC_SCAN`）は人間承認を要求しない（ADR-012）が、§5 の常時強制の停止条件を外せない

## 5. 停止条件（`stop_reasons` / `campaign_step`）
停止後の状態は合格にしない（canceled / failed / blocked）。判定関数 `safety.stop_reasons` は次を理由として返す。
- キャンセル要求、実行時間の上限、ログの上限（NFR04 初期値: 30 分・50 MiB）
- ポリシー失効・取消・期限到達、隔離境界の喪失、時刻不整合
- AI 費用が残予算に到達

**どこで効くか（v2.1 改訂、2026-12-03 にコードで確認）**:
- 無人キャンペーン・連続検査（ライブラリ、未配線）: `campaign.campaign_step` が反復の前ごとに、無人設定が無効（`UNATTENDED_DISABLED`）・反復上限（`ITERATION_LIMIT`）・
  送信回数上限（`REQUEST_LIMIT`）・リース（`CAMPAIGN_LEASE_HELD`）を加えて評価する。送信上限・停止要求・時間・ポリシー失効・リースは**各送信の直前**にも確かめる。
  境界は送信ごとに測り直し、喪失の後は 1 本も送らない（ADR-024 の AL-122 の追記。AL-069 の「高々 1 束」を改めた）。
  試験: `test_campaign.py::test_stops_when_boundary_lost`・`test_all_stop_reasons_listed_together`、`test_active_stop_granularity.py`、
  `integration/test_active_campaign.py::test_campaign_stops_immediately_when_boundary_lost_midway`、`test_netns_send_gate.py`
- AI 監査: 承認した最大切り出し数・予算に達したら以降を `skipped_max_slices` / `skipped_budget`（`audit_review.AuditRun.run`）
- **静的検査・修正の再検証のワーカー（製品の経路）**（AL-117、2026-12-03 統合、再レビュー待ち）: 検査器の前ごとと最後の検査器の後に `stop_reasons` で
  実行時間の上限（`max_runtime_sec`。run の版と最新の版の短い方）・ポリシーの失効や取消・境界・登録を再評価し、該当すれば次の検査器を動かさずに止める
  （結果は取り込まず failed、`scan_worker.py:361`。再検証は `verify_worker.py:395`、判定を記録しない `:577`）。各コンテナの時間切れは固定の上限と run の残り時間の
  短い方。検査器の前ごとに状態を読み直し、取消なら止める。監視スレッドが取消・孤児化を見つけたら、動いているコンテナを止める（G2-F7）。
  **残余**: 修正の再検証は API の要求の中で 1 トランザクションで動くため、途中の取消・ポリシーの取消を観測できない（失効と時間の上限は効く）。
  再検証には取消の API が無い（AL-117 の既知の制限）。

異常時の運用（02-design §10）: 新規ジョブ停止 → 実行中停止 → 環境破棄 → 資格情報の失効確認 → 原因調査 → 人間承認後に再開。

## 6. 権限表（`permissions.py`）と実態の台帳（`components.py`）（v2.1 改訂）
`permissions.py` の表は**宣言で、実行時に強制しない**（`ENFORCED_AT_RUNTIME = False`、ADR-027）。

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

**実態**: 実際に動く部品は台帳 `aegis_core/components.py`（22 件）に登録し、表と食い違う部品は根拠の ADR つきの例外として持つ。
すべての subprocess の呼び出し箇所・`docker run` の引数を台帳と照合する試験がある（`tests/unit/test_components.py`）。
表と食い違う主なもの: 依存導入器（ホスト上で PyPI へ通信）、Codex のコンテナ（ブリッジ、外向き通信は無制限。AL-119 で既定では使えない）、Claude Code（ホスト上で CLI 自身が通信。同じく既定では使えない）、
Trivy の DB の取得（ブリッジ、キャッシュへの書き込み）、能動検査ラボの対象・検査器（対象の netns）。

| 実行主体（実装） | 実際に持つもの | 持たないもの（実装で確認した範囲） |
|---|---|---|
| 能動検査ラボの対象コンテナ（`docker_app_lab`） | 利用者提供イメージ（ダイジェスト固定）のコード実行、スナップショット配下の読み取り専用マウント、ループバック | ネットワーク（`none`）、root、capability |
| 固定検査器（`run_active_tester_in_netns`） | 対象 netns のループバックへの HTTP（固定ペイロード、送信ごとにホストの許可が要る） | 外部・ホスト・メタデータ（プローブで確認）、root |
| 依存導入器（`UvInstaller`、**ホスト上**） | PyPI への外向き通信（運用者のプロキシ経由）、作業ディレクトリへの書き込み | 利用者・対象の uv/pip 設定、`UV_*`/`PIP_*` の取得先指定、秘密の環境変数 |
| Claude Code CLI（`ClaudeCodeCliModel`、**ホスト上**） | 利用者のログイン情報（`HOME`）、提供元への通信（CLI 自身） | 組み込みの道具（引数で無効化、CLI 依存）、AEGIS の API キー、対象リポジトリ（作業ディレクトリは空） |
| Codex CLI（`CodexCliModel`、コンテナ） | 外向き通信（ブリッジ、無制限）、読み取り専用の認証ファイル | 対象リポジトリ・AEGIS データ・利用者のホーム、root、capability |
| コード地図の解析器（`codemap/runner.py`） | スナップショットの読み取り | ネットワーク、書き込み、root（静的コンテナの隔離） |
| Trivy の DB の取得（`trivy.fetch_db`、管理工程） | ブリッジの網、キャッシュへの書き込み | 検査対象（マウントしない）。強化設定（非 root・cap-drop 等）は付いていない（G3-F13、low。既知の制限として記録、Issue は起票しない） |

## 7. 既知の制限・未決事項
- 本書の判定は純粋関数。永続化されたポリシー・承認・静的境界の状態は API・ワーカーから渡される（AL-004〜009 で実装済み）。
  動的境界（`dynamic_container`）の状態を API に渡す配線は無い（§2.1）。
- 静的境界は API とワーカーの起動時に 1 回実測する（`measure_static_boundary`。`accept_static_container_boundary` が無ければ測らない）。動的境界の測り方は §2.1。
  プローブは代表的な到達経路のみを確認し、全経路の網羅は保証しない（AL-009）。`ephemeral_cleanup` は AL-122 から実測する。
  非 root のプローブの NoNewPrivs・CapEff と、静的境界の測り直しの時機は **AL-124**。
- 監査ログの DB 管理者による改変耐性は保証しない。
- TH17（カーネル経由の脱出）は残余リスク。能動検査の分は ADR-024 で利用者が受容した。テスト実行の分は ADR-013 を AI レビュー（ADR-034）で修正つき採用、
  依存導入の分は ADR-014（提案）、Codex の分は ADR-022（差し戻し）。
- 安全関連の変更の独立レビュー: AL-030（〜2026-11-30）、AL-054（AL-034〜051）、AL-076（AL-052〜075）、AL-082（AL-077・079〜081）、AL-094（AL-083〜093）、
  AI レビュー（ADR-034、P0 34 件、2026-12-03）。AI レビューの修正（AL-114〜123）は統合済みで、別の新しい文脈のエージェントによる再レビュー（ADR-034 条件 4。AI レビューで、人間のレビューではない）を 2026-12-03 に行った。low・info の扱いの一覧は [P0 の low・info の扱い](../review/P0-low-dispositions-2026-12-03.md)（AL-118 の分を除く）。
- AI レビューの修正が残した残余リスク（各 Issue の既知の制限から）:
  - AL-122: 対照の値の形（12 桁の数字）は公開で、数字の列だけを処理し他の入力をすべて 200 のエラー本文・400 で返す修正後は、能動の再検証で PASS になりうる（TH24、ADR-020 の追記）。能動の再検証の PASS は固定のペイロードが固定の判定で成立しなくなったことだけを示し、固定のペイロードだけを防ぐ部分的な修正・SQL のエラーを捕まえて対照と本文まで同じ通常の 200 に置き換える修正後は PASS になりうる（再々レビュー L1・M1 の残り。200 のエラー本文・空の本文で隠す形は 3 回目の再レビュー N-A で unknown にした）。reflected-xss・path-traversal・open-redirect で、回数の制限が 200・400 を返す修正後も PASS になりうる（3 回目の再レビュー N-C）。xxe の正しい修正は unknown（安全側）。測定と送信の間の短い隙間の境界の喪失は検知できない。 4 回目の再レビュー: ssrf は再生の最後に 2 秒まで被弾を見直す（R4-1。それより後の取得は検知しない）。回数の制限・キャッシュが正常のページをそのまま返す修正後と、ssrf の回数の制限（200）は PASS になりうる（R4-2）。xxe は誤った修正の一部が PASS・正しい修正は unknown（R4-3、ADR-020 の ADR 案）。
  - AL-117: 作業ディレクトリをマウントしないコンテナ（境界プローブ・Codex・ラボの対象）は起動時の清掃の対象外で、ワーカーが SIGKILL で止まると残りうる（TH16）。
    起動時に docker を使えないと作業ディレクトリを先に消すので、そのディレクトリをマウントしていたコンテナは後の起動でも見つからない（R2-N1、low。TH16）。
    修正の再検証は 1 トランザクションで動き、途中の取消を観測できない（§5）。
  - AL-118: マスクは規則による推定で、網羅しない（TH11）。ASCII と似た文字の表以外の名前（`パスワード:` 等）、一部の引用・エスケープの入れ子、名前の無い値（`redis-cli -a`・`ldapsearch -w`・位置で渡す引数）、名前と値が離れた書き方（YAML の `? key`・SQL の列と `VALUES`）、符号化した名前（`pass\u0077ord`・`&quot;`）、コードの参照と同じ形の値（`Spring.Time.Now`）は漏れる（再々レビューの 147 形式で 21 形式）。マスクは先頭 20,000 文字まで。差分の承認（`diff_contains_secret`）は全体を見て、1,000,000 文字を超えれば秘密ありとして拒否し、名前と値（リテラル）が同じ行にあれば値を問わず拒否する（147 形式で通すのは名前の無い値・URL の中・参照の形の 10 形式。名前と値が同じ行の普通のコードは誤って拒否する）。ログの接頭辞の後の行頭の規則は `…:` の並びの接頭辞だけ。ログの長さの上限は文字列の引数ごと（8 KB）で、文字列でない引数・traceback は切り詰めない。
  - AL-119: 承認だけの別の API は無い（TH28）。
- low の指摘で Issue を起票しないもの（ADR-034 条件 4。理由つきの既知の制限）: G3-F9（ホストの網から送る関数、TH21）、G3-F13（Trivy の DB の取得の強化設定、TH19）。
- 本書（v2.1）は人間のレビューを受けていない。ADR-034 は P0 の人間レビューを AI のレビューで代替する条件を定めたもので、本書の記述が正しいかは
  同じ条件の再レビューで確かめる。本番や第三者の資産に使う前には、人間が少なくとも安全境界を抜き取りで確かめることを推奨する（ADR-034 の残るリスク）。

## 8. 未解決・要判断（v2 で追加。AL-053 時点の記録）
AL-053 の作業中に、コードと ADR・安全上の主張の食い違い、または対策の穴として見つけたもの。**下の表は AL-053 時点（2026-12-01）の記述のまま残す**（履歴）。
現在の状態は §8.1、AI レビューで見つかった残りは §8.2。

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

### 8.1 対応状況（2026-12-03 時点、AL-123 で更新。基点 `8bf62f8`）
「対応済」はライブラリ・製品コードの変更が main に統合済みであることだけを意味する。各行の根拠は該当 Issue の記録。
能動検査は引き続き API・CLI に配線されていない（G1・G2・G4・G11・G12 の「到達性」は「ライブラリのみ」のまま）。

| ID | 対応状況 | 対応（Issue・PR） | 残り（未解決・要判断） |
|---|---|---|---|
| G1 | 対応済（ライブラリ）・一部残り | AL-058（PR #11、AL-054 M-1）: 連続検査・無人実行・再検証は宛先 URL・境界のコールバック・検査器を受け取らず、境界を測ったラボ（`ActiveLab`、製品の実装は `docker_app_lab` が渡す `AppLab`）を 1 つ受け取る。境界の測定と送信は同じ対象の netns から行い、宛先はその対象のループバックの固定ポート。同じプロセス（ホストの網）から送る既定の検査器は製品コードから除いた（代役は tests/ だけ）。ADR-024 に追記。AL-122: 測った境界をライブラリが強制する（G3-F1） | `ActiveLab` は Protocol で、呼び出し側が自前の実装を書けば渡せる（AL-058 の既知の制限）。API に配線するときは `AppLab` に限定する。登録・所有確認・ポリシーは `make_ctx` に頼る（§2.1） |
| G2 | 対応済（ライブラリ）・一部残り | AL-056（PR #7、AL-054 H-1）: 送信ごとの到達の有無を記録し、修正前・修正後のどちらかに届かない送信がある・1 本も送っていない再検証は PASS にしない（`baseline_unreachable`・`candidate_unreachable`・`no_probes_replayed`、いずれも unknown）。マニフェストのダイジェストは各側で実際に再生したプローブから計算。`docker_app_lab` は応答しない対象を渡さない（`AppLabNotReadyError`） | AL-122 で、修正後がすべて 5xx・404 を返す・対象の入口が消えた場合は unknown にした（G7-F2、再レビュー待ち）。R5 の N1（全要求に空の 200・受け皿の 200・値 `1` だけ受け付け）も修正（再々レビュー待ち）。残余: 数字の列だけを処理し他をすべて 200 のエラー本文・400 で返す修正後は PASS になりうる（TH24）。応答本文の読み取り中の `http.client.HTTPException` は例外で終わる（PASS にはならない） |
| G3 | 対応済 | AL-052（PR #5）: 検査用イメージをダイジェスト固定。AL-068（PR #20）: 利用者の対象イメージはダイジェスト参照のみ・`--pull never`・起動前に存在確認、マウント元はスナップショット配下に限定。AL-074（PR #27）: すべての `docker run` に `--pull never` | `snapshot_root` は呼び出し側を信頼（配線時に作業領域配下の実行ごとの書き出し先を渡す）。検査とマウントの間のシンボリックリンク差し替えの競合は防げない（AL-068 の既知の制限） |
| G4 | 一部対応 | AL-058（PR #11、AL-054 L-1）: 「到達不可」の根拠に名前解決の失敗を使わない。netns のインターフェースが `lo` だけで経路が無いこと（`netns_loopback_only`、静的コンテナ・コンテナラボの境界とも必須）と、ホスト（Docker ブリッジのゲートウェイ）・メタデータ・192.0.2.1 へ IP で接続して経路が無いことで測る。動的境界（コンテナラボ）は送信ごとに測り直す（AL-122。以前は束の前ごと）。`ephemeral_cleanup` を実測する（AL-122） | 静的境界は起動時（API・CLI のワーカー）に 1 回測るだけで、実行の途中には測らない。再測定の時機を決めることを ADR-009 の修正つき採用の条件にした（未決、**AL-124**）。IPv6 の経路の分岐は実 Docker で未確認（AL-058 の既知の制限） |
| G5 | 対応済（一部残り） | AL-065（PR #18）: 内部の取り込み元名（`active-test`・`ai-audit`・`aegis`）を外部取り込みで拒否、外部の指摘の確度は medium まで。AL-075（PR #26）: 取り込みは独立した操作 `import_findings` | 能動検査の SARIF が URL のパスをファイル位置に使い、取り込みで捨てられる件は未修正 |
| G6 | 対応済（宣言と台帳） | AL-074（PR #27、ADR-027 採用）: `permissions.py` は宣言であり実行時に強制しないと明記（`ENFORCED_AT_RUNTIME = False`）。実際に動く部品の台帳 `aegis_core/components.py`（22 件）を作り、表と異なるものは根拠 ADR つきの例外として登録。全 subprocess 呼び出し箇所・起動引数を台帳と照合するテスト | 表からの実行時の強制、Codex の中継、依存導入器のコンテナ化、API と worker のプロセス分離は後続（未起票） |
| G7 | 対応済 | AL-075（PR #26、ADR-028 採用）: 受け入れ設定を静的境界とテスト実行に分割（TH33）、SARIF 取り込みを `import_findings` に（境界不要、登録・所有確認・明示的な許可は必要）。既存のポリシーは書き換えず、取り込みは新しいポリシー版で許可するまで拒否 | 旧キーの起動拒否は次のリリース（未実装）。設定とポリシーを編集する画面は無い |
| G8 | 対応済（コード・利用者に見える文・ADR-007/009）・一部残り | AL-067（PR #17）: コード内のコメント・docstring を ADR-024 と現行コードに合わせた。AL-078（PR #30）: レポート・まとめ・`passive_http.py` の notes・`check_dynamic_vm_boundary` の detail・`scanners.lock.json` の ZAP の notes を現状に合わせた（挙動は不変）。AL-123: ADR-007 の決定 5・ADR-009 の決定 4 を ADR-024 に合わせた（修正つき採用の追記） | ADR-012「既知の制約」、要件・設計・試験仕様（`01-requirements.md` FR19・NFR01、`02-design.md`、`03-testing.md` T28）、旧証跡の「VM」の記述は未更新 |
| G9 | 対応済 | AL-056・AL-058・AL-067・以降の Issue で、安全上の約束を守る試験に safety を付与。AL-115: 固定イメージで動く実 Docker 試験は safety を付け、CI が固定イメージをダイジェストで事前に取得して実行する（SKIP は関門で失敗）。モジュール単位の SKIP も関門で失敗にする | 例外は外部到達またはローカル作成のイメージが要る 4 ファイル（Trivy DB・PyPI・Bandit・Opengrep、[AL-115 の証跡](../evidence/AL-115-ci-safety-gate.md)）。GitHub Actions 上での実行結果は未確認 |
| G10 | 一部対応 | AL-063（PR #14）: `scripts/ai_audit_bench.py` を評価専用と明記し、モデル呼び出しには `--acknowledge-evaluation-only` を必須にした。対象は固定のベンチマーク集合だけ。承認を実際に送る本文のダイジェストに結び付け、送信本文のパス・slice_id を仮名にした | 製品の API・画面から AI 監査を使う経路は未設計（登録・所有確認・ポリシー・`ai_enabled`・人の承認の設計が要る）。深い分析モード（TH36）も同じ前提 |
| G11 | 対応済（ライブラリ） | AL-058（PR #11）: 送信上限を超えない束、対象ごとの排他リース（ファイルロック）。AL-069（PR #23）: 送信上限・停止要求・時間・ポリシー失効・リースは送信ごとに判定。AL-122（PR #62）: 境界も送信ごとに測り、喪失後の送信は 0 本 | リースはローカルの FS 前提。配線時のリースの置き場所は未決 |
| G12 | 対応済（ライブラリ） | AL-056（PR #7）: 検査器は送信ごとの到達の有無を返し、連続検査の結果に `sends_unreached`・`unreached_specs`・`all_sends_reached` を残す。再検証は届かない送信があれば unknown（G2） | 連続検査は届かなかった送信を記録するだけで、停止条件・SARIF・画面には反映しない。扱いは後続で決める（AL-056 の既知の制限） |
| G13 | 対応済（一部残り） | AL-066（PR #22）: 製品が起動するコンテナは推測できない名前で起動し、時間切れ・例外ならコンテナを止めて消し、残っていないことを確かめる（`containers.run_container`・`stop_container`、`tests/unit/test_container_timeout_kill.py`、実 Docker `tests/integration/test_container_timeout_kill_docker.py`） | AL-117（PR #63）で、Codex は中断でも止め、起動時に持ち主のいない作業ディレクトリをマウントしているコンテナを清掃する。残余: 作業ディレクトリをマウントしないコンテナは起動時の清掃の対象外（TH16） |

### 8.2 AI レビュー（2026-12-03、ADR-034）で見つかった残り（脅威モデルに関わるもの）
指摘の詳細は [P0 の AI レビュー](../review/P0-ai-review-2026-12-03.md)（AL-101）。2026-12-03 に AL-114〜122 はすべて統合された。「統合済み」は再レビュー（ADR-034 条件 4）の前で、DONE ではない。

| 指摘 | 深刻度 | 内容（要旨） | 関わる TH | 修正 | 状態（2026-12-03） |
|---|---|---|---|---|---|
| G2-F1・F2 | high・medium | Git の間接参照で許可ルートの外を読ませられる。`allowed_roots` を登録時だけ確かめる | TH01 | AL-114 | 統合済み（再レビュー待ち） |
| G1-F1 ほか | high | Docker の安全試験が CI で SKIP のまま「no skips」と表示された | TH15 | AL-115 | 統合済み（再レビュー待ち） |
| G1-F4・F5 ほか | medium | 拒否の監査の試験が無い。`INSERT OR REPLACE` でトリガーを回避できる | TH13, TH14 | AL-116 | 統合済み（再レビュー待ち） |
| G2-F4〜F9、G3（AL-066） | medium | 再起動時の終端化・清掃の不足、実行中の停止条件・実行時間の上限が効かない、Codex のコンテナが例外で残る | TH03, TH16, §5 | AL-117 | 統合済み（PR #63、再レビュー待ち）。残余は §7 |
| G4-F1〜F6 | high・medium | よくある秘密の形式・パス・差分の成果物・ログの経路のマスクの抜け | TH11 | AL-118 | 統合済み（PR #61）。再レビュー R3-N1〜N5（漏れる 36 形式・二次の正規表現・切り詰め・Trivy の要約・未捕捉の例外）を修正。再々レビュー N1〜N8（差分の判定をすり抜ける 53 形式・2 乗の規則・ログの接頭辞・`handleError`・`warnings`・切れ目・例外の形・Unicode の区切り・`redact_path`）を修正（ブランチ `claude/al-118-rereview-fixes`。修正の独立した再レビュー待ち。DONE ではない） |
| G4-F8〜F16 | high・medium | Codex の外向き通信が無制限、送信の承認を再利用できる、単価 0 で予算が減らない、宛先の URL 全体に結び付かない | TH12, TH28, TH29 | AL-119 | 統合済み（PR #59、再レビュー待ち）。エージェント CLI は既定で使えない |
| G5-F1〜F3 | medium | 禁止パスの不足、ポリシーの変更で承認が失効しない、単独の CR がエンコーディング宣言を隠す | TH09, TH10 | AL-120 | 統合済み。再レビュー R4-N1 を許可の一覧で修正（再々レビュー PASS、PR #67 で統合） |
| G6-F1〜F3 ほか | medium | 設定ファイル名のファイル・Gitleaks の空の出力・ロックファイルの無い依存が欠けとして記録されない | TH15 | AL-121 | 統合済み。再レビュー R4-N2（固定されていない依存・dev の依存を欠けにする）・R4-N5・R4-N6 を修正。再々レビュー（2026-12-03）の N1〜N9 に対応（conda の environment.yml を `sbom_only`、pip と行がずれる requirements.txt・pom.xml・go.mod のローカルの replace を `unverified_manifest` 等。独立の再確認待ち） |
| G7-F2 | high（未配線） | 修正後の対象がすべての要求に 5xx を返すと能動の再検証が PASS | TH24 | AL-122 | 統合済み（PR #62、再レビュー待ち）。残余は §7 |
| G3-F1 | medium（配線すると high） | 測った境界を連続検査が自分で強制しない（`make_ctx` の申告に頼る） | TH06, TH23, TH35 | AL-122 | 統合済み（PR #62、再レビュー待ち）。登録・ポリシーは `make_ctx` に頼る |
| G3-F3 | medium | 必須のプローブ `ephemeral_cleanup` を測らずに合格にしている | TH05, TH06, TH20 | AL-122 | 統合済み（PR #62、再レビュー待ち） |
| G3-F8 | medium | 能動の再検証が登録・ポリシー・リース・停止・上限を通らない | TH24 | AL-122 | 統合済み（PR #62、再レビュー待ち） |
| G6-F5 | medium | ホスト判定の再現テスト（AL-073）が設定なしで常に有効 | TH31 | AL-122 | 統合済み（PR #62、再レビュー待ち） |
| G1-F2・F3 | medium | 本書の本文が ADR-024・028 の追記と矛盾し、ADR-031〜033 を扱っていない | 本書 | AL-123 | 本版（v2.1）で修正。再レビュー待ち |
| G3-F10・静的境界の測り直しの時機 | low・— | `DROPPED_PRIVILEGES` が NoNewPrivs・CapEff を測らない。静的境界を起動時に 1 回しか測らない（ADR-009 の条件） | TH05, TH20 | AL-124 | TODO |
| G3-F9・F13 | low | ホストの網から送る関数が残る。Trivy の DB の取得に強化設定が無い | TH19, TH21 | — | Issue は起票しない。理由つきの既知の制限として記録（ADR-034 条件 4。理由は TH19・TH21） |
