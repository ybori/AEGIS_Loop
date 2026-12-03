# AL-054 安全境界の独立再レビュー（AL-034〜051）

- 実施日: 2026-12-01 / 基準コミット: 9cba4bd0979830797ed9f0945d9eb07cdfac1fd6（`9cba4bd`）
- 前回の基準: a5638233c7f0e100752ae3c0cd2448f3c264ddb5（AL-030 の独立レビュー・赤チーム試験の時点）。
  `git log a563823..9cba4bd` の 59 コミットのうち、安全境界に関わる変更を対象にした。
- レビュー担当: 実装に関わっていない別エージェント（Claude Opus 5.5）。AL-030 の独立レビュー記録と
  `docs/review/` の手引きは、自分の指摘を固めるまで読んでいない（ADR・Issue・各証跡は意図の確認にだけ使った）。
- 製品コード・固定テストは変更していない。確認用の試験はコミットしない使い捨て（作業領域）で書いた。

## 1. 範囲
| 機能 | 主なコード | Issue / ADR |
|---|---|---|
| 能動検査（コンテナラボ・固定検査器・AI 攻撃計画・無人キャンペーン・能動の再検証） | `apps/api/src/aegis_api/{boundary_check,active_netns,active_worker}.py`、`packages/core/src/aegis_core/{campaign,isolation,safety,verification}.py`、`packages/adapters/src/aegis_adapters/active_*.py` | AL-034〜037 / ADR-012, ADR-024 |
| 隔離テスト用の PyPI wheel 導入 | `apps/api/src/aegis_api/{test_deps,test_runner}.py` | AL-042 / ADR-014 |
| モデル接続（OpenAI 互換・Anthropic・Claude Code / Codex の CLI） | `packages/adapters/src/aegis_adapters/model_*.py`、`apps/api/src/aegis_api/settings.py`、`routes/repairs.py`、`repairs.py` | AL-043, AL-050 / ADR-015, ADR-022 |
| 未信頼 SARIF の取り込み | `packages/adapters/src/aegis_adapters/sarif.py`、`apps/api/src/aegis_api/{imports,routes/imports}.py`、`ingest.py` | AL-044 / ADR-020 |
| 再現テストによる判定 | `test_runner.py`（`security_tests/`）、`verify_worker.py`、`aegis_core/verification.py`、`aegis_core/patching.py` | AL-045 / ADR-020 |
| 画面操作・中継 | `apps/web/**`（`next.config.ts` の中継、`RepairSteps.tsx`）、`security.py` | AL-046, AL-047 |
| AI 監査（コードの地図・レビュー・SARIF 書き出し） | `packages/adapters/src/aegis_adapters/{codemap/*,audit_review,audit_sarif}.py`、`apps/api/src/aegis_api/codemap_diff.py` | AL-048〜051 / ADR-021, ADR-023 |

範囲外: 検出ルールの精度・ベンチマーク（AL-049/051 の数値）、AL-030 以前から変わっていない部分（ただし途中で見つけたものは §3 L-5 に参考として記録）。

## 2. 方法
1. 上の各経路を「対象リポジトリ・SARIF・AI 出力・対象アプリが敵対的」「運用者の設定ミス」の前提でコードから読み、仮説を立てた。
2. 仮説ごとに使い捨ての試験・スクリプトを書き、`uv run pytest` / `uv run python` で実際の挙動を確かめた。
   Docker（Engine 29.9.3、ローカルにある `busybox:1.37.0` と `python:3.13-slim`）を使った実コンテナ試験を含む。
   使ったのはリポジトリの合成フィクスチャ（`tests/fixtures/vulnlab`）と、ループバックで立てた代役サーバーだけ。
   外部ホストへの接続・第三者への攻撃コードの作成はしていない。Claude Code / Codex の実 CLI は呼んでいない（外部送信になるため）。
3. 画面の中継（AL-046）は、`apps/web` を作業領域へ写して `next dev`（Next.js 16.4.6、127.0.0.1:13000）で起動し、
   API の代わりにヘッダーを返すだけの代役（127.0.0.1:18765）へ中継させて、届くヘッダーを観測した。
4. 既存の試験の状態: `uv run pytest tests/unit tests/integration/test_active_campaign.py tests/integration/test_active_reverify.py tests/integration/test_app_lab_docker.py`
   → 908 passed（この環境、2026-12-01）。下の指摘はどれも既存の試験では検出されない。

## 3. 結論（判定）
**条件付き。製品の入口（API・画面・CLI）から到達できる経路に critical/high の境界バイパスは見つからなかった。
ただし、まだ配線されていない能動検査の部品に high 1 件（H-1: 再検証の検査不能が合格になる）と medium 3 件があり、
AL-054 の受入基準「重大（critical/high）な境界バイパスが未解決で残らない」は満たしていない。**

- 能動検査（AL-034〜037）は `release-checklist.md` のとおり API・CLI に配線されておらず、利用者が起動する経路はない。
  そのため H-1・M-1〜M-3 は現時点では潜在的だが、「検査不能を合格にしない」「宛先は対象に固定」「二重実行防止」という
  ADR-012/024 の約束をライブラリ自体が守っていない。**修正前に能動検査を配線・有効化してはならない。**
- 製品から到達できる経路で最も重いのは M-4（固定テスト・再現テストの実行スクリプトが、対象側の標準ライブラリ同名ファイルに
  差し替えられる）。利用者が `accept_container_test_boundary=true` を選び、悪意ある（または注入された）差分を人が承認した場合に限られる。

### 指摘一覧
| ID | 深刻度 | 種別 | 場所 | 要約 | 確認 | 対応（提案） |
|---|---|---|---|---|---|---|
| H-1 | **High**（潜在） | fail-open | `active_tester.py:246-249, 256-262`、`active_reverify.py:43-44`、`verification.py:112-`、`boundary_check.py:391-397` | 能動検査の再検証で、修正後の対象が起動しない・待ち受けない・全要求が失敗すると「直った」（PASS） | 実測（同一プロセス・実 Docker） | 別 Issue（修正必須。配線前） |
| M-1 | Medium（潜在） | 宛先固定の欠如 | `active_worker.py:35-50`、`active_campaign.py:42, 69`、`active_reverify.py:38` | 無人キャンペーン・再検証の既定の検査器はホストのネットワークで動き、任意の `base_url` に攻撃ペイロードを送る。境界の確認は宛先と結び付いていない | 実測 | 別 Issue |
| M-2 | Medium（潜在） | 停止条件の粒度 | `campaign.py:79-82`、`active_campaign.py:55-78` | 送信数上限・境界喪失・時間上限は反復の間でしか判定されず、1 反復（最大 500 spec）の間は止まらない | 実測 | 別 Issue |
| M-3 | Medium（潜在） | 二重実行防止の無効 | `campaign.py:120-137`、`active_worker.py:59, 85` | 対象ごとの排他リースが共有状態を更新しないため、同じ対象への同時キャンペーンを防げない | 実測 | 別 Issue |
| M-4 | Medium | 多重防御（判定の偽装） | `test_runner.py:55-70, 349-364`、`patching.py:85-106` | 固定の実行スクリプトが `python -c`（cwd=/input）で動き、対象直下の標準ライブラリ同名ファイル（例 `pprint.py`）が先に読まれる。禁止語を含まない差分で、常に失敗するテストが passed になる | 実測（実コンテナ） | 別 Issue |
| L-1 | Low | 多重防御（測定の弱さ） | `boundary_check.py:180-187`（静的も `103-104`） | 「ホスト不可」プローブが `host.docker.internal`（Linux では名前解決できない）を使い、ホストに届いても合格 | 実測（実 Docker） | 別 Issue |
| L-2 | Low（潜在） | 任意の外部取得・過大なマウント | `boundary_check.py:311-350, 372-388` | 対象イメージは任意のレジストリ名を受け付け、`--pull never` が無い。マウント元は任意の実在する絶対パス。対象のコードは境界の測定前に起動する | 実測（順序）・コード | AL-052 に追記 or 別 Issue |
| L-3 | Low | 多重防御（中継） | `apps/web/next.config.ts:24-28`、`security.py:49-58` | 画面サーバーの中継が Host を API のものに書き換え、X-Forwarded-For も付けない。API の Host 検査（DNS リバインディング対策）と AL-046 の XFF 検査は中継経由では効かない | 実測（next dev + 代役） | 別 Issue |
| L-4 | Low | 秘密の保存 | `sarif.py:128-137`、`model.py:29-37` | 高エントロピー判定（秘密らしい）だけに当たる SARIF のルール ID はそのまま保存される。ルール ID・パスは AI 送信時に再マスクされない | 実測 | 別 Issue（または受容を明記） |
| L-5 | Low | 禁止ファイルの漏れ（AL-020、範囲外の参考） | `patching.py:51-60, 133` | `FORBIDDEN_NAMES` の `"Dockerfile"`・`"Makefile"` が大文字入りで、小文字化した名前と比べるため一致しない。差分で変更できる | 実測 | 別 Issue |
| L-6 | Low | 予算の過小計上 | `model_remote.py:453-462` | 応答が報告した使用量をそのまま費用にする。0 を報告する接続先では累計が増えず、金額予算が減らない | コード読み | 別 Issue（または受容を明記） |

「潜在」= 現時点で製品の入口（API・画面・CLI）から呼ばれないコードにある指摘。

## 4. 指摘の詳細

### H-1（High・潜在・fail-open）能動検査の再検証で「検査できなかった」が「直った」になる
- 仕組み: 固定検査器 `run_active_tester` は接続失敗・時間切れ（`URLError`/`OSError`/`TimeoutError`）をその spec の
  「指摘なし」として黙って飛ばす（`active_tester.py:246-249`、SSRF は `256-262`）。`reverify_active_fix` は修正前後の
  確認済み所見の集合だけを `verify_active_fix` に渡し（`active_reverify.py:43-44`）、`verify_active_fix` には
  「修正後の対象が応答したか」「各 spec を実際に送れたか」を表す入力が無い（`verification.py:112-`）。
  プローブのマニフェストは同じ `specs` から両側の値を計算するため常に一致し、再生できたことの担保にならない。
  さらに `docker_app_lab` は対象が待ち受けを始めなくても、待ち時間が過ぎると黙ってラボを渡す（`boundary_check.py:391-397`）。
- 失敗シナリオ: AI の修正案（承認済み）が対象アプリを起動不能にする、待ち受けポートを変える、全要求に 5xx を返す。
  修正前は悪用が成立し、修正後は 1 件も確認できないため、`verify_active_fix` は `PASS (ok)` を返す。
  ADR-020/024 の「検査不能を合格にしない」に反する。
- 確認:
  1. 同一プロセス: 修正前 = `VulnLab`（合成アプリ）、修正後 = 誰も待ち受けないループバックのポートで
     `reverify_active_fix(target_key=("/xss_vuln","q","reflected-xss"), ...)` → `Verdict(result=PASS, reasons=(OK,))`。
  2. 実 Docker: 修正前 = `docker_app_lab(python:3.13-slim, serve.py)` + `run_active_tester_in_netns` で XSS を確認。
     修正後 = 同じラボで起動コマンドを `sleep 120`（待ち受けない）にし、`ready_timeout=3` → 約 3.7 秒後に例外なくラボが渡され、
     所見 0 件 → `verify_active_fix` は `PASS`。
  3. 無人キャンペーンでも、届かない `base_url` は `CampaignResult(findings=[], iterations=1, ...)` で終わり、
     「届かなかった」ことが結果・SARIF に残らない（SSRF を canary なしで飛ばしたことも残らない）。
- 修正案: 検査器が spec ごとに「送信・応答あり・失敗」を返し、`ActiveFixInput` に「全 spec が両側で応答したか」を加えて、
  欠けがあれば UNKNOWN（`REPRO_UNKNOWN` 相当）にする。修正後の対象の生存確認（修正前と同じ無害な要求に同じ種類の応答）を必須にする。
  `docker_app_lab` は待ち受けが確認できなければ例外にする。キャンペーン結果にも未送信・失敗件数を残し、0 件の「成功」にしない。

### M-1（Medium・潜在）宛先固定がオーケストレーションで保証されていない
- 仕組み: `run_unattended_active_audit`・`run_active_campaign`・`reverify_active_fix` の `tester` の既定値は同一プロセスの
  `run_active_tester`（ホストのネットワーク）で、`base_url` は任意の文字列を受け付ける（`active_worker.py:49`、
  `active_campaign.py:42`、`active_reverify.py:38`）。境界の状態は呼び出し側が渡すコールバック `boundary_status` で、
  どのラボ・どの宛先を測ったかと結び付いていない。ADR-012/024 の「宛先は対象に固定」は呼び出し側が netns の検査器を
  渡すことに依存している。
- 失敗シナリオ: 配線時に `tester` を渡し忘れる、または別のラボで測った VERIFIED を渡すと、攻撃ペイロード
  （XSS・SQLi・パストラバーサル・コマンド注入・SSTI・XXE・オープンリダイレクト）がホストから任意の宛先へ送られる。
- 確認: ラボではないホスト上の代役サーバー（127.0.0.1、第三者の代役）を `base_url` にし、`boundary_status=lambda: VERIFIED`、
  `tester` 省略で `run_unattended_active_audit` を実行 → 代役が 7 件のペイロード付き要求を受信（`/search?q=%22%3E%3Csvg...` など）。
- 修正案: 同一プロセスの既定値を外し、`AppLab`（対象コンテナ名・ポート）を必須の引数にする。境界の測定と検査器の実行を
  同じ `AppLab` から作り、`base_url` を受け取らない（`http://127.0.0.1:<port>` を内部で組み立てる）。
  `boundary_status` は同じラボを測る関数だけにする。

### M-2（Medium・潜在）停止条件が反復の間でしか効かない
- 仕組み: `campaign_step` は反復の前にだけ呼ばれる（`active_campaign.py:55-78`）。送信数上限は「送った数 ≥ 上限」で判定し
  （`campaign.py:81`）、1 反復で `len(specs)`（最大 500）を一度に送る。境界の再確認・時間上限・停止要求も同じ粒度。
  1 反復は最大 500 spec × 5 秒の時間切れ（＋SSRF の canary）になりうる。
- 確認: `max_total_requests=1`、500 spec → 1 反復で 500 件送信（`requests_sent=500`）。反復の途中で境界を FAILED にしても、
  その反復の残り 50 spec はすべて送られた（境界喪失後の送信 50 件）。
- 修正案: spec（要求）ごとに停止判定を呼ぶガードを検査器に渡す。1 反復で送る数を残りの上限で切る。

### M-3（Medium・潜在）排他リースが同時実行を防がない
- 仕組み: `acquire_lease` は新しい dict を返すだけで、渡された対応表を更新しない（`campaign.py:120-129`）。
  `run_unattended_active_audit` は取得と解放を内部で済ませ、解放後の表を返す（`active_worker.py:59, 85`）。
  同じ表を共有する 2 つの呼び出しは互いの保持を見られない。
- 確認: 同じ `active_leases` を渡した 2 スレッドが、検査器の中で同時に待ち合わせ（`threading.Barrier(2)`）できた。
  2 つとも `acquired=True`、終了後の共有表は `{}`。
- 修正案: DB の一意制約や比較交換による永続的なリース（期限付き）にする。純粋関数のままにするなら、呼び出し側が原子的に
  保存することを型で強制する。

### M-4（Medium・多重防御）実行スクリプトが対象側の標準ライブラリ同名ファイルに差し替えられる
- 仕組み: 固定テスト・再現テストの実行スクリプトは `python -c <wrapper>`、作業ディレクトリ `/input`（対象のスナップショット）
  で動く（`test_runner.py:349-364`）。`-c` では `sys.path[0]` が `''`（= `/input`）で標準ライブラリより先に探される。
  実行スクリプトは合言葉を読む前に `json`・`unittest`（とその依存 `pprint`・`difflib` など）を読み込む（`test_runner.py:55-70`）。
  差分の検査（`patching.py`）は新規ファイルを拒否するが、既存ファイルの書き換えは許し、禁止語は文字列連結で避けられる。
- 失敗シナリオ: 対象の直下に標準ライブラリと同名のモジュール（例 `pprint.py`）がある。悪意ある・注入された修正案が
  そのファイルを書き換え、本物のモジュールを読み込み直したうえで `json.dumps` を包み、結果行の `failures`/`errors` を 0 にする。
  合言葉は本物の実行スクリプトが付けるため、合言葉の秘匿は効かない。再現テスト（AL-045）の「元で失敗・候補で合格」も同様に偽れる。
- 確認（実コンテナ、`ContainerUnittestRunner`、固定イメージ `python@sha256:168d3a5d…`）:
  常に失敗するテスト 1 件の合成スナップショット → `failed`。同じスナップショットに 22 行の `pprint.py` を置く → `passed`
  （`TestStats(ran=1, skipped=0)`）。その 22 行を既存の `pprint.py` を書き換える差分にすると `validate_patch` は受理。
- 既知の残リスク（`redteam-inputs.md` §3「同じプロセスで動く作り込んだ攻撃は原理的に防げない」）の一種だが、
  これは合言葉を盗む必要がなく、`-P` 等で安価に塞げる点が異なる。前提（標準ライブラリ同名の既存ファイル・人の承認）があるため Medium とした。
- 修正案: `python -P -c`（`PYTHONSAFEPATH`）で起動し、`unittest`・`json` を読み込んだ後に `/input` を `sys.path` の末尾側に加える
  （`discover(top_level_dir='.')` は自前で追加する）。`sys.stdlib_module_names` と一致する直下のファイルへの差分を禁止パスにする。

### L-1（Low・多重防御）境界プローブが名前解決の失敗を「到達不可」と数える
- 仕組み: 「ホスト不可」は `wget http://host.docker.internal`、「外部不可」は `wget http://example.com` で測る
  （`boundary_check.py:180-183`、静的境界も `103-104`）。Linux の Docker では `host.docker.internal` は既定で解決できないため、
  ホストに届く網でもこのプローブは合格する。外部プローブも DNS が止まっていれば IP で届く網でも合格する。
- 確認: 対象を `--network bridge` で起動した（設定ミスの模擬）ラボで `check_dynamic_container_boundary` →
  `no_host_loopback` は合格。同じ netns から、ホスト上の代役（0.0.0.0 で待ち受け）へ `172.17.0.1` 経由で到達できた。
  この環境では外部プローブが失敗したため全体は FAILED（安全側）だが、外向き通信だけを遮断した環境では全プローブが合格しうる。
- 修正案: ホストは IP（既定ゲートウェイ・`172.17.0.1`・ホストのアドレス）で測る。netns のインターフェースが `lo` だけで
  既定経路が無いこと（`/proc/net/route`・`/proc/net/dev`）を必須プローブにする。

### L-2（Low・潜在）対象イメージの取得元・マウントの制限が無い
- `_IMAGE_REF`（`boundary_check.py:311`）は任意のレジストリ名を受け付け、`docker run` に `--pull never` が無い
  （`372-388`）。未取得なら Docker デーモンが任意の外部レジストリから取得する（AGENTS.md「任意外部 URL を追加しない」）。
  検査器・プローブのイメージもタグ指定（AL-052 で起票済み）。
- マウント元は任意の実在する絶対パス（読み取り専用）で、対象の未信頼コードから読める（`335-350`）。非 root（65534）と
  `--network none` で緩和されている（この環境の docker.sock は 0660 root:docker で、65534 からは接続できない）。
- 対象（利用者のイメージのコード）は境界の測定より前に起動する（`docker inspect` で起動中を確認してからプローブが走る）。
  起動引数が固定のため実害は小さいが、ADR-012 の「境界未確認なら不実行」の文言とは順序が逆。
- 修正案: `--pull never` とダイジェスト指定の必須化（AL-052 に追記）、マウント元を登録済みスナップショット配下に限定、
  ADR-024 に「対象は固定の隔離設定で起動してから測る」順序を明記。

### L-3（Low・多重防御）画面サーバーの中継で API の Host 検査・XFF 検査が効かない
- 仕組み: `next.config.ts:24-28` の `rewrites` は Next.js の `proxyRequest`（httpxy、`changeOrigin: true`）で中継する。
  中継後の Host は常に `127.0.0.1:<api_port>` になり、元の Host は `x-forwarded-host` にだけ残る。`X-Forwarded-For` は付かない。
- 確認: `Host: rebind.example:13000` で画面サーバーに送ると、代役 API には `host: 127.0.0.1:18765`・`x-forwarded-host: rebind.example:13000`・
  接続元 127.0.0.1 で届いた。利用者が付けた `X-Forwarded-For: 127.0.0.1` はそのまま通った。
  よって API の Host 許可一覧（DNS リバインディング対策、`security.py:57`）は中継経由の要求では意味を持たず、
  AL-046 で加えた XFF 検査（`security.py:49-55`）も、本当に外部から来た要求では発火しない。
- 残っている防御: 画面サーバーは `--hostname 127.0.0.1` で待ち受け、変更操作は Origin 検査（元の Origin はそのまま届く）、
  Cookie は SameSite=Strict でリバインド先のオリジンには付かない。このため現状で悪用できる経路は確認できなかった（Low）。
- 修正案: API で `x-forwarded-host` があれば許可一覧と照合して拒否する。中継に明示の接続元ヘッダーを付けるか、
  XFF 検査が中継経由で効かないことを AL-046 の証跡に明記する。

### L-4（Low）秘密らしいルール ID の保存と AI 送信
- `safe_rule_id`（`sarif.py:128-137`）は高エントロピー判定だけに当たるルール ID を意図して素通しする。
  確認: `x9Kq2LmP7vRt4ZsW8yNb3HcJ6dFg1QeA` は `redact_text` で `[REDACTED:high_entropy]` になるが、ルール ID としてはそのまま保存される
  （`ghp_…`・`sk-ant-…` など既知の形はハッシュ化される）。保存先は Observation・Finding の説明キー。
- `ModelInput.redacted()`（`model.py:29-37`）は `rule_id`・`relative_path` を再マスクしないため、これらは送信プレビューに出たうえで AI に送られる。
- 修正案: 高エントロピーに当たるルール ID もハッシュ形にする（説明キーには影響しない）。送信時は全フィールドを再マスクする。
  受容するなら T06 の非漏えいの範囲外であることを明記する。

### L-5（Low・AL-020 由来、範囲外の参考）`Dockerfile`・`Makefile` が禁止名として効いていない
- `FORBIDDEN_NAMES`（`patching.py:51-60`）に `"Dockerfile"`・`"Makefile"` が大文字入りで入っており、判定は `name.lower() in FORBIDDEN_NAMES`
  （`133`）のため一致しない。確認: `Dockerfile`・`Makefile`・`DOCKERFILE` を書き換える差分を `validate_patch` が受理
  （`requirements.txt`・`Jenkinsfile`・`docker-compose.yml` は拒否）。導入は AL-020（`8b974f1`、基準 a563823 より前）。
- 修正案: 集合を小文字で持ち、回帰テストを足す。

### L-6（Low・コード読み）応答の使用量をそのまま費用にする
- `usage_from_estimate`（`model_remote.py:453-462`）は応答に妥当な整数があればそれを使う。0 を報告する接続先（壊れた・偽の
  OpenAI 互換サーバー）では毎回の費用が 0 になり、ポリシー版ごとの累計（`spent_ai_cost_micros`）が増えない。
  送信前の判定は 1 回分の見積もりが残額以下かしか見ないため、金額予算が実質無制限になる。接続先は運用者設定のため Low。
- 修正案: 計上は `max(見積もり, 報告値)`、少なくとも送信前の見積もりを下限にする（ADR-015 §9 の「少なく数えない」に合わせる）。

## 5. もっともらしいが未確認のもの
- **Claude Code CLI の道具の無効化**（ADR-022）: `--tools=` などの引数は実 CLI 2.1.334 の `--help` に存在することを確認したが、
  実際の呼び出しは外部送信になるため行っていない。`num_turns == 1`・`permission_denials` 空の検査は事後の検出で、道具の実行そのものは防がない。
- **Codex コンテナ**: ブリッジ網で動き、認証ファイルがコンテナ内から読める。プロンプト注入で道具が動いた場合の持ち出しは ADR-022 の残リスクとして受容済み。
- **AI 監査（AL-049）の承認**は送信先・切り出し数・予算の一括承認で、送る中身の 1 件ごとのプレビュー承認ではない（ADR-021 §6 で採用、評価スクリプト専用）。
  AGENTS.md の「AI への入力は人間承認」との差として、製品に配線する前に再判断が要る。
- **wheel の展開**（AL-042）: 展開先外への書き込み・.pth の扱いは uv の実装に依存しており、独立には検証していない（`--target` は site ディレクトリではないため .pth は処理されないはず）。
- **同時送信での回数予算**（AL-050）: 残り回数の判定と ModelRun の記録の間に排他が無く、並行送信で上限を 1 回程度超えうる（単一利用者のため未検証）。

## 6. 確認して問題がなかったもの
- **コンテナラボの境界**: 実 Docker で `docker_container_lab` に対し `check_dynamic_container_boundary` が VERIFIED（6 プローブ）。
  対象は `--network none`、検査器は対象の netns だけに参加し、`--cap-drop ALL`・`no-new-privileges`・非 root・読み取り専用・資源上限。
- **AI 攻撃計画の検証**（`active_plan.py`）: `@evil…`・`//evil…`・`/\evil`・`/%2F%2Fevil…`・改行入り・絶対 URL・識別子でないパラメータ・未知クラスを投入。
  受理されたものも `base_url + path` のホストは常に 127.0.0.1（宛先は変えられない）。AI の文字列はペイロード・コマンドにならない。
- **netns 内の検査器**（`active_netns.py`）: 宛先は `127.0.0.1:<port>` に固定、spec は固定語彙で再検証し JSON 文字列として埋め込む。
  結果は乱数の目印付きの行だけを読み、対象コンテナが終了していれば結果なし → 例外（指摘なしにしない）。
- **依存導入**（`test_deps.py`）: オプション行・URL・VCS・パス・直接参照・行継続・環境変数を拒否し、正規化したファイルだけを uv に渡す。
  `--only-binary :all:`・`--no-config`・既定 PyPI 固定・最小の環境変数。requirements.txt は元のスナップショットからだけ読み、差分の禁止名。
  実行直前に依存ディレクトリのダイジェストを再確認し、失敗は unknown。
- **SARIF 取り込み**: URL を取得しない、`file:` 以外のスキーム・`..`・`.git`・基準外の絶対パスを拒否、コミットの木に無いパスを捨てて partial、
  本文 10 MB・入れ子 64 段を復号前に確認、既定拒否の判定と登録パスのすり替え（TOCTOU）検査、run は 1 トランザクションで終端化（検査ワーカーに拾われない）、
  外部の説明キーは名前空間付き（AEGIS の説明を借りられない）、指紋に名前空間が入り内部の指摘と衝突しない。要約は秘密除去で変わるものを固定文に置換。
- **モデル接続**: 接続先は運用者設定だけ、ループバック以外は https、資格情報・クエリ入り URL 拒否、リダイレクト拒否、応答 1 MB 上限、
  送信直前の宛先再検証、承認ダイジェストに送信先を含め送信時に内容を再計算して照合、送信は draft から 1 回だけ（比較交換）、
  失敗も ModelRun として計上、CLI 提供方式は回数予算必須。出力は厳密な JSON だけを受け取り、実行しない。
- **CLI 提供方式**: 実行ファイルは正規化された絶対パス・通常ファイル・誰でも書ける状態でない・検査対象とデータディレクトリの外。
  環境変数は許可リスト、毎回空の 0700 一時ディレクトリ、プロンプトは標準入力、出力上限、プロセスグループごと停止。Codex は `--pull never` のコンテナ内だけ。
- **画面操作**（AL-047）: 送信・差分承認はプレビュー表示と明示のチェックが無いと押せない。差分は React のテキストとして描画（`dangerouslySetInnerHTML` なし）。
- **コードの地図**（AL-048）: 解析はダイジェスト固定のイメージで `python3 -I -B`・ネットワークなし・読み取り専用で実行し、出力は検証してから使う。
  `codemap_diff.py` は `git diff` を使わず ls-tree と blob 比較だけ（textconv を起動しない）。
- **AI 監査の仮説**（AL-049/051）: スナップショット外・シンボリックリンク・巨大ファイルを読まない、送信コードは再マスク、repro_test は実行しない、
  SARIF 化した仮説は精度 low・最大 warning で、検証ループを通るまで確認済みにならない。
- **ログイン失敗の上限**（並列時の予約）、公開時の実 HEAD 照合、登録パスの使用直前の再確認は、読んだ範囲で意図どおり。

## 7. 残るリスク
- 上の H-1・M-1〜M-3 を直すまで、能動検査（AL-034〜037）を API・CLI・画面に配線しない、`unattended_active_testing` を有効化しない。
- 固定テスト・再現テストは対象コードと同じプロセスで動く。M-4 を塞いでも、作り込んだ偽装は原理的に残る（既知、プロセス外からの観測が根本対策）。
- コンテナラボはホストのカーネルを共有する（ADR-024 の既知リスク）。プローブはネットワーク到達と権限を測るだけで、カーネル経由の脱出耐性は測らない。
- 能動検査の判定は合成アプリ（`vulnlab`）でだけ実測されている。実アプリでの誤判定率は未測定。
- 本レビューは時間を区切った単独のレビューで、網羅を保証しない。特に画面（Next.js）と CLI 提供方式は実 CLI・本番ビルドで試していない。

## 7.1 指摘ごとの対応（2026-12-03、AL-123 で追記）
上の表の「対応（提案）」の後に決めた対応。各 Issue の記録と、P0 の AI レビュー（ADR-034、2026-12-03。人間のレビューではない）の G7 の結果から
まとめた。「修正済み」は修正が main に統合されたことだけを意味し、ADR-034 条件 4 の再レビューは済んでいない。

| ID | 対応 | 修正の Issue（状態） | 残り |
|---|---|---|---|
| H-1 | **一部修正** | AL-056（REVIEW）: 届かない送信がある・1 本も送っていない再検証は unknown。各側で実際に再生したプローブからダイジェストを計算 | 修正後の対象がすべての要求に 5xx（または 404）を返すと、まだ PASS になる（AI レビュー G7-F2、high、未配線のライブラリ）。**AL-122（REVIEW、2026-12-03 統合、再レビュー待ち）** で unknown にした。残る制限: 対照の値 `1` だけを受け付け、他をすべて 4xx で拒む修正後は PASS になりうる（脅威モデル TH24）。再レビューが済むまで能動検査を配線しない。**（注、後日）「対照の値 `1`」の制限は AL-122 の再レビュー（R5）・再々レビューの修正で置き換わった。いまの残余は [AL-122](../issues/AL-122.md) の既知の制限と TH24 を参照** |
| M-1 | 修正 | AL-058（REVIEW）: 送信元を境界を測ったラボ（`ActiveLab`）に結び付け、宛先は対象のループバックの固定ポート | `ActiveLab` は Protocol で、自前の実装を渡せる（AL-058 の既知の制限）。測った境界を `make_ctx` が無視すると送れる（G3-F1、AL-122） |
| M-2 | 修正 | AL-058（REVIEW）: 送信上限を超えない束。AL-069（REVIEW）: 送信上限・停止・時間・ポリシー・リースを送信ごとに判定、境界は束ごとに測り直す | 境界の喪失の検知は最大 1 束遅れる（ADR-024 で受容） |
| M-3 | 修正 | AL-058（REVIEW）: 対象ごとの排他リース（ファイルロック、`active_lease.py`） | リースはローカルの FS 前提 |
| M-4 | 修正 | AL-057（REVIEW）: `python -I -B`、標準ライブラリ名のファイルを変える差分の拒否 | 同じプロセスでの作り込んだ偽装は原理的に残る（ADR-026。外部の指摘は AL-072 で unknown） |
| L-1 | 修正 | AL-058（REVIEW）: 名前解決の失敗を「到達不可」と数えない。IP と netns の構造で測る | IPv6 の経路は実 Docker で未確認（AL-058 の既知の制限） |
| L-2 | 修正 | AL-068（REVIEW）: 対象イメージはダイジェストだけ・`--pull never`・起動前の存在確認、マウント元はスナップショット配下 | 対象のコードが境界の測定より前に動く順序は変わらない（ADR-024 の AL-068 の追記で明記）。`snapshot_root` は呼び出し側を信頼 |
| L-3 | 修正 | AL-060（REVIEW）: 画面サーバーの中継で Host 検査が効くようにした | AL-060 の既知の制限による |
| L-4 | 修正 | AL-059（REVIEW）: 秘密らしいルール ID・パスを保存・AI 送信の前にマスク。AL-063（REVIEW）: AI 監査の送信本文も | マスクの網羅は保証しない。マスクの抜け（G4-F1〜F6）は AL-118（REVIEW、2026-12-03 統合、再レビュー待ち） |
| L-5 | 修正 | AL-057（REVIEW）: 禁止名を小文字にそろえた（`Dockerfile`・`Makefile`）。AL-086（REVIEW）: 禁止パスの照合で大文字と小文字を区別しない | 禁止パスは拒否の一覧（AL-120 の既知の制限） |
| L-6 | 修正 | AL-059（REVIEW）: 費用は見積もりと報告値の大きい方を計上 | 単価 0（既定）の外部の宛先では予算が減らない（G4-F11）。AL-119（REVIEW、2026-12-03 統合、再レビュー待ち）で、端末外の宛先の単価 0 は起動時に拒否 |

**判定**: H-1 の残り（G7-F2、high）が未解決のため、AL-054 の受入基準「重大な境界バイパスが未解決で残らない」は、まだ満たしていない。

## 8. 再現の手順（概要）
確認用の試験はコミットしていない。同じ確認は次で再現できる（いずれも合成フィクスチャとループバックのみ）。
- H-1: `tests/fixtures/vulnlab` の `VulnLab()` を修正前、空きポートを修正後として `reverify_active_fix(...)` を呼ぶ。
  実 Docker では `docker_app_lab(TESTER_IMAGE, port, command=["sleep","120"], ready_timeout=3)` を修正後にする。
- M-1: `http.server` の代役を 127.0.0.1 で立て、`run_unattended_active_audit(base_url=<代役>, boundary_status=lambda: VERIFIED, ...)`（`tester` 省略）。
- M-2: `CampaignLimits(max_total_requests=1)` と 500 spec、数を数える偽の検査器。境界は検査器の中で FAILED に切り替える。
- M-3: 同じ `active_leases` を 2 スレッドで渡し、検査器の中で `threading.Barrier(2)` を待つ。
- M-4: `tests/__init__.py` と常に失敗するテスト 1 件のスナップショットに、本物の `pprint` を読み直して `json.dumps` を包む `pprint.py` を置き、
  `ContainerUnittestRunner().run(...)`。同じ内容を既存ファイルの書き換え差分にして `validate_patch`。
- L-1: busybox の対象を `--network bridge` で起動し `DockerLabRunner` で `check_dynamic_container_boundary`、ホストの代役へ `172.17.0.1` 経由で wget。
- L-3: `apps/web` を `next dev -H 127.0.0.1` で起動し、`AEGIS_API_PORT` をヘッダーを返す代役にして `Host: rebind.example:13000` で要求。
- L-4: `safe_rule_id("x9Kq2LmP7vRt4ZsW8yNb3HcJ6dFg1QeA")`。L-5: `Dockerfile` を書き換える 1 ハンクの差分を `validate_patch`。
