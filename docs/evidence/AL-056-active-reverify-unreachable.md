# AL-056 能動検査の再検証で対象に到達できない場合を合格にしない の記録

- 実施日: 2026-12-01 / 優先度: P0 / 要件: FR11 NFR01 / テスト: T11
- 起点: AL-053 の脅威モデル改訂の食い違い G2・G12、独立再レビュー（AL-054）の指摘 H-1 と追加 2 点
- 設計: ADR-020（修正の確認に重心。能動検査への拡張は [AL-034 の記録](AL-034-active-testing.md) の追記）、ADR-024
- 実装:
  - 判定: `packages/core/src/aegis_core/verification.py`（`ActiveFixInput` の到達件数、`verify_active_fix`、理由コード 3 種）
  - 検査器: `packages/adapters/src/aegis_adapters/active_tester.py`（`run_active_probes`、`ProbeSend`、`ActiveRunResult`）
  - 再検証: `packages/adapters/src/aegis_adapters/active_reverify.py`（各側で実際に再生したプローブからダイジェスト）
  - netns 内の検査器: `apps/api/src/aegis_api/active_netns.py`（`run_active_probes_in_netns`、結果の厳密な読み取り）
  - ラボ: `apps/api/src/aegis_api/boundary_check.py`（`docker_app_lab` が応答しない対象で `AppLabNotReadyError`）
  - 連続検査: `packages/adapters/src/aegis_adapters/active_campaign.py`、`apps/api/src/aegis_api/active_worker.py`（届かなかった送信の記録）
  - 平易な説明: `config/explanations/verification-reasons.json`（理由 3 種の文）
  - 合成フィクスチャ: `tests/fixtures/vulnlab/app.py`（`VulnLab(patched=True)`: 同じ path で安全版を返す「修正後の双子」）

## 欠陥
「検査不能を合格にしない」（AGENTS.md、ADR-020）に反し、能動検査での修正の再検証が、修正後の対象に届かない場合に PASS を返していた。

1. `run_active_tester` は接続拒否・時間切れ・切断（`URLError` / `TimeoutError` / `OSError`）を握りつぶして次の spec へ進み、
   「届かなかった」と「所見なし」を区別しなかった（ssrf のプローブも同じ）。netns 内の検査器（`run_active_tester_in_netns`）は
   同じ関数をコンテナ内で呼ぶだけなので、同じ性質を持っていた。
2. `verify_active_fix` は確認済み所見の集合とダイジェストだけで判定し、対象が応答したかを見ていなかった。
   修正後に届かない → 修正後の確認済み集合が空 → 「修正後は悪用が成立しない」→ PASS。
3. `reverify_active_fix` は渡された specs からダイジェストを 1 回だけ計算して両側に渡していたため、
   `REPRO_MANIFEST_MISMATCH` の比較が常に一致し、意味を持たなかった。
4. （AL-054 の追加指摘）`docker_app_lab` は対象の待ち受けを待つ時間が切れても、何も言わずにラボを渡していた。
   実 Docker で `sleep 120`・`ready_timeout=3` の対象が約 3.7 秒で返り、所見 0 件 → PASS になり得た（AL-054 で確認）。
5. （AL-054 の追加指摘）連続検査の結果（`CampaignResult`）は、届かない宛先への実行でも「1 反復・所見 0」としか残らず、
   呼び出し側は「届かなかった」と「所見なし」を区別できなかった。

## 修正前の再現（ベースコミット 90a1469）
合成アプリ（vulnlab、ループバック）を修正前、bind だけして listen しないポート（接続は必ず拒否される）を修正後にして
`reverify_active_fix` を呼んだ。

| 状況 | 修正前の結果（90a1469） | 修正後の結果 |
|---|---|---|
| 修正後に届かない（接続拒否） | **pass** `['ok']` | unknown `['candidate_unreachable']` |
| 修正前に届かない・修正後は脆弱なまま | fail `['repro_does_not_reproduce', 'repro_still_fails']` | fail `['baseline_unreachable', 'repro_does_not_reproduce', 'repro_still_fails']` |

修正前の API だけで書いた試験（修正後に届かない → PASS でないこと）を、ベースのコードに対して実行すると
`assert <VerificationResult.PASS: 'pass'> is not <VerificationResult.PASS: 'pass'>` で失敗し、修正後のコードでは合格した。
手順（再現用）:

```bash
git archive 90a1469 | tar -x -C <空のディレクトリ>
PYTHONPATH=<空のディレクトリ>/packages/core/src:<空のディレクトリ>/packages/adapters/src:<空のディレクトリ>/tests/fixtures \
  uv run pytest -q <試験ファイル>
```

## 変更
1. **検査器が到達を報告する**: `run_active_probes(base_url, specs, *, canary=None) -> ActiveRunResult` を追加。
   `ActiveRunResult` は確認済み所見（`findings`）と、実際に送ったプローブごとの `ProbeSend(spec, reached)`（`sends`）を持つ。
   HTTP 応答を受け取れば状態コードを問わず `reached=True`（404・400・500 も届いている）。接続拒否・時間切れ・切断は `reached=False`。
   送らなかった spec（未対応クラス、おとりの無い ssrf）は `sends` に載せない。
   `run_active_tester` は `run_active_probes(...).findings` を返す薄い包みにし、返り値の型と所見は従来と同じ（後方互換）。
2. **判定**: `ActiveFixInput` に `baseline_probes_sent` / `baseline_probes_reached` / `candidate_probes_sent` / `candidate_probes_reached`
   を追加（既定 0）。既定値は「送っていない」で PASS にならない（fail-closed）。`verify_active_fix` に次の理由を追加し、
   いずれも「分からない」側（unknown）に分類した:
   - `no_probes_replayed`: どちらかの側で 1 本も送っていない
   - `baseline_unreachable`: 修正前で `reached != sent`（一部でも届かない、または件数が不整合）
   - `candidate_unreachable`: 修正後で `reached != sent`
   確定的な不合格理由（`repro_still_fails`・`new_findings`・`patch_not_approved`）があれば従来どおり FAIL が優先。
3. **ダイジェストを各側で計算**: `reverify_active_fix` は各側の `ActiveRunResult.replayed`（実際に送ったプローブ）から
   `probe_manifest_digest` を別々に計算する。到達件数も各側の結果から渡す。到達を報告しない検査器（所見のリストだけを返すもの）を
   渡すと `TypeError`（「所見なし」と「届かなかった」を区別できないため使わせない）。
4. **netns 内の検査器**: 起動部が `run_active_probes` を呼び、`{"findings": [...], "sends": [...]}` を返す。読み取り（`_parse_result`）は
   `sends` が無い・形が崩れている・`reached` が真偽値でない・未知のクラスを含む結果を **読み飛ばさず** `NetnsTesterError` にする
   （届かなかった送信を落とすと PASS に寄るため）。`run_active_probes_in_netns` を追加し、`run_active_tester_in_netns` は所見だけを返す包み（従来どおり）。
5. **ラボ**: `docker_app_lab` は待ち時間内に対象が応答しなければ `AppLabNotReadyError` を送出する（ラボは渡さず、コンテナは破棄する）。
   待ち時間が 0 以下でも最低 1 回は確認する。
6. **連続検査**: `CampaignResult` に `sends_reached` / `sends_unreached` / `sends_reach_unknown` / `unreached_specs` と
   `all_sends_reached`（1 回以上送り、全て届き、到達不明が無いときだけ真。既定の空の結果は偽）を追加。既定の検査器を
   `run_active_probes` にした。所見のリストだけを返す検査器も受け付けるが、その送信は「到達不明」として数える
   （既存の実 Docker 試験が `run_active_tester_in_netns` を渡すため、型を広げて後方互換にした）。
   `run_unattended_active_audit` の既定の検査器も `run_active_probes` にした。SARIF の中身（確認済み所見だけ）は変えていない。
7. **平易な説明**: 新しい理由 3 種の日本語の文と次の行動を `verification-reasons.json` に追加（禁止語なし、AL-046 の読み込み検査を通る）。
   理由コードは 15 種から 18 種になった。

## 判定表（能動検査での修正の再検証、AL-056 後）
「届いた」= その側で送った全てのプローブに HTTP 応答があった（1 本以上送っている）。

| 承認 | ダイジェスト（各側で再生したもの） | 修正前に届いた | 修正後に届いた | 修正前に対象の悪用 | 修正後に対象の悪用 | 新たな悪用 | 結果 | 主な理由 |
|---|---|---|---|---|---|---|---|---|
| 済 | 一致 | はい | はい | あり | なし | なし | **pass** | `ok` |
| 済 | 一致 | はい | はい | あり | あり | — | fail | `repro_still_fails` |
| 済 | 一致 | はい | はい | あり | なし | あり | fail | `new_findings` |
| 済 | 一致 | はい | はい | なし | なし | なし | unknown | `repro_does_not_reproduce` |
| 済 | 不一致・空 | — | — | — | なし | なし | unknown | `repro_manifest_mismatch` |
| 済 | 一致 | はい | **いいえ（全部・一部）** | あり | なし | なし | **unknown**（以前は pass） | `candidate_unreachable` |
| 済 | 一致 | **いいえ（全部・一部）** | はい | あり | なし | なし | **unknown** | `baseline_unreachable` |
| 済 | — | 1 本も送っていない側がある | | — | なし | なし | **unknown** | `no_probes_replayed` |
| 済 | 一致 | はい | 一部いいえ | あり | あり（届いた送信で成立） | — | fail | `repro_still_fails`, `candidate_unreachable` |
| 未 | — | — | — | — | — | — | fail | `patch_not_approved` |

確定的な不合格理由（`repro_still_fails`・`new_findings`・`patch_not_approved`）が 1 つでもあれば fail。それ以外の理由だけなら unknown。
どちらも verified（pass）にはしない。届いた送信で悪用が成立したことは、他の送信が届かなくても確かな根拠なので fail のままにした。

## 試験
| ファイル | 件数（前→後） | マーカー | 内容 |
|---|---|---|---|
| tests/unit/test_verify_active_fix.py | 7→20 | safety（今回付与） | 修正後に届かない・修正前に届かない・一部届かない（両側）・1 本も送らない（両側）・到達数が送信数を超える・到達の既定値は PASS にならない・ダイジェスト不一致・届いて直った → pass・届いて直っていない → fail・確定的な不合格（3 種）は届かない理由より優先 |
| tests/integration/test_active_reverify.py | 3→12 | safety（今回付与） | ループバックの実対象で: 修正後が接続拒否 → unknown、修正前が接続拒否 → unknown、両方 → unknown、一部届かない（修正前・修正後）→ unknown、修正後だけ再生したプローブが少ない → `repro_manifest_mismatch`、修正後で 1 本も送らない → `no_probes_replayed`、到達を報告しない検査器は `TypeError`、届いた送信で悪用成立 + 一部届かない → fail、修正後の双子 → pass |
| tests/integration/test_active_reachability.py | 新規 16 | safety | 404・400・500 も「届いた」、接続拒否・時間切れ・RST での切断は「届かない」、ssrf はおとりがあるときだけ送信を記録、未対応クラスは送らない、`run_active_tester` と所見が同じ、netns の起動部をこの場で実行して送信ごとの到達が返る、結果の読み取りは形の崩れた記録 7 種を拒否し届かない送信を保持 |
| tests/integration/test_active_campaign.py | 3→7 | safety（今回付与） | 届かない宛先で `sends_unreached=4`・`unreached_specs`・`all_sends_reached=False`、実対象で全到達、所見のリストだけの検査器は到達不明、空の結果は全到達ではない |
| tests/unit/test_app_lab.py | 5→7 | safety（既存） | Docker の代役で: 応答しない対象は `AppLabNotReadyError` でラボを渡さずコンテナを破棄、応答する対象は渡す |
| tests/integration/test_app_lab_docker.py | 2→4 | なし（Docker と固定イメージが必要。既存方針） | 実 Docker で: `sleep 120` の対象は `ready_timeout=3` で `AppLabNotReadyError`、netns 内の検査器が送信ごとの到達を返し、修正後を待ち受けていないポートにした再検証は `candidate_unreachable` で unknown |
| tests/unit/test_active_plan.py / test_active_sarif.py、tests/integration/test_active_worker_e2e.py / test_active_tester_vulnlab.py | 変更なし（5 / 3 / 3 / 5） | safety（今回付与） | 既存の能動検査の試験。SKIP で CI を落とすためマーカーだけを付けた |

### 既存の試験の変更（挙動が変わったもの 2 件）
ベースの試験ファイルを修正後のコードに対して実行すると、次の 2 件だけが失敗した（他の能動検査の試験 24 件は合格）。
どちらも「対象に届いた根拠なしに PASS」を期待していた（今回直した欠陥そのもの）ため、試験を直した。期待値（PASS）は弱めていない。

1. `tests/unit/test_verify_active_fix.py::test_pass_when_exploit_gone_after_fix`: 入力を作る `_in()` が到達件数を渡していなかった。
   到達件数の既定値は fail-closed（0 = 送っていない）なので unknown になる。`_in()` の既定に「両側 1 本送り 1 本届いた」を加えた。
   アサーション（PASS かつ理由が `ok` だけ）は変えていない。他の試験の入力も同じ既定を使い、それぞれのアサーションは変えていない。
2. `tests/integration/test_active_reverify.py::test_pass_when_candidate_is_patched_twin`: 修正前は `/xss_vuln`、修正後は path の異なる
   `/xss_safe` に別のプローブを当て、`probe_manifest_digest([spec])` を両側に渡して `ActiveFixInput` を直接組み立てていた
   （試験のコメントでも認めていた、比較が成立しない書き方）。到達件数も渡していなかった。合成アプリに「修正後の双子」
   （`VulnLab(patched=True)`、同じ path で安全版を返す）を加え、`reverify_active_fix` に同じプローブ 2 本（XSS と SQLi）を
   同じ path へ再生させる形にした。アサーションは PASS に加えて理由が `ok` だけであることも確かめる（強めた）。

## 結果（この環境で実行）
環境: Python 3.13.18、uv 0.11.32、Docker 29.9.3、固定イメージ `python:3.13-slim`（`sha256:168d3a5d…`）・`busybox:1.37.0`。依存の追加なし。

| 項目 | 結果 |
|---|---|
| `uv run ruff check .` / `uv run ruff format --check .` / `uv run mypy` | 合格（mypy: 113 ファイルで問題なし） |
| 能動検査の試験（上表、実 Docker 4 件を含む） | 全件合格 |
| `scripts/check-python.sh -q -rs`（全体、修正前 90a1469） | 1588 passed / 16 skipped、"safety tests: no skips" |
| `scripts/check-python.sh -q -rs`（全体、修正後） | 1634 passed / 16 skipped、"safety tests: no skips"（230.96 秒。増えた 46 件は上表の新しい試験） |

SKIP 16 件は修正前後で同じ: Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得の失敗 1 件
（この環境のプロキシの証明書による。TLS 検証は無効にしていない）。いずれも safety マーカーではない。

### 検出力確認（ミューテーション、実施後に元へ戻した）
関連する 5 ファイル（62 件）を、1 つずつ壊したコードに対して実行した。どの変異も 1 件以上の試験で検出された。

| 変異 | 失敗した試験 |
|---|---|
| `verify_active_fix` の到達の確認 3 つを外す | 17 件 |
| 到達の理由を「確定的な不合格」に数える（unknown でなく fail にする） | 13 件 |
| `reverify_active_fix` で渡した specs から 1 つのダイジェストを両側に使う（修正前の書き方） | 1 件（`test_different_replayed_probes_are_not_pass`） |
| 検査器が接続失敗を「届いた」と記録する | 8 件 |
| netns の結果の読み取りで、形の崩れた送信の記録を読み飛ばす | 4 件 |
| `docker_app_lab` が待ち時間切れでもラボを渡す（修正前の挙動） | 1 件（`test_app_lab_raises_when_target_never_ready`） |
| 連続検査で届かなかった送信を数えない | 1 件（`test_campaign_records_unreachable_sends`） |

## 既知の制限
- 「届いた」は HTTP 応答を受け取れたことだけを意味する。対象の前に置いたプロキシ・エラーページが応答する場合、対象のアプリに
  届いていなくても「届いた」になる（ラボは対象 1 つを `--network none` で起動するため、通常の構成では起きない）。
- 応答本文の読み取り中の `http.client.HTTPException`（`IncompleteRead` など）は従来どおり捕まえず、検査器の呼び出しが例外で終わる
  （再検証は判定を返さないので PASS にはならない）。「届かない」として記録する扱いにはしていない。
- 連続検査（`run_active_campaign` / `run_unattended_active_audit`）は、届かなかった送信を結果に記録するだけで、停止条件や SARIF には
  反映しない。SARIF は確認済み所見だけを持ち、取り込みで既存の指摘を「直った」にする処理は無い。届かなかった送信がある結果を
  どう表示・扱うか（画面・監査ログ・再実行）は後続で決める。所見のリストだけを返す検査器では到達は分からない（`sends_reach_unknown`）。
- `docker_container_lab`（境界確認用の使い捨て対象）は待ち時間切れでもランナーを渡す。対象が応答しなければ後続の到達確認プローブが
  失敗し境界が VERIFIED にならないため fail-closed だが、`docker_app_lab` と同じ明示的な例外にはしていない。
- 理由コードが 15 種から 18 種になった。[AL-046 の記録](AL-046-ui-verification.md) の「理由コード 15 種」は当時の記録として残している。
- ssrf の再検証は、再検証の経路（`reverify_active_fix` の既定の検査器）ではおとりを使わないため送られない。対象が ssrf の場合、
  修正前に悪用が確認できず `repro_does_not_reproduce`（unknown）になる（従来どおり。PASS にはならない）。
