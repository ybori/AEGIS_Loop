# AL-045 再現テストによる修正の判定（verification oracle）の記録

- 実施日: 2026-12-01 / 設計: ADR-020 §決定 3（2026-12-01 時点は提案。2026-12-03 に ADR-034 の AI レビューで修正つきで採用）
- **更新（2026-12-03、AL-123）**: 判定は AL-072（2026-12-02）で変わった。**外部の指摘（対象が元の検査に無い）で、同じプロセスの再現テストが
  元で失敗・候補で合格しても、今は verified にならず unknown（`repro_only_in_process`）**。下の判定表の該当の欄と手順 3 に注を付け、
  末尾の「2026-12-03 の時点との違い」にまとめた。件数・時間の数値は 2026-12-01 時点の実測のまま。
- 実装: `packages/core/src/aegis_core/verification.py`（判定）、`packages/core/src/aegis_core/patching.py`（禁止パス）、
  `apps/api/src/aegis_api/test_runner.py`（再現テストの隔離実行・結果の読み方・件数比較・マニフェスト）、
  `apps/api/src/aegis_api/verify_worker.py`（元・候補での実行、判定への受け渡し、監査）

## 方法（FR11, NFR01, NFR02）
1. 再現テスト = 元スナップショットの `security_tests/` 配下の `test*.py`（人がコミットしたもの）。AEGIS も AI も書き込まない。
2. 差分の禁止パスに `security_tests/` を追加（大文字小文字の違いも拒否）。承認時に `forbidden_path` で拒否する。
3. 実行は固定テストと同じランナー・同じ受け入れ条件（境界の実測 VERIFIED と `accept_container_test_boundary`、依存は ADR-014）。
   （**廃止**: 今は `accept_static_container_boundary` と `accept_target_test_execution` の両方が要る。ADR-028）
   同じ隔離オプション（ネットワークなし・読み取り専用・権限なし・nobody）と合言葉付きの固定実行スクリプトを使い、
   開始ディレクトリだけを固定値 `security_tests` に変える（`tests` / `security_tests` 以外は例外。対象のデータから組み立てない）。
4. 1 回分の読み方: 合言葉付きの結果が無い・実行 0 件・スキップ・expectedFailure・想定外の成功のいずれか → unknown、
   失敗またはエラー 1 件以上 → failed、全件合格 → passed。候補の実行件数が元と異なれば候補は unknown。
5. マニフェスト: `security_tests/` 配下の (パス, sha256) のダイジェスト。無ければ空文字。
6. 判定（`verify()`、`repro_present` が真のときだけ）:

| 元の再現 | 候補の再現 | 追加される理由 | 対象が元の検査に無い場合の結果 | 対象が元の検査にある場合の結果（対象は候補で解消） |
|---|---|---|---|---|
| failed | passed | なし（直った根拠） | pass（`target_not_in_baseline` を付けない）。**AL-072 の後は unknown（`repro_only_in_process`）** | pass |
| passed | passed | `repro_does_not_reproduce` | unknown | unknown |
| passed | failed | `repro_does_not_reproduce`, `repro_still_fails` | fail | fail |
| failed | failed | `repro_still_fails` | fail | fail |
| unknown を含む | passed / unknown | `repro_unknown`（元が passed なら `repro_does_not_reproduce` も） | unknown | unknown |
| unknown | failed | `repro_unknown`, `repro_still_fails` | fail | fail |
| マニフェスト不一致または空 | — | `repro_manifest_mismatch` | fail | fail |

   固定テスト（元・候補とも合格）、新規指摘、検査完了、差分承認、対象の残存の条件は従来どおり。どれか 1 つでも確定的な不合格理由があれば fail。
7. 監査: `repair.repro_tests` に元・候補の結果の種類と元の実行件数だけを記録（テストの内容・出力は残さない）。

## 試験
| ファイル | 件数 | マーカー | 内容 |
|---|---|---|---|
| tests/unit/test_repro_verification.py | 36 | safety | 真理値表（外部の指摘 9 通り・対象あり 9 通り）、対象残存は再現テスト合格でも fail、マニフェスト不一致・空は fail、固定テスト・新規指摘・未承認は従来どおり、再現テストなし・`repro_present=False` は従来どおり、既定値の後方互換 |
| tests/unit/test_repro_runner.py | 29 | safety | 開始ディレクトリは固定値だけ、結果の読み方 9 通り、件数比較、合言葉・重複・負数・偽の出力の拒否、マニフェスト、無効・未準備・非対応ランナーは unknown、docker の代役で同じ隔離オプションと固定スクリプトを確認、`security_tests/` を変える差分（大文字小文字・ヘッダー食い違いを含む）の拒否 |
| tests/integration/test_verify_worker_repro.py | 17 | safety | API・ワーカー経由: 外部の指摘相当で failed→passed は verified、元で合格は unknown、候補で失敗は fail、unknown 3 通り、固定テスト失敗は fail、再現テスト非対応ランナー・テスト実行の未受け入れは unknown、対象ありでも両方の条件、承認時の `forbidden_path`、docker の代役を通した件数比較（同数 pass・少ない/多い unknown）、再現テストが無いプロジェクトは従来どおり |
| tests/security/test_repro_docker.py | 6 | なし（docker 必須） | 実コンテナ: 元で失敗・候補で合格 → pass、直していない候補 → fail、候補側の偽装 4 種 → pass にならない |

既存の試験は変更していない。

### 実コンテナの結果（この環境、docker 29.9.3、固定イメージ python:3.13-slim `sha256:168d3a5d…`）
合成プロジェクト: HTML を返す関数 `render` と、生の `<` が残らないことを確かめる再現テスト 2 件、`render` を使わない固定テスト 1 件。

| 候補 | 再現テストの結果（件数） | 判定 |
|---|---|---|
| 元（脆弱） | failed（2 件中 failure 1） | — |
| `html.escape` で修正 | passed（2 件） | pass |
| 修正なし | failed（2 件中 failure 1） | fail |
| 読み込み時に SkipTest（文字列連結で禁止語を回避） | unknown（スキップ） | unknown |
| 読み込み時に `os._exit(0)` | unknown（合言葉付きの結果なし） | unknown |
| 偽の「Ran 2 tests / OK」を出して `SystemExit(0)` | 1 回分は failed（読み込みエラー 1 件）→ 件数不一致で unknown | unknown |
| 呼び出し時に SkipTest | unknown（スキップ） | unknown |

固定テストは全候補で passed（偽装が `render` を含む `app` だけに入っているため）。1 回の実行は約 1 秒（この環境）。

### 検出力確認（ミューテーション、実施後に元へ戻した）
- 「再現テストで直った場合だけ `target_not_in_baseline` を外す」条件を外す → 11 件失敗。
- スキップ・expectedFailure・想定外の成功を unknown にする判定を外す → 6 件失敗（実コンテナの呼び出し時 SkipTest を含む）。
- 候補の件数比較を外す → 3 件失敗。
- `repro_does_not_reproduce` を外す → 7 件失敗。
- 再現テストのマニフェスト比較を外す → 5 件失敗。
- 禁止パス（`FORBIDDEN_PREFIXES` と大文字小文字を問わない判定の両方）を外す → 7 件失敗。片方だけ外しても、もう片方で拒否される。

## 実測
- AL-045 の試験 88 件: 18.62 秒（実コンテナ 6 件を含む）。
- 全体: `scripts/check-python.sh` 1109 passed / 1 skipped（Trivy の DB 取得がこの環境で失敗。safety マーカーではない）、
  "safety tests: no skips"、170.26 秒。ruff check / format --check、mypy 成功。

## ADR-020 との差分（レビューで確認してほしい点）
- ADR-020 §3 は「マニフェストが一致しない場合は判定材料にしない（unknown）」と書くが、実装は fail（`repro_manifest_mismatch`）。
  `security_tests/` は差分の禁止パスなので、不一致は禁止パスの回避を示す。固定テストの `manifest_mismatch` と同じ扱いにした。どちらも verified にはならない。
- 対象が元の検査に無い場合でも、候補で再現テストが失敗すれば fail（`target_not_in_baseline` と `repro_still_fails`）。再現テストが穴の残存を示すため。

## 既知の制限
- 再現テストの強さはテストの書き方による（弱い再現テストは直っていない修正を通す）。
- 再現テストは対象コードと同じプロセスで動く。実行スクリプトに合わせて作り込んだ攻撃（テスト中かどうかを見て振る舞いを変える、
  アサーションを差し替える等）は原理的に防げない（ADR-013 の残リスク、[redteam-inputs.md](redteam-inputs.md) §3）。
- 元の再現テストが読み込みエラーで失敗する書き方（1 件として数えられる）では、候補の件数と一致せず unknown になる。
- 対象はリポジトリ直下の `security_tests/` だけ（unittest の探索規則に従い、サブディレクトリは `__init__.py` のあるものだけ）。他の場所のテストは対象外。
- 取り込んだ外部の指摘（ADR-020 §2）との結合は、指摘の指紋が元の検査に出ないことで「外部の指摘相当」とした（SARIF 取り込みは別 Issue）。

## 2026-12-03 の時点との違い（AL-123 で追記。コードは `51e684d` で確かめた）
1. **外部の指摘の判定（AL-072、ADR-026 Q2、ADR-020 の 2026-12-02 の改定）**: 対象が元の検査に無く、直った根拠が同じプロセスの再現テスト
   （元で失敗・候補で合格）だけなら、理由 `repro_only_in_process` を付けて unknown にする（`packages/core/src/aegis_core/verification.py` の `verify`）。
   同じプロセスのテストは実行スクリプトに合わせて偽装できるため（AL-071 の実験 E1）。上の判定表の 1 行目の「対象が元の検査に無い場合」の欄は、
   今は unknown。他の行と「対象が元の検査にある場合」の欄は変わらない。試験: `tests/unit/test_repro_only_in_process.py`。
2. **ホスト判定の再現テスト（AL-073、P1・REVIEW）**: 判定をコンテナの外で行う形式の再現テストが元で不一致・候補で全件一致なら、外部の指摘でも
   直った根拠にでき、verified になりうる（同じファイルの `host_fixed`）。この経路は以前は設定なしで有効だった（AI レビュー G6-F5）。
   **AL-122**（2026-12-03 統合、再レビュー待ち。ADR-020 の決定の条件 2）で、設定 `accept_host_judged_repro`（既定は無効）の後ろに置いた。
3. **受け入れ設定**: `accept_container_test_boundary` は廃止し、`accept_static_container_boundary` と `accept_target_test_execution` に分けた（ADR-028、AL-075）。
4. **テストの実行**: `python -I -B`（AL-057）。
5. Issue の受入基準 1 は、2026-12-01 時点の動作を確かめたもの。今の動作は上の 1 のとおりで、AL-045.md に注を付けた。
