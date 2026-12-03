# ADR-007 検査ツールの固定版と取り込み方式

- 状態: 修正つきで採用（2026-12-03、ADR-034 の AI レビュー）
- 日付: 2026-11-30
- 関連: AL-001, NFR08, T22, FR04〜FR07, ADR-003
- 機械可読版: [config/scanners.lock.json](../../config/scanners.lock.json)

## 背景
04-references では Semgrep CE / Trivy / Gitleaks / ZAP 受動検査が「候補」に留まり、版・ダイジェスト・出力形式が未定だった。

## 検証方法（2026-11-30 実施）
- 環境: linux/amd64、Ubuntu 24.04、Docker 29.9.3（cgroup v1）。他 OS は未検証。
- 各ツールの公式コンテナイメージを取得しダイジェストを記録。
- 検証用の合成ファイル（`subprocess.call(..., shell=True)` を含む Python 1 ファイル、乱数生成したダミー GitHub PAT 形式文字列、`requests==2.19.0` の requirements.txt）で実行し JSON 出力を確認。合成ファイルはリポジトリに入れていない（ダミー秘密値はテスト実行時に生成する方針。ADR-009 参照）。
- 実行条件は `--network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --cpus 2 --memory 4g`、入力は読み取り専用マウント。

## 結果
| ツール | 版 | イメージダイジェスト | ライセンス（確認元） | 出力 | 隔離条件での動作 |
|---|---|---|---|---|---|
| Semgrep CE | 1.187.0 | `sha256:0c8dfa7a…3e062` | LGPL-2.1-or-later（wheel METADATA） | `--json`。`results[].check_id/path/start/end`、`version` | 成功（1 件検出） |
| Trivy | 0.76.2 | `sha256:8f6bb947…768fb` | Apache-2.0（Go モジュール LICENSE） | `fs --format json`、SchemaVersion 2 | DB を事前取得後 `--skip-db-update --offline-scan` で成功（5 件） |
| Gitleaks | 8.30.1 | `sha256:c00b6bd0…bbb7f` | MIT（Go モジュール LICENSE） | `dir -f json`。RuleID/File/StartLine/Fingerprint | 成功（1 件、`--redact` で値は出力されず） |
| ZAP | 2.17.1 | `sha256:d0fa70b1…437c` | Apache-2.0＋同梱物に GPL-2.0/LGPL-3.0/OFL 等（イメージ内 /zap/license） | 未検証 | 起動版確認のみ |

ダイジェスト全文は lock ファイルを正とする。

## 決定
1. 上記の版とイメージダイジェストで固定する。タグではなくダイジェストで実行する。更新は ADR 追記と契約テスト再実行を条件とする。
2. Semgrep
   - `--metrics=off --disable-version-check` を必須。既定ではメトリクス送信があるため。
   - ルールはリポジトリ内に固定したローカルルールのみ。Semgrep Registry のルールは別ライセンス（Semgrep Rules License）のため MVP では使わない。
   - JSON の `extra.lines`（ソース行）は保存しない。今回の版では未ログイン時 `"requires login"` だが、版により実コード行が入りうる。
3. Trivy
   - 脆弱性 DB は信頼済み管理工程だけが取得し、検査コンテナには読み取り専用スナップショットとして渡す（検査はネットワークなし）。
   - DB の `metadata.json` の `UpdatedAt`/`NextUpdate` を `scanner_runs.db_updated_at` に記録し、鮮度判定に使う（T05）。
4. Gitleaks
   - `--redact`（100%）を必須。`--redact=N` は値の先頭を出力するため禁止（実測で先頭 30 文字が出力された）。
   - アダプターは `Secret`/`Match` フィールドを出力設定にかかわらず破棄する（多重防御。FR06/T06）。
5. ZAP は AL-009（VM 境界の検証）完了まで無効。automation アドオンが beta-0.62.0、pscan が alpha-0.6.0 である点を AL-015 で再評価する。

## 未確認事項（リリース前に解消が必要）
- 全ツール: ライセンスはメタデータ確認のみ。法務確認、同梱依存の全ライセンス一覧、配布形態（イメージを再配布しない前提）の確認は未実施 → `license_status` が `confirmed_metadata_only`/`unconfirmed` の間は配布判定不可（T22）。
- Trivy 脆弱性 DB のデータライセンスと利用条件。
- ZAP の受動検査のみで通信範囲を固定できるか（AL-015）。
- macOS / Windows / arm64 での動作。
- 1 万行規模での所要時間（NFR09, AL-029）。今回の検証は小規模合成ファイルのみで、性能値は未計測。

## 決定（2026-12-03、ADR-034 の AI レビュー。人間のレビューではない）
P0 の AI レビュー（[記録](../review/P0-ai-review-2026-12-03.md) §3、[ADR-034](ADR-034-ai-review-for-p0.md) 条件 7）の推奨に従い、次の修正をつけて採用する。番号つきの項目は規範（守るべき決まり）で、元の決定と食い違う所はこちらが優先する。各項目に、2026-12-03 にコードで確かめた状態と、直す Issue を書く。

1. **決定 5 を置き換える**: ZAP の受動検査の結果は、動的検査の境界（`dynamic_vm` または ADR-024 のコンテナラボ `dynamic_container`）が
   VERIFIED のときだけ取り込む。今の版は ZAP を起動するコードを持たず、取り込み（`aegis_adapters.passive_http`）は API・CLI から呼ばれない。
   - 状態: 満たしている（`config/scanners.lock.json` の ZAP の `notes`、`packages/adapters/src/aegis_adapters/passive_http.py`。AL-078）。
2. **2026-11-30 の後に足した検査器の引数を必須とする**。外すときは、この ADR か関係する ADR への追記が要る。
   - Semgrep: `--x-ignore-semgrepignore-files`、`--max-target-bytes=1000000`（ADR-030 案 C。`semgrep.py`）。
   - Gitleaks: `--ignore-gitleaks-allow`、`--gitleaks-ignore-path /aegis-no-ignore`、固定の設定 `rules/gitleaks-aegis-v1.toml` を
     環境変数 `GITLEAKS_CONFIG_TOML` で渡す（AL-092。`gitleaks.py`）。
   - Trivy: 依存ファイルと結果の照合（AL-092。lock の `notes`）。
   - Bandit・Opengrep: ADR-017・ADR-019 と lock の `required_flags` を正とする。
   - 状態: コードは満たしている。Semgrep・Bandit・Opengrep は lock の `required_flags` とコードの一致を契約試験で確かめる
     （`tests/contract/test_semgrep_adapter.py`・`test_bandit_adapter.py`・`test_opengrep_adapter.py`）。
     **未達**: lock の Gitleaks の `required_flags` に上の 2 つの引数が無く（`notes` に固定の設定だけがある）、Gitleaks には lock と引数を
     照合する契約試験が無い。AL-123 は文書だけを直す範囲のため lock を変えていない。直す Issue は **AL-125**（TODO）。
3. 検査器は非 root・検査器ごとの資源の上限・`--pull never` で動かす（ADR-009 の決定に記す）。
4. 「未確認事項」のライセンスの法務確認と Trivy の脆弱性 DB のデータライセンスは、未解決のままリリースを止める条件として残す
   （T22、`license_status`）。この採用は配布してよいという判断ではない。

採否の判断はレビュー用エージェントの推奨を AI が記録したもので、人間のレビューではない（ADR-034 条件 6）。修正の Issue が統合された後も、別の新しい文脈のエージェントの再レビュー（ADR-034 条件 4）が済むまで、その項目を「満たした」とは確定しない。
