# ADR-017 2 つ目の静的解析器（Bandit）と、公開ルール集の利用可否

- 状態: 提案（レビュー待ち・実装済み。既定無効）
- 日付: 2026-11-30
- 関連: FR04, NFR08, T04, T22, ADR-003, ADR-007, ADR-009
- 機械可読版: [config/scanners.lock.json](../../config/scanners.lock.json)（`bandit` 項目）
- 証跡: [docs/evidence/bandit-adapter.md](../evidence/bandit-adapter.md)

## 背景
静的検出は Semgrep CE（リポジトリ固定のローカルルール）と Gitleaks の 2 本で、
保留データでの再現率は 0.465（検出可能のみ 0.565）にとどまる（[benchmark-heldout.md](../evidence/benchmark-heldout.md)）。
Semgrep とは独立に開発された 2 つ目の解析器を加えて再現率を上げられるか、また既存の公開ルール集を
Apache-2.0 の OSS 製品（利用者の手元で動く）で使えるかを調べた。法務確認ではない（下記「未確認事項」）。

## 1. ライセンス調査（一次資料、2026-11-30 取得）

| 候補 | 一次資料 | ライセンス | 製品での利用・同梱 | 判断 |
|---|---|---|---|---|
| Semgrep Registry / `semgrep/semgrep-rules` | リポジトリの `LICENSE`（"Semgrep Rules License v1.0. For more details, visit https://semgrep.dev/legal/rules-license"）と同ページ（最終更新 2024-12-13） | Semgrep Rules License v1.0（OSI 承認なし） | 許諾は「自社の内部業務目的」の利用に限られ、「ルールを配布すること、他者にサービスとして提供すること」を許さない。非サブライセンス・非譲渡。違反時は自動終了 | **使わない**（同梱・再配布・製品からの取得のいずれも不可。ADR-007 を維持） |
| Opengrep（エンジン） | `opengrep/opengrep` の `LICENSE` | LGPL-2.1 | Semgrep CE と同じく別プロセス（コンテナ）として実行するなら利用可。エンジンを置き換える価値は今回の目的（独立した検出系の追加）と異なる | 今回は対象外（ルールの問題が残る） |
| Opengrep のルール（`opengrep/opengrep-rules`） | 同リポジトリの `LICENSE` と `README.md` | LGPL-2.1 に "Commons Clause" License Condition v1.0 を付加（Licensor: Semgrep, Inc.。旧 semgrep-rules の条件を引き継いだフォーク）。README は "These rules are intended for research, testing & benchmarking." | Commons Clause は「有償で（ホスティング・コンサルティング・支援を含む）、価値が実質的にルールの機能に由来する製品・サービスを第三者に提供する権利」を与えない。同梱すると、この条件の通知を付けて配布し、利用者にも制約を課すことになる（OSI の定義と両立しない） | **同梱しない**。製品と配布先の利用者の自由を Apache-2.0 より狭めるため |
| Bandit（PyCQA） | `PyCQA/bandit` の `LICENSE`、PyPI JSON の `info.license` | Apache-2.0 | 利用・改変・再配布可（著作権表示と LICENSE/NOTICE の保持）。製品はイメージを再配布せず、管理工程で PyPI の wheel から作る | **採用（既定無効）** |
| Bandit の依存（イメージ内） | 各 wheel の METADATA | PyYAML MIT、stevedore Apache-2.0、rich MIT、markdown-it-py MIT、mdurl MIT、Pygments BSD-2-Clause | 同上（いずれも許容的） | 採用に支障なし |
| Ruff の `S` ルール（flake8-bandit 相当） | `astral-sh/ruff` の `LICENSE`（MIT）、`tylerwince/flake8-bandit` の `LICENSE`（MIT, Copyright (c) 2017 Tyler Wince） | MIT | 利用・再配布可。ただし Bandit のチェックの再実装であり、Bandit に対する「独立した」検出系ではない | 将来の候補（Bandit と同系統のため今回は Bandit 本体を選んだ） |
| CodeQL のクエリ（`github/codeql`） | 同リポジトリの `LICENSE` | MIT | クエリ自体は再配布可。ただし実行には CodeQL CLI が必要 | 単独では使えない |
| CodeQL CLI | `github/codeql-cli-binaries` の `LICENSE.md`（GitHub CodeQL Terms and Conditions） | 独自規約 | 許可は学術研究・デモ・OSI クエリの試験と、**OSI ライセンスのコードベース**に対する解析に限る。自動解析・CI・CD でのデータベース生成は GitHub.com 上の OSS に限る。非 OSS コード（例: 非公開リポジトリ）での利用、配布・貸与・ホスティング提供を禁止（GitHub Advanced Security の有償契約がある場合を除く） | **使わない**。AEGIS は利用者の非公開・ローカルのアプリを定期的に自動検査するため条件を満たさない |
| Pysa（`facebook/pyre-check`） | 同リポジトリの `LICENSE` | MIT | 利用・再配布可 | 将来の候補。Pyre の型検査環境と対象ごとの設定・taint モデルが要り、固定イメージでの使い捨て実行に載せる設計が別途必要 |

要点:
- **ライセンス上問題なく同梱・実行できる**のは Bandit（Apache-2.0）、Ruff（MIT）、Pysa（MIT）、CodeQL のクエリ本文（MIT）。
- **使えない**のは Semgrep Registry / semgrep-rules（内部業務目的のみ・配布禁止・サービス提供禁止）、CodeQL CLI（非 OSS コードでの利用・自動解析・再配布を禁止）。
- **使わない方がよい**のは Opengrep のルール（Commons Clause で「販売」を禁じ、目的も研究・試験・ベンチマークとされる）。

リスク:
- Semgrep のルールを参考に AEGIS 独自ルールを書く場合も、ルール本文の複製・翻案にならないよう注意が要る（独自に一から書く。チーム A のルール拡張にも同じ）。
- Bandit の公式コンテナイメージは無い。第三者が作ったイメージは使わず、固定基底と固定 wheel から自前で作る（§3）。
- 今回の確認はライセンス文面とパッケージのメタデータのみ。`license_status` は `confirmed_metadata_only`（配布判定不可、T22）。

## 2. 決定
1. 2 つ目の静的解析器として **Bandit 1.9.4** をアダプター（`aegis_adapters.bandit`）として加える。
   rule_namespace は `bandit`、rule_id は `bandit.<test id>`（例 `bandit.B602`）。
2. **既定は無効**（`config.toml` の `enable_bandit = true` で有効）。有効にすると `python-static-v1` の検査と、
   修正の再検証（`verify-run` の既定検査器）の両方に加わる。
   - 理由（実測、[証跡](../evidence/bandit-adapter.md)）: 開発セットでは再現率 0.588 → 0.701 だが、採用 id の選定に開発セットを使っており楽観的。
     **保留データでは再現率は変わらず（0.465 → 0.465）、適合率は 0.976 → 0.870 に下がった**。同じ箇所を Semgrep/Gitleaks と二重に指摘する件数も多い（開発 65 件、保留 20 件）。
     AEGIS 自身（apps/・packages/）では採用 id で 1 件、誤検出。
   - 再検証にも加えるのは、Bandit の指摘を対象にした修正で、対象が候補に残っているか・差分で増えた指摘がないかを確かめるため（加えないと確かめずに判定してしまう）。
3. Semgrep Registry、semgrep-rules、Opengrep のルール、CodeQL CLI は使わない（§1）。

## 3. 実行と固定（ADR-007 / ADR-009 と同じ境界）
- イメージ: `infra/scanners/bandit/Dockerfile` を `infra/scanners/bandit/build.sh` で**管理工程で 1 回だけ**作る（検査ごとには作らない）。
  - 基底 `python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`（python:3.13-slim、AL-038 と同じ）。
  - `requirements.txt` に bandit 1.9.4 と推移的依存 6 個を版と sha256 で固定（`uv pip compile --generate-hashes`）。
  - ホストの pip で wheel だけを `--require-hashes --only-binary :all: --no-deps` で取得し、ビルドは `--network none`、
    コンテナ内でも `--no-index --require-hashes --no-deps --no-compile` で再検証して導入。`USER 65534:65534`、`ENTRYPOINT python -I -m bandit`。
  - 再現性: `SOURCE_DATE_EPOCH=0` と `rewrite-timestamp=true`、`.pyc` を作らない。この環境で 2 回ビルドし同じダイジェスト
    `sha256:8dc4516364f5f669b573974d15cec956830cdb8c2fd5d79d2709fb9fb9a84bcf` を得た（buildx 0.39.0、Docker 29.9.3、containerd snapshotter）。
    BuildKit の版や基盤が違うとダイジェストが変わりうる。変わった場合はアダプターが実行できず（`--pull never`）、Bandit は error → run は partial になる。
- 実行: `aegis-local/bandit@sha256:8dc4…`（ダイジェスト参照）を `--pull never --network none --read-only --tmpfs /tmp --cap-drop ALL
  --security-opt no-new-privileges --user 65534:65534 --pids-limit 128 --memory 1g --cpus 2`、スナップショットは読み取り専用マウント。
- 固定引数: `-r /input -f json -q --ignore-nosec --ini /dev/null --exit-zero -x /aegis-no-exclude -t <採用 id>`。
  - `--ignore-nosec`: 対象コード内の `# nosec` で指摘を消せない。
  - `--ini /dev/null`: 明示すると対象内の `.bandit` を探さない（探すと対象の設定でテストを外せる。2 つあると Bandit が終了コード 2 で止まる）。
  - `-c` は渡さない（`pyproject.toml` の `[tool.bandit]` は `-c` で明示したときだけ読まれる。ソースで確認）。
  - `-x /aegis-no-exclude`: Bandit 既定の除外（`.git`, `.tox`, `*.egg` などの名前を含むパス）を無効化し、そこへ置いたコードも検査する。
  - いずれも docker 試験（赤チーム）で、外すと失敗することを確認済み。
- 出力: JSON の `code`（ソース行）、`issue_text`（B105 では文字列リテラル＝秘密値そのものを含む）、`more_info` は読まない。
  safe_summary は id ごとの固定の英文 1 行。パスは `/input/` を外して正規化（`..` は拒否）。evidence digest は他アダプターと同じ方式。
- 検査不能を合格にしない:
  - 終了コード 0 以外（イメージ欠落 125 等）・JSON 不正は error。
  - `errors`（構文解析できないファイル）があれば partial。
  - **Bandit は読めないディレクトリを黙って飛ばし、0 件の success を返す**（実測）。そのため、スナップショット内の `.py`/`.pyw`
    （シンボリックリンクを除く）と、Bandit が `metrics`/`errors` で処理を報告したファイルを突き合わせ、欠けがあれば partial にする。

## 4. 採用する Bandit テスト id
採用（30）: B102, B105, B106, B107, B201, B202, B301, B302, B307, B313–B319, B323, B324, B501, B506, B602, B605, B608, B609, B610, B611, B614, B701, B703, B704。
B602/B605 は Bandit が「固定文字列のコマンド」と判断した（重大度 LOW）ものを除く。

採用しない（理由）:
- B101 assert、B110/B112 try-except-pass/continue、B113 timeout なし: セキュリティ上の脆弱性ではなく品質指摘。
- B104 全インターフェースへの bind、B108 一時ディレクトリ: 開発セットで各 24 件すべて誤検出。
- B311 random: 開発セットで正解 4 / 誤検出 9。乱数の用途（秘密値か）を判断できない。
- B4xx import 系（B403/B404/B406 等）、B603/B606 シェルなしの subprocess、B607 部分パス: 呼び出しの存在だけで、入力の経路を見ない。
- B310 urlopen、B601 paramiko、B604 shell=True の他関数、B702 mako 使用: 入力経路を問わない汎用の呼び出し検出。
- B308 mark_safe: B703 と同じ箇所を二重に指摘する。
- B103, B303–B306, B312, B321, B502–B505, B507–B509, B612, B613, B615: 説明テンプレートを用意しておらず、正解データにも該当がないため今回は見送り（後で追加可）。
各 id の分類・固定要約は `aegis_adapters/bandit.py`、説明は `config/explanations/bandit-v1.json`（日本語、禁止語検査済み）。

## 5. 結果（要約。詳細は証跡）
| | 適合率 | 再現率 | 再現率（検出可能のみ） |
|---|---|---|---|
| 開発セット Semgrep+Gitleaks | 0.846 | 0.588 | 0.743 |
| 開発セット +Bandit | 0.810 | 0.701 | 0.886 |
| 保留データ Semgrep+Gitleaks | 0.976 | 0.465 | 0.565 |
| 保留データ +Bandit | 0.870 | 0.465 | 0.565 |

## 未確認事項
- 法務確認（全候補）。Bandit イメージは再配布しない前提（利用者が build.sh で作る）。
- 他プラットフォーム（arm64、macOS、Windows）でのビルドの再現性とダイジェスト。
- 異なるスキャナーが同じ箇所を指摘したときの統合（現状は別の指摘として 2 件表示される）。
- Pysa / Ruff の追加評価。
