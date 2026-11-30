# Bandit アダプター（2 つ目の静的解析器）の記録（2026-11-30）

- 設計: [ADR-017](../adr/ADR-017-additional-sast-and-rule-licenses.md)（提案・レビュー待ち）。ライセンス調査の結果も ADR-017 §1。
- 実装: `packages/adapters/src/aegis_adapters/bandit.py`、`infra/scanners/bandit/`（Dockerfile・requirements.txt・build.sh）、
  `config/explanations/bandit-v1.json`（説明 30 件）、`config/scanners.lock.json`（`bandit`）、
  `apps/api/src/aegis_api/settings.py`（`enable_bandit`、既定 false）、`scan_worker.scanners_for_profile`、
  `routes/repairs._default_verify_scanners`、`cli.py`、`scripts/benchmark_oss.py`（`--with-bandit`）
- **結論: 既定は無効。** 保留データで再現率が上がらず、適合率が下がったため（§4）。

## 1. 版・イメージ・フラグ
| 項目 | 値 |
|---|---|
| Bandit | 1.9.4（PyPI、wheel sha256 `f89ffa66…6f8e`、2026-02-25 公開）Apache-2.0 |
| 依存 | PyYAML 6.0.4 (MIT), stevedore 5.10.0 (Apache-2.0), rich 15.0.0 (MIT), markdown-it-py 4.3.0 (MIT), mdurl 0.1.2 (MIT), Pygments 2.21.0 (BSD-2-Clause) — wheel METADATA で確認 |
| 基底イメージ | `python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`（python:3.13-slim、Python 3.13.18） |
| 作ったイメージ | `aegis-local/bandit:1.9.4` = `sha256:8dc4516364f5f669b573974d15cec956830cdb8c2fd5d79d2709fb9fb9a84bcf` |
| ビルド環境 | Docker 29.9.3、buildx v0.39.0、containerd snapshotter、linux/amd64、pip 24.0（ホスト側の wheel 取得）、uv 0.11.32（要件の固定） |
| 実行引数 | `-r /input -f json -q --ignore-nosec --ini /dev/null --exit-zero -x /aegis-no-exclude -t <採用 30 id>` |
| 隔離 | `--pull never --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --env HOME=/tmp --pids-limit 128 --memory 1g --cpus 2`、入力は読み取り専用 |

再現手順:
```
infra/scanners/bandit/build.sh          # 管理工程で 1 回。最後にダイジェストを表示
# config.toml に enable_bandit = true
uv run pytest tests/contract/test_bandit_adapter.py tests/unit/test_bandit_wiring.py tests/integration/test_bandit_docker.py
```
- ビルドの再現性: 中間キャッシュを削除（`docker buildx prune -af`）して 2 回ビルドし、同じダイジェストになることを確認。
  最初の版は `.pyc` と stevedore のキャッシュ（`/root/.cache/python-entrypoints`）が毎回変わり再現しなかったため、
  `PYTHONDONTWRITEBYTECODE=1`・`--no-compile`・キャッシュ削除を加えた。
- ビルド中に `pip` がコンテナ内から PyPI へ出ると、この環境ではプロキシの CA を信頼できず失敗した。
  そのため wheel はホストで `--require-hashes` 付きで取得し、ビルド自体は `--network none` で行う形にした（取得元はハッシュで固定）。

## 2. 写像
- rule_id `bandit.<test id>`、rule_namespace `bandit`、kind static。重大度・確信度は Bandit の `issue_severity`/`issue_confidence`（HIGH/MEDIUM/LOW）をそのまま使う。
- 分類: 秘密（B105–B107, B324）、設定（B201）、通信（B323, B501）、入口の守り（その他）。固定の英文要約。一覧は ADR-017 §4。
- 読まない: `code`、`issue_text`（B105 は "Possible hardcoded password: '<値>'" の形で値を含む）、`more_info`。
- 除外: 採用外の id、B602/B605 の重大度 LOW（Bandit が固定文字列のコマンドと判断したもの）。除外件数は notes に残す。
- 状態: rc≠0・JSON 不正 → error。`errors` あり、またはスナップショットの `.py`/`.pyw` のうち Bandit が処理を報告しなかったものがある → partial。

## 3. 試験
| ファイル | 件数 | 内容 |
|---|---|---|
| tests/contract/test_bandit_adapter.py（safety、Docker 不要） | 26 | 記録済み実出力（`fixtures/expected/bandit-1.9.4-semgrep-cases.json`）の写像、`code`/`issue_text`/`more_info` に秘密を仕込んでも観測に出ない、採用外 id の破棄、固定文字列のシェル起動の除外、パス正規化と `..` 拒否、errors で partial、未報告ファイルで partial（`.pyw` 含む、シンボリックリンクは数えない）、rc≠0・JSON 不正で error（5 種）、実行器の例外で error、固定引数（`--ignore-nosec`・`--ini /dev/null`・`-x`・`-t`、`-c`/`-b`/`-s` なし、対象パスを引数に展開しない）、隔離フラグ、決定性、騒がしい id を採用しない、全採用 id に分類・要約・説明テンプレート（分類一致）、lock との一致、ビルド入力の固定 |
| tests/unit/test_bandit_wiring.py（safety） | 4 | `enable_bandit` の既定 false・型検査、無効時は従来の 3 検査器、有効時は Bandit を追加、再検証の検査器も同じ設定に従う |
| tests/integration/test_bandit_docker.py（Docker とイメージが必要、無ければ SKIP。safety ではない） | 7 | `fixtures/semgrep-cases` で期待どおりの 23 件、`# nosec`（3 形式）を無視、対象側の `.bandit`（2 つ）・`pyproject.toml`・`setup.cfg`・`bandit.yaml` を無視、構文エラーのファイルで partial、固定文字列の `os.system` は指摘しない、`.tox`/`x.egg`/`.eggs` 配下も検査、読めないディレクトリで partial |

- 赤チーム試験の有効性: 保護を 1 つずつ外して実行し、失敗することを確認した（`--ignore-nosec` を外す → 4 件失敗、`--ini` を外す → 1 件、`-x` を外す → 1 件、未報告ファイルの突き合わせを外す → 1 件）。
- `scripts/check-python.sh`: 878 passed / 1 skipped（Trivy の DB 取得がこの環境のプロキシで失敗。safety ではない）、safety SKIP なし。
  ruff check / format --check、mypy strict 成功。

## 4. ベンチマーク（`scripts/benchmark_oss.py`、正解・照合方法は既存と同じ）
```
uv run python scripts/benchmark_oss.py --out dev.json                       # Semgrep + Gitleaks
uv run python scripts/benchmark_oss.py --out dev-b.json --with-bandit       # + Bandit
uv run python scripts/benchmark_oss.py --set heldout --out ho.json [--with-bandit]
```
Semgrep 1.187.0（`semgrep-python-v1.yml` はこの作業の基点コミット `cbd3a51` のまま）、Gitleaks 8.30.1、Bandit 1.9.4。
Bandit の id → クラスはスクリプト内 `BANDIT_CLASS`。

### 全体
| セット | 構成 | TP | FP | FN | 重複 | 適合率 | 再現率 | 再現率（検出可能のみ） |
|---|---|---|---|---|---|---|---|---|
| 開発（177 件） | Semgrep+Gitleaks | 104 | 19 | 73 | 0 | 0.846 | 0.588 | 0.743 |
| 開発 | +Bandit | 124 | 29 | 53 | 70 | 0.810 | 0.701 | 0.886 |
| 保留（86 件） | Semgrep+Gitleaks | 40 | 1 | 46 | 2 | 0.976 | 0.465 | 0.565 |
| 保留 | +Bandit | 40 | 6 | 46 | 22 | 0.870 | 0.465 | 0.565 |

- **開発セットの数値は楽観的**: 採用 id の選定（§2、ADR-017 §4）に開発セットでの全 id の実行結果を使った。
- 開発セットの改善はすべて `hardcoded-secret`（TP 44 → 64、FN 25 → 5、FP 9 → 15）。主に PyGoat の dict 内の資格情報・
  パスワード変数（B105）。他クラスの TP は変わらず、FP は sql-injection +3（Semgrep と同じ vulpy の定数整形 2 件と PyGoat 1 件）、weak-password-hash +1。
- 保留データでは TP の増加 0。FP +5: DSVW `dsvw.py:10,13,59`（B314、定数の XML を標準ライブラリで解析。外部実体の解決はなく正解外）、
  lets-be-bad-guys `settings.py:24`（B105、空文字の DB パスワード）、skf `RaceCondition/race.py:40`（B605、日時の連結。Semgrep も同じ FP）。
- 重複（既に別スキャナーが当てた正解への 2 件目）は開発 70、保留 22。製品では別の指摘として 2 件表示される（スキャナー間の統合は未実装）。
- Bandit 単体の、正解に当たった指摘の割合（(TP+重複)/(TP+重複+FP)、Bandit の指摘のみ）: 開発 90/100 = 0.90、保留 20/25 = 0.80。
- 対象別（保留、+Bandit）: dsvw P 1.000→0.700、badguys 1.000→0.889、skf 0.952→0.909、tiredful 1.000→1.000。再現率は全対象で不変。

### AEGIS 自身（apps/・packages/ の .py 85 ファイル、作業中のツリー）
| 構成 | 指摘 | 人手の判定 |
|---|---|---|
| 採用 30 id（製品の設定） | 1 | 誤検出 1（`packages/core/src/aegis_core/states.py:95` B105。`VerificationResult.PASS = "pass"` は状態名）。適合率 0/1 |
| 参考: Bandit 全 id | 30 | すべて誤検出。B404 import subprocess ×10、B603 固定テンプレートの subprocess ×9、B108 コンテナ内 tmpfs 指定の文字列 ×6、B103 検査コンテナが読むための 0o755 ×3、B607 `git` の部分パス ×1、上記 B105 ×1 |

採用しなかった id（B404/B603/B108/B103/B607）が AEGIS 自身の 29 件を占めた。なお AEGIS 自身の CI は Ruff の `S` ルールで同系統の検査を既に行っている。

### 所要時間（参考、この環境）
`fixtures/semgrep-cases`（9 ファイル）約 1.0 秒、AEGIS 自身（85 ファイル）1.65 秒（コンテナ起動を含む）。

## 5. 判断
- 既定で有効にしない。保留データで再現率の改善がなく（0.465 のまま）、適合率が 0.976 → 0.870 に下がり、二重表示も増えるため。
- 有効にする場合（`enable_bandit = true`）は、検査と再検証の両方に加わる。イメージ未作成なら Bandit は error（rc 125）で run は partial（成功扱いにしない）。
- 再現率を上げる次の手（提案のみ）: `hardcoded-secret` 以外の見逃し（xss・path-traversal・other）は Bandit の検出対象外か対象が狭い。
  独立系の追加としては Pysa（MIT、taint）の評価が候補（ADR-017 §1）。

## 既知制限
- 異なるスキャナーが同じ箇所を指摘すると、別の指摘として二重に表示される。
- ダイジェストはこの環境のビルドで固定した。BuildKit の版・アーキテクチャが違うと一致しない可能性がある（一致しなければ Bandit は実行されず partial）。
- B324 は MD5/SHA-1 の用途（パスワード・改ざん検知か、単なるチェックサムか）を区別しない（`usedforsecurity=False` の指定だけを除外する）。
- B105 は名前（password, token, secret 等）で推定する。空文字やハッシュ値のリテラルも指摘する（保留データ・合成フィクスチャで実測）。
- 再検証で、対象の指摘が「元」の検査で再現したかは確かめていない（既存の挙動。Bandit を無効にした後に Bandit 由来の指摘を修正すると、
  対象の残存を確かめないまま判定されうる）。別 Issue として扱う必要がある。
