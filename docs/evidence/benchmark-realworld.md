# 静的検出の実世界評価: 実 CVE の再現率と実コードの誤検出（ベースライン、2026-11-30）

[開発セット](benchmark-detection.md)・[保留データ](benchmark-heldout.md)はどちらも「意図的に脆弱な教材アプリ」だった。
本書は、(1) 公開アドバイザリのある**実在の脆弱性**をどれだけ拾えるか（再現率）と、(2) **意図的に脆弱でない実コード**でどれだけ余計な指摘を出すか（誤検出）を測る。

- 対象コミット `cbd3a513`（ルール・Gitleaks 設定・アダプター・製品コードは未変更）での値であり、並行して進むルール/スキャナー変更の**前のベースライン**である。
- 実 CVE の対象と正解は、**どのスキャナーも実行していない状態で**コミット `23fd10b0` に固定した。以後、正解は変更していない（このセットは最終の未使用テストセットとして扱い、これを見てルールを直さない）。
- 数値はすべて本環境での実測（Semgrep 1.187.0、Gitleaks 8.30.1、Docker 29.9.3）。

## 1. 実 CVE 再現率セット（`--set cve`）

### 1.1 選定規則（コードを読む前に固定）

1. 出典: OSV の PyPI 一括データ（`https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`、2026-11-30 取得）のうち GitHub がレビューした `GHSA-*` レコード。取り下げ済みを除き、公開日 2020-01-01〜2025-12-31。
2. クラス: `database_specific.cwe_ids` のうち対応表に載る最初の CWE で決める（78/77→command-injection、94/95→code-eval、89→sql-injection、502→deserialization（要約に yaml を含めば yaml-load）、918→ssrf、1336→ssti、79→xss、22→path-traversal、347→jwt-verification（jwt に言及するものだけ）、916/328/759→weak-password-hash、798→hardcoded-secret、611→xxe、601→open-redirect、330/338→insecure-random）。対応表は `cve-targets.json` の `cwe_class_map`。
3. 修正コミット: 参照 URL に `https://github.com/<owner>/<repo>/commit/<40桁>` がちょうど 1 つ（1 リポジトリ・1 SHA）あるもの。脆弱なコミット = 修正コミットの第 1 親。
4. 順序: クラスごとに `sha256(GHSA id)` の昇順（AEGIS と無関係な固定の擬似乱順）。クラスはアルファベット順に処理。
5. 各クラスで Q1〜Q4 を満たす先頭 2 件を採る。全体で 1 リポジトリ 1 対象。
   - Q1 修正コミットと親が取得でき、親との差分が実際の修正である。
   - Q2 脆弱なコード（シンク、または欠陥のある検査）が親コミットの Python ソースかサーバー側テンプレートにあり、修正差分から位置を特定できる（JS/TS/Java、依存更新のみ、設定名の変更のみは不可）。
   - Q3 アドバイザリの内容がそのクラスの実例である（CWE を副次的に挙げただけの DoS、パスワード以外のハッシュ用途、セキュリティ検査器の検出漏れなどは不可）。
   - Q4 脆弱なコミットにライセンスファイルがある（ライセンスを記録。第三者コードはリポジトリに置かない）。

除外した候補（規則上の順で先に現れたもの、理由つき。`cve-targets.json` の `skipped_candidates`）:

| クラス | アドバイザリ | リポジトリ | 理由 |
|---|---|---|---|
| code-eval | GHSA-jccx-m9v4-9hwh | parisneo/lollms | Q1: 修正コミットを取得できない（not our ref） |
| hardcoded-secret | GHSA-jwcg-wv5x-vg3g | apache/submarine | Q2: 脆弱なコードが Java |
| insecure-random | GHSA-gh7c-cg3x-pmcr | giampaolo/pyftpdlib | Q1: 参照先が SVN タグの取り込みで、親との修正差分がない |
| open-redirect | GHSA-3pgj-pg6c-r5p7 | oauthlib/oauthlib | Q3: 内容は IPv6 URI による DoS（CWE-601 は 2 番目） |
| open-redirect | GHSA-99pm-ch96-ccp2 | dpgaspar/Flask-AppBuilder | Q2: 参照された修正は設定キー名の変更のみで、脆弱な Host ヘッダー依存の処理は変わっておらず位置を特定できない |
| weak-password-hash | GHSA-32g6-mg92-ghm2 | aws/sagemaker-python-sdk | Q3: MD5 はキャッシュキー用でパスワード用途ではない |

- jwt-verification: 自動条件（CWE-347・jwt 言及・修正コミット 1 件）を満たす候補が 0 件で、このクラスは測れない。
- weak-password-hash: 候補が 2 件しかなく、条件を満たすのは 1 件。

### 1.2 対象（27 アドバイザリ、13 クラス × 2 + 1）

| クラス | 対象（名前） | アドバイザリ | CVE | ライセンス | 正解件数 |
|---|---|---|---|---|---|
| code-eval | langroid | GHSA-22c2-9gwg-mj59 | CVE-2025-46725 | MIT | 1 |
| code-eval | litellm | GHSA-gppg-gqw8-wh9g | CVE-2024-5751 | MIT（enterprise/ 以外） | 1 |
| command-injection | astropy | GHSA-h2x6-5jx5-46hf | CVE-2023-41334 | BSD-3-Clause | 1 |
| command-injection | airflow | GHSA-6pw3-8h9w-32gc | CVE-2022-40127 | Apache-2.0 | 1 |
| deserialization | upsonic | GHSA-rpfv-46xj-5984 | CVE-2025-6279 | MIT | 1 |
| deserialization | rasa | GHSA-cpv4-ggrr-7j9v | CVE-2024-49375 | Apache-2.0 | 4 |
| hardcoded-secret | astrbot | GHSA-4m32-cjv7-f425 | CVE-2025-55449 | AGPL-3.0 | 1 |
| hardcoded-secret | dtale | GHSA-v9q6-fm48-rx74 | CVE-2024-3408 | LGPL-2.1 | 1 |
| insecure-random | fides | GHSA-82vr-5769-6358 | CVE-2023-48224 | Apache-2.0 | 1 |
| insecure-random | passeo | GHSA-mhhf-vgwh-fw9h | CVE-2022-23472 | MIT | 1 |
| open-redirect | jupyter-server | GHSA-9f66-54xg-pc2c | CVE-2020-26275 | BSD-3-Clause | 1 |
| open-redirect | spirit | GHSA-5p9j-w2wx-qx4c | CVE-2022-0869 | MIT | 30 |
| path-traversal | pyload | GHSA-48rp-jc79-2264 | CVE-2025-54802 | AGPL-3.0 | 1 |
| path-traversal | py7zr | GHSA-m8xw-9x5x-6vh3 | CVE-2022-44900 | LGPL-2.1 | 2 |
| sql-injection | llamaindex-duckdb | GHSA-339r-cjv9-x78g | CVE-2024-11958 | MIT | 1 |
| sql-injection | mysql-connector | GHSA-hgjp-83m4-h4fj | CVE-2024-21272 | GPL-2.0 + FOSS 例外 | 2 |
| ssrf | calibre-web | GHSA-h65g-jfqg-2w6m | CVE-2022-0767 | GPL-3.0 | 1 |
| ssrf | langchain-core | GHSA-h9j7-5xvc-qhg5 | CVE-2024-0243 | MIT | 1 |
| ssti | octoprint | GHSA-fwfg-vprh-97ph | CVE-2023-41047 | AGPL-3.0 | 1 |
| ssti | mlflow | GHSA-cxfr-5q3r-2rc2 | CVE-2023-6709 | Apache-2.0 | 1 |
| weak-password-hash | enrocrypt | GHSA-35m5-8cvj-8783 | CVE-2021-39182 | MIT | 1 |
| xss | djangocms-attributes | GHSA-vxcv-4xvf-pc22 | CVE-2024-11406 | BSD-3-Clause | 1 |
| xss | shuup | GHSA-5pcx-vqjp-p34w | CVE-2021-25963 | OSL-3.0 | 10 |
| xxe | peppol-py | GHSA-24hm-wm2h-h8w7 | CVE-2025-66371 | 0BSD 系 | 1 |
| xxe | unstructured | GHSA-32r8-54hf-c9p3 | CVE-2024-46455 | Apache-2.0 | 1 |
| yaml-load | suricata-update | GHSA-7c4h-w765-6pwg | CVE-2018-1000167 | GPL-2.0 | 4 |
| yaml-load | autogluon | GHSA-6h2x-4gjf-jc5w | （CVE なし） | Apache-2.0 | 1 |

リポジトリ・脆弱/修正コミット SHA・CWE・採点範囲（`include`）は `config/benchmark/cve-targets.json`、file:line と根拠は `config/benchmark/ground-truth-cve.json`（73 件、うち検出可能 65 件）。
対象の性質は様々で、教材ではない実プロダクト（Web アプリ、ライブラリ、LLM フレームワーク、ML 基盤、CLI）を含む。関数をまたぐ流れ（rasa の `pickle_load()` ラッパー経由、calibre-web のヘルパー関数、langroid の LLM 出力→`eval`）や、ライブラリ内部の論理欠陥（mysql-connector のプレースホルダ置換）も含まれる。

### 1.3 正解の付け方

- 1 件 = 修正コミットが変更・削除した脆弱なシンク呼び出し（または欠陥のある検査）1 箇所。複数箇所を直したアドバイザリは複数件（spirit 30 件、shuup 10 件など）。このため**アドバイザリ単位の再現率を主指標**とし（そのアドバイザリの正解のどれか 1 件に当たれば検出）、箇所単位の値は併記にとどめる。
- 行: 注入系はシンク呼び出しの行、秘密情報は代入行、局所的なシンクがない検査欠陥は検査の行。
- 検出可能 = パターンまたはテイント規則で原理的に指摘できる（false: Airflow のテンプレート変数の意味、mysql-connector の置換順、langchain の URL 前方一致検査、djangocms の除外キー設定、shuup の共通メッセージ出力 3 件）。
- 照合は開発セットと同じ（同じ対象・パス・クラスで行差 3 以内、1 対 1）。採点範囲は対象ごとの `include`（パッケージのディレクトリ）と共通の除外（`tests/`・`migrations/`・`*.js` 等）。
- **他の指摘は未ラベル**: 実プロダクトの他の箇所の指摘が誤検出かどうかは判定していないため、FP ではなく「未ラベルの指摘件数」として報告する（`unlabeled_findings`）。

### 1.4 方法

```
uv run python scripts/benchmark_oss.py --set cve --fix-check --out /tmp/cve.json
```

- 各対象を脆弱なコミットで浅く取得し、`include` 配下だけの部分集合コミットを作って製品の `export_snapshot` で書き出し、実 `SemgrepScanner` / `GitleaksScanner`（隔離コンテナ）で検査する（保留データと同じ機構）。
- `--fix-check`: 当たった指摘について、修正コミットを同様に検査し、同じ (対象, パス, ルール) の指摘件数が減ったかを見る（行は修正で動くため件数で比べる）。
- 実測: 27 対象 + 修正 10 対象の検査で 8 分 22 秒（取得済みの状態）。2 回実行して TP・未ラベル指摘・修正判定の一覧が完全一致。

### 1.5 結果（凍結した正解に対する値）

| 指標 | 値 |
|---|---|
| **アドバイザリ単位の再現率** | **10/27 = 0.370** |
| アドバイザリ単位（検出可能な正解を含む 23 件） | **10/23 = 0.435** |
| 箇所単位の再現率（73 件） | 13/73 = 0.178 |
| 箇所単位（検出可能 65 件） | 13/65 = 0.200 |
| 未ラベルの指摘（範囲内） | 796 件（範囲内 .py 1,126,163 行 + .html 18,441 行 = 1,144.6 KLOC あたり 0.70 件） |

箇所単位の値は spirit（30 件、全て見逃し）と shuup（10 件、全て見逃し）に強く引きずられる。

クラス別（アドバイザリ単位）:

| クラス | 検出 / 件数 | 当たった対象 | 見逃した対象と理由（コードとルールを確認） |
|---|---|---|---|
| code-eval | 2/2 | langroid, litellm | — |
| yaml-load | 2/2 | suricata-update（4/4 箇所）, autogluon | — |
| insecure-random | 2/2 | fides, passeo | — |
| deserialization | 1/2 | rasa（`pickle.load` の 1/4 箇所） | upsonic: `cloudpickle.loads` はルール外。rasa の `jsonpickle.loads`・`joblib.load` ×2 もルール外 |
| hardcoded-secret | 1/2 | dtale（`app.config["SECRET_KEY"]`） | astrbot: 変数名 `WEBUI_SK` が名前の正規表現（secret/token/api_key 等）に当たらず、Gitleaks も指摘なし |
| sql-injection | 1/2 | llamaindex-duckdb | mysql-connector: ライブラリ内部の置換順の欠陥（検出不能扱い） |
| ssti | 1/2 | mlflow（`jinja2.Environment(...).from_string`） | octoprint: `Environment` のサブクラス定義で、ルールは `Environment(...).from_string` の形だけ |
| command-injection | 0/2 | — | astropy: `subprocess.Popen(args)`（shell なし、プログラム名が引数）でルールは `shell=True` 前提。airflow: Jinja テンプレート変数（検出不能扱い） |
| open-redirect | 0/2 | — | **このクラスのルールが存在しない**（`RULE_CLASS` に該当なし）。spirit の `redirect(request.GET.get("next"))` 30 箇所、jupyter-server の `self.redirect(url)` |
| path-traversal | 0/2 | — | pyload: `os.path.join(dir, request.form 由来)` を変数経由で `open`。ルールは `open(a + b)`・`open(f"...")` の形だけ。py7zr: アーカイブ内パス名（Zip Slip）を扱う規則がない |
| ssrf | 0/2 | — | calibre-web: URL がフォームから別関数 `save_cover_from_url(url)` に渡ってから `requests.get`（関数をまたぐ）。langchain-core: 検出不能扱い |
| xss | 0/2 | — | shuup: Python 側の `%` 書式で入力をメッセージ/`HttpResponse` に埋め込む形の規則がない。djangocms: 検出不能扱い |
| xxe | 0/2 | — | unstructured: 既定設定の `etree.iterparse(file)`（`resolve_entities` 未指定）、peppol-py: `PySaxonProcessor`。ルールは `resolve_entities=True` 明示・`setFeature(..., True)` だけ |
| weak-password-hash | 0/1 | — | enrocrypt: `hashlib.md5(data)`。ルールは引数名に pass/pwd を含む場合だけ |
| jwt-verification | 測定不能 | — | 候補 0 件 |

保留データ（教材アプリ）での検出可能のみの再現率 0.565 に対し、実 CVE ではアドバイザリ単位で 0.435、箇所単位で 0.200 だった。
当たったのは「危険な API を名前で呼ぶ」型（`eval`、`yaml.load`、`pickle.load`、`random.*` の秘密用途、`SECRET_KEY` 直書き、f-string SQL）に限られ、
変数経由・関数をまたぐ流れ、ルールの書き方の変種（`cloudpickle`・`joblib`・サブクラス・既定値の危険）、規則が無いクラス（open-redirect、Zip Slip、Python 側の XSS）は 0 件だった。

### 1.6 修正の検出（`--fix-check`）

当たった 10 アドバイザリ（(パス, ルール) 11 組）のうち、修正コミットで指摘が消えた（件数が減った）のは **8 アドバイザリ（9 組）**。

- 消えた: autogluon、dtale、fides、litellm、mlflow、passeo、rasa（`rasa/utils/io.py` の `pickle.load`）、suricata-update（2 ファイル）。
- 残った: langroid（修正後も入力を `sanitize_command` してから `eval` しており、指摘が残るのは妥当）、llamaindex-duckdb（3→3。検索語はプレースホルダに変わったが、表名・列名・件数を f-string で組み立てる箇所が残るため、ルールは修正前後を区別できない）。

## 2. 実コードでの誤検出（`--set realcode`）

### 2.1 対象と選定規則

| 対象 | 固定コミット | 採点範囲 | 範囲内の行数（非空、.py / .html） |
|---|---|---|---|
| AEGIS Loop 自身 | `cbd3a5133e6e63f3721d307a693037bfcc5b012d` | `apps/api/src/`・`packages/adapters/src/`・`packages/core/src/` | 7,942 / 0 |
| python/pythondotorg（PSF の Django サイト） | `cf5c4ce98b4fd4137afd82c97e96f798ca14220f` | 全体 | 20,143 / 8,548 |
| django/djangoproject.com（DSF の Django サイト） | `049468b2cfa926ea21009d70d5af5450c9a20052` | 全体 | 28,193 / 7,189 |
| pallets/flask（ライブラリ本体） | `49943b5a94413a530761350f04e896f76e8d620e` | `src/flask/` | 7,608 / 0 |

- 規則（検査前に固定）: Python・Django・Flask を保守する団体自身の Web コード（PSF・DSF・Pallets）を、2026-11-30 に `git ls-remote <url> HEAD` で解決した既定ブランチ先頭で固定。AEGIS は本タスク開始時点のコミット。
- 採点範囲: 共通の除外（`tests/`・`test/`・`migrations/`・`tests.py`・`test_*.py`・`*.js`）に加え、`fixtures/`・`static/` ディレクトリ。
- 判定: 全指摘を 1 件ずつ、該当行とデータの出どころ（設定の上書き、サニタイズの有無、入力元）を固定コミットで読んで判定し、`config/benchmark/triage-realcode.json` に (target, path, line, rule_id) で凍結した。
  `true-issue`（プロジェクトに報告する価値がある）/ `acceptable`（ルールの意図どおりの構文だが文脈上許容: 開発用設定、運用者が指定する入力、サニタイズ済み HTML 等）/ `false-positive`（ルールの前提が成り立たない）。
- スクリプトは未判定の指摘があると適合率を出さない（検査不能を合格にしない）。2 回実行して同一の 69 件・未判定 0 件。

### 2.2 結果

| 対象 | 指摘 | true-issue | acceptable | false-positive | 指摘 / KLOC |
|---|---|---|---|---|---|
| AEGIS Loop | 4 | 0 | 1 | 3 | 0.50 |
| pythondotorg | 31 | 0 | 30 | 1 | 1.08 |
| djangoproject.com | 30 | 1 | 28 | 1 | 0.85 |
| flask | 4 | 0 | 4 | 0 | 0.53 |
| **合計** | **69** | **1** | **63** | **5** | **0.87**（79.6 KLOC） |

- 適合率（true-issue のみを正）: **1/69 = 0.014**。
- 適合率（acceptable も正、＝ルールの前提が成り立っている割合）: **64/69 = 0.928**。
- 「本物の誤検出」は 5 件（7%）だが、利用者が直すべき指摘は 69 件中 1 件だった。実コードでは、指摘の大半は「構文としては正しいが文脈上問題ない」もので、利用者の確認負担になる。

ルール別:

| ルール | 件数 | 判定 |
|---|---|---|
| `aegis.html.template-safe-filter` | 51 | すべて acceptable。pythondotorg は MarkupField の描画を `nh3.clean` でサニタイズ済み（`pydotorg/markup.py`）か職員作成の CMS 内容、djangoproject はブログ等の職員作成内容・Sphinx 生成の文書 HTML・その検索見出し・feedparser 経由の RSS 項目 |
| `aegis.python.hardcoded-secret-key` | 7 | false-positive 5（AEGIS `permissions.py:31`・`scanning.py:23`・`scanning.py:29` の列挙値、djangoproject `settings/common.py:283` の関数パス、pythondotorg `resources.py:12` の属性名）、acceptable 1（pythondotorg `settings/base.py:20`、本番で上書きされる開発用既定値）、**true-issue 1（djangoproject `settings/common.py:249`、第三者 API キーのリテラル。他のキーと違い秘密ファイルから読まず本番の `contact/forms.py` が使う。重大度は低い）** |
| `aegis.python.debug-enabled` | 3 | acceptable（開発用設定。pythondotorg の本番設定は `DEBUG = False`） |
| `aegis.python.dynamic-import` / `eval-dynamic` | 5 | acceptable（flask の `--app` 指定モジュールの import、`PYTHONSTARTUP`、`Config.from_pyfile`、pythondotorg の管理コマンド） |
| `aegis.python.subprocess-shell-true` | 1 | acceptable（djangoproject `docs/management/commands/update_docs.py:170`、運用者設定のディレクトリ） |
| `aegis.python.cookie-httponly-off` | 1 | acceptable（AEGIS `routes/session.py:127`、二重送信方式の CSRF Cookie は画面の JS が読む必要がある。セッション Cookie は HttpOnly） |
| Gitleaks `stripe-access-token` | 1 | acceptable（djangoproject `settings/common.py:306`、開発用に明記されたサンドボックスの制限付きキー） |

AEGIS 自身（7.9 KLOC）で本物の問題は 0 件、誤検出 3 件はすべて `hardcoded-secret-key` の「変数名に secret/credential を含む文字列代入」規則が列挙値に当たったもの。

## 3. 見つかった製品上の問題（本タスクでは未修正）

1. **Gitleaks アダプターが特定のルール id で例外終了する（検査不能）**: litellm の検査で `GitleaksScanner.scan` が `UnsafeObservation: observation summary for rule huggingface-access-token contains secrets` を送出した。
   `safe_summary` は `possible {rule_id} secret` で、ルール id `huggingface-access-token`（24 文字）自体が `aegis_core.redaction` の高エントロピー文字列パターン（英数字・`-_` 等 24 文字以上）に一致して「秘密値の混入」と判定される。
   その結果、該当する秘密を含むリポジトリでは Gitleaks の結果が 1 件も得られない（多重防御が正しい観測まで落とす）。24 文字以上の他の Gitleaks ルール id でも同様になりうる（未確認）。
   ベンチマークではこの例外を捕捉して「crashed」と記録し、その対象の Gitleaks 指摘を 0 件として採点を続けた（litellm の正解は Semgrep 側で当たっており、再現率の数値には影響しない）。製品側の扱い（実行が失敗になるか、何が利用者に見えるか）は未確認で、別 Issue として扱う必要がある。
2. **open-redirect のルールが存在しない**: 実 CVE の 2 アドバイザリ・31 箇所が原理的に検出不能。保留データでも同種（`redirect(入力)`）を見逃していた。
3. **規則の形が狭い**: `cloudpickle`/`joblib`/`jsonpickle`、`subprocess` の shell なし（プログラム名が入力）、lxml の既定値、`Environment` サブクラス、変数経由の `open` など、実コードの書き方の変種で外れる（§1.5）。
4. **`hardcoded-secret-key` の名前規則の誤検出**: 実コードの本物の誤検出 5 件すべてがこの規則（列挙値・設定名・関数パス）。

## 4. 制限

- **ラベル付け・判定は 1 人（AI エージェント）**で第三者レビューなし。アドバイザリ本文と修正差分から位置を決めたため、修正が触れていない他の脆弱箇所は正解に含まれない。
- **標本が小さい**: 27 アドバイザリ（クラスあたり 1〜2 件）。クラス別の値は 1 件で 0.5 動く。信頼区間は計算していない。
- 選定規則は「修正コミットがちょうど 1 つ参照されている」レコードに限るため、大きな修正や複数コミットの修正は入りにくい。CWE 付与の誤りは Q3 で除いたが、残りは GitHub の分類に依存する。
- 箇所単位の値は、多数箇所を一括修正したアドバイザリ（spirit 30、shuup 10）に支配される。
- 検査対象は `include`（パッケージのディレクトリ）だけで、リポジトリ全体を製品に登録した場合とは書き出し量・指摘件数が異なる。
- 実 CVE の未ラベル指摘 796 件は判定していない（誤検出率としては使えない）。
- 実コードの判定は「acceptable」と「false-positive」の境界に判断を含む（例: |safe の出どころを職員作成と見なすか）。境界を動かしても true-issue は 1 件のままで、厳格な適合率（0.014）は変わらない。
- 実コード 3 本の選定は「中心的な団体のコード」に偏っており、品質の高いコードでの値である。一般の業務コードでは真の問題も誤検出も多くなりうる。
- `--fix-check` は (パス, ルール) の件数比較で、同じファイルの別の同種指摘が増減すると誤判定しうる。

## 5. 再現手順と変更

```
uv run python scripts/benchmark_oss.py --set cve --fix-check --out /tmp/cve.json
uv run python scripts/benchmark_oss.py --set realcode --out /tmp/realcode.json
```

- `config/benchmark/cve-targets.json`・`ground-truth-cve.json`（スキャナー実行前のコミット `23fd10b0` で凍結）、`config/benchmark/triage-realcode.json`（対象と全 69 件の判定）。
- `scripts/benchmark_oss.py`: `--set cve|realcode`、`--fix-check`、アドバイザリ単位の再現率、修正検出、人手判定との突き合わせ（未判定があれば適合率を出さない）、範囲内の行数、`url: "self"`、書き出しの欠けを製品と同じ `coverage_gaps`（シンボリックリンク等の設計上の除外を除く）で判定、アダプター例外の記録。
  dev/heldout の照合・指標の計算は変更していない。書き出しの欠けの判定は従来 `skipped` 全体を見ていたため、シンボリックリンクを含む対象（litellm）で中止していた点だけが変わる。変更後に保留データを再実行し、benchmark-heldout.md §3 の値（TP 40 / FP 1 / FN 46、重複 2）が再現することを確認した（開発セットは再実行していない）。
- `tests/unit/test_benchmark_metrics.py`: アドバイザリ単位の再現率、修正検出、判定の突き合わせ（未判定・古い判定）、不正な判定値、行数、cve/realcode ファイルの整合性。
- 要件: FR04（静的解析）、FR06（秘密情報検出）。関連: [benchmark-detection.md](benchmark-detection.md)、[benchmark-heldout.md](benchmark-heldout.md)。
