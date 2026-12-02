# 第 3 の独立評価セット（cve3）: 選定・凍結・ベースライン（AL-061、2026-12-01）

> **このセットを見てルールや切り出しを直さないこと**（直すと次の評価が楽観的になり、独立セットとして使えなくなる）。

cve（[benchmark-realworld.md](benchmark-realworld.md)）と cve2（[benchmark-independent2.md](benchmark-independent2.md)）は、
改善の判断（AL-049〜051 など）に使ったため独立ではなくなった。本書は、次の改善（AL-062 など）の効果を偏りなく測るため、
cve2 と同じ方法（選定規則を先に固定 → 正解を付けて別コミットで凍結 → その後にだけスキャナー・切り出しを実行）で作る第 3 の実勧告セット `cve3` の記録である。

**本節（§1.1）は、どの候補のコードも読む前、候補の一覧を作る前に、単独のコミットとして固定した。**
候補を決める前に見たのは、OSV 一括データの公開年ごとの件数（集計値のみ）だけである。

## 1. 実勧告セット `--set cve3`

### 1.1 選定規則（候補のコードを読む前に固定）

1. **出典**: OSV の PyPI 一括データ（`https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`、2026-12-01 23:41 UTC 取得、
   38,394,773 バイト、sha256 `3f0c3db00bad17b958cf92bf2ca2554a677605454d6201d990cd8b900055af1f`）の `GHSA-*` レコード（GitHub 審査済み）。取り下げ済みを除く。
2. **選定窓と分割（既存と重ならない）**:
   - 既存セットの窓: cve = 公開 2020-01-01〜2025-12-31、cve2 = 2018-01-01〜2019-12-31 と 2026-01-01〜2026-11-30。
   - 第 1 案の 2016-01-01〜2017-12-31 は **使えない**: この一括データの GHSA レコードは公開 2018 年以降しかない（公開年ごとの件数: 2018 113、2019 106、2020 141、2021 515、2022 1,338、2023 502、2024 674、2025 704、2026-01〜11 2,598、2026-12 9。
     うち対応表の CWE を持ち修正コミット URL がちょうど 1 つのもの: 2020 22、2021 66、2022 132、2023 102、2024 166、2025 188、2026-12 1）。
     2026-12-01 以降は取得日当日の 1 件だけで、更新中の可能性があるため使わない。2018〜2019 年と 2026-01〜11 月は cve2 の窓なので使わない。
   - そこで **cve と同じ公開 2020-01-01〜2025-12-31 の母集団から、既に使った・候補として見た勧告とリポジトリをすべて除き、別の塩を付けた擬似乱順で選ぶ**。
     cve はこの母集団からクラスごとに `sha256(GHSA id)` 順の先頭 2 件を採っただけで、残りのレコードはどのセットにも使われていない。
     勧告 ID とリポジトリを除外し、順序を `sha256("cve3:" + GHSA id)` に変えるので、cve3 の対象は cve の選定・ルール改善の過程で読まれたコードと重ならない。
     ただし母集団（公開年・ライブラリの傾向）は cve と同じであり、「cve の傾向に合わせて改善したルール」が cve3 でも有利に働く可能性は残る（§4 に記載）。
3. **重複除外**:
   - 勧告 ID: cve・cve2 の `targets` と `skipped_candidates`、heldout、realcode、realcode2 に現れる勧告 ID と、その別名（CVE ID）を共有するレコード。
   - リポジトリ（`owner/repo`、大文字小文字を区別しない、末尾 `.git` を除く）: dev（pygoat、Damn-Vulnerable-GraphQL-Application、vulpy、dvpwa）、
     heldout（DSVW、Tiredful-API、lets-be-bad-guys、skf-labs）と heldout の除外候補（Vulnerable-Flask-App）、cve の 27 リポジトリと除外候補 6 件のリポジトリ、
     cve2 の 38 リポジトリと除外候補 16 件のリポジトリ、realcode（pythondotorg、djangoproject.com、flask）、realcode2（warehouse、netbox、wagtail）、AEGIS 自身（ybori/AEGIS_Loop）を修正リポジトリとするレコード。
     除外候補のリポジトリも除くのは、過去の選定でそのコードを読んだため。
4. **クラス**: cve2 と同じ CWE 対応表（`cwe_class_map`）で `database_specific.cwe_ids` の最初に対応する CWE。CWE-502 は要約に yaml を含めば yaml-load、
   CWE-347 は要約・本文に jwt を含むものだけ。対応しない場合、`other_cwes`（CWE-113/93/90/643/327/1004/614/489/215/470）を含めば `other`。
5. **修正コミット**: 参照 URL に `https://github.com/<owner>/<repo>/commit/<40 桁>` がちょうど 1 つ（1 リポジトリ・1 SHA）。脆弱なコミット = その第 1 親。
6. **順序（既存と別）**: クラスごとに `sha256("cve3:" + GHSA id)` の昇順。クラスはアルファベット順。
7. 各クラスで Q1〜Q4（cve2 と同じ）を満たす先頭 **最大 3 件**。全体で 1 リポジトリ 1 対象（既に選ばれたリポジトリの候補は飛ばして記録する）。
   - Q1 修正コミットと親が取得でき、親との差分が実際の修正である。
   - Q2 脆弱なコード（シンク、または欠陥のある検査）が親コミットの Python ソースかサーバー側テンプレートにあり、修正差分から位置を特定できる
     （修正がその箇所に触れない場合は勧告本文が根本原因として名指しする箇所）。JS/TS/Java、依存更新のみ、設定名の変更のみは不可。
   - Q3 勧告の内容がそのクラスの実例である（CWE を副次的に挙げただけの DoS、パスワード以外のハッシュ用途、検査器の検出漏れなどは不可）。
   - Q4 脆弱なコミットにライセンスファイルがある（ライセンスを記録。第三者コードはリポジトリに置かない）。
8. **採点範囲 `include`**: 正解ファイルの親ディレクトリ。そのディレクトリの .py/.html 非空行が 60,000 行を超える場合（テスト込みの概算）は正解ファイル自体。
   共通の除外 `exclude_dir_names` は cve2 の最終形と同じ `dist`（同梱ビルド成果物）を最初から入れる。
9. **正解の付け方**: cve2 と同じ（§1.3）。正解は、スキャナー・切り出しを一度も実行していない状態で、別のコミットで凍結する。
10. 件数の上限は 16 クラス（対応表の 15 クラス + other）× 3 = 48。上限で打ち切らず、規則どおりに採った件数をそのまま使う。クラスの候補が足りなければそのクラスは少ないまま記録し、窓や規則を後から広げない。

### 1.2 選定の結果と除外

規則の適用結果（`config/benchmark/cve3-targets.json` の `selection_rule`）: 2020〜2025 年公開で対応表の CWE と修正コミット 1 つを満たすレコードのうち、
勧告 ID の重複で 33 件、CVE 別名の重複で 0 件、リポジトリの重複で 146 件を除いた。残りのクラス別候補数は
xss 116、path-traversal 100、deserialization 67、command-injection 45、code-eval 38、open-redirect 34、ssrf 21、sql-injection 18、other 12、xxe 11、yaml-load 7、insecure-random 6、ssti 6、hardcoded-secret 1、
**jwt-verification 0、weak-password-hash 0**（この 2 クラスは測れない）。

除外した候補 18 件（規則上の順で先に現れたもの。`skipped_candidates` に理由を英語で記録）: Q1/Q2 取得・位置特定不能 4（PyPinkSign は参照コミットが依存更新のみ、sickrage は全体のサニタイザー追加だけで出力箇所を特定できない、iotdb は Java、dash は JS/TS）、
Q3 クラス不一致 13、リポジトリ重複 1（smolagents の XPath 注入。smolagents は code-eval で採用済み）。

| クラス | 勧告 | リポジトリ | 理由 |
|---|---|---|---|
| code-eval | GHSA-33c7-2mpw-hg34 | encode/uvicorn | Q3: ログへの ANSI エスケープ注入（最初の CWE は 116） |
| code-eval | GHSA-hcpj-qp55-gfph | gitpython-developers/GitPython | Q3: git clone への ext:: URL の引数注入で、コードの評価ではない |
| command-injection | GHSA-qc9x-gjcv-465w | pypa/pipenv | Q3: requirements のコメント解釈で取得元が差し替わる（OS コマンド注入ではない） |
| command-injection | GHSA-vgv8-5cpj-qj2f | materialsproject/pymatgen | Q3: CIF 文字列の eval（コード評価。クラスは最初の CWE-77 で決まる） |
| deserialization | GHSA-6w4w-5w54-rjvr | mmaitre314/picklescan | Q3: pickle 検査器の検出漏れ |
| deserialization | GHSA-776q-jw43-fhjx | apache/iotdb | Q2: Java |
| insecure-random | GHSA-r6h7-5pq2-j77h | ansible/ansible | Q3: テンプレートのキャッシュで同じパスワードが返る（乱数源の弱さではない） |
| insecure-random | GHSA-fxff-wxxv-c2jc | bandoche/PyPinkSign | Q1/Q2: 参照コミットは依存の更新のみ |
| open-redirect | GHSA-gwvm-45gx-3cf8 | urllib3/urllib3 | Q3: リダイレクト時の Authorization ヘッダー転送 |
| open-redirect | GHSA-48p4-8xcf-vxj5 | urllib3/urllib3 | Q3: Pyodide でリダイレクト制御が効かない |
| open-redirect | GHSA-8g9m-vv69-7j99 | ikus060/rdiffweb | Q3: 氏名等の文字種検査の追加（リンク文字列の注入） |
| open-redirect | GHSA-h5wp-jrqc-cwwx | ikus060/rdiffweb | Q3: 通知メールでの自動リンク化 |
| other | GHSA-8mf9-rmgw-33qc | huggingface/smolagents | リポジトリ重複 |
| other | GHSA-xrx6-fmxq-rjj2 | sybrenstuvel/python-rsa | Q3: 復号のタイミング攻撃（弱い暗号の使用ではない） |
| ssrf | GHSA-vx3h-qwqw-r2wq | inventree/InvenTree | Q3: 修正は例外メッセージの一般化のみ（情報露出） |
| ssrf | GHSA-wjrh-hj83-3wh7 | codingjoe/django-select2 | Q3: ウィジェットのキャッシュキー漏えい（アクセス制御） |
| xss | GHSA-x823-j7c4-vpc5 | SiCKRAGE/SiCKRAGE | Q2: 出力箇所を特定できない |
| xss | GHSA-547x-748v-vp6p | plotly/dash | Q2: JS/TS |

判断を含む採用 3 件（記録のため明示）: pgadmin4（PLAIN 形式の SQL ファイルを psql で復元する際のメタコマンド `\!` 実行。攻撃者のスクリプトがインタプリタで実行されるため code-eval とした。
GitPython は入力が URL で引数注入のため除外しており、区別は「入力がスクリプトか、データか」）、vllm（修正は待ち受けアドレスの制限だけで、勧告本文が根本原因とする `pickle.loads` を正解とした）、
glance（修正は copy_from のポリシー検査の追加。SSRF の実例として採り、認可オプションの欠如なので検出不能扱い）。

### 1.3 対象（40 勧告、正解 79 箇所、うち検出可能 54。検出可能な正解を含む勧告 28）

| クラス | 対象 | 勧告 | 公開 | ライセンス | 正解（検出可能） |
|---|---|---|---|---|---|
| code-eval | searchor | GHSA-66m2-493m-crh2 | 2023 | MIT | 1 (1) |
| code-eval | pgadmin4 | GHSA-w2p4-p4rh-qcm3 | 2025 | PostgreSQL | 1 (0) |
| code-eval | smolagents | GHSA-6v92-r5mx-h5fx | 2025 | Apache-2.0 | 1 (0) |
| command-injection | salt | GHSA-fcr4-h6c4-rvvp | 2025 | Apache-2.0 | 2 (0) |
| command-injection | apkleaks | GHSA-8434-v7xw-8m9x | 2022 | Apache-2.0 | 1 (1) |
| command-injection | paddle | GHSA-j5h9-9r39-43q5 | 2024 | Apache-2.0 | 2 (2) |
| deserialization | vllm | GHSA-hjq4-87xh-g4fv | 2025 | Apache-2.0 | 1 (1) |
| deserialization | sglang | GHSA-9w53-xr52-mwgj | 2025 | Apache-2.0 | 1 (1) |
| deserialization | python-socketio | GHSA-g8c6-8fjj-2r4m | 2025 | MIT | 5 (5) |
| hardcoded-secret | lxdui | GHSA-p4xh-4869-8vrg | 2022 | Apache-2.0 | 1 (1) |
| insecure-random | lemur | GHSA-5fqv-mpj8-h7gm | 2023 | Apache-2.0 | 12 (12) |
| insecure-random | vantage6 | GHSA-m3mq-f375-5vgh | 2025 | Apache-2.0 | 1 (1) |
| insecure-random | pyrad | GHSA-q4v3-wmm6-hcrx | 2022 | BSD-3-Clause | 3 (3) |
| open-redirect | flask-security | GHSA-6qmf-fj6m-686c | 2021 | MIT | 1 (0) |
| open-redirect | omero-web | GHSA-g4rf-pc26-6hmr | 2021 | AGPL-3.0（`omeroweb/license/`） | 2 (2) |
| open-redirect | taguette | GHSA-5923-r76v-mprm | 2025 | BSD-3-Clause | 2 (2) |
| other | nsupdate | GHSA-mwvp-qr62-cvjx | 2022 | BSD-3-Clause | 1 (1) |
| other | rdiffweb | GHSA-m748-hjqg-rpp8 | 2022 | GPL-3.0 | 1 (0) |
| other | turbogears | GHSA-8q38-w56m-qq2c | 2023 | MIT | 1 (0) |
| path-traversal | coderedcms | GHSA-h454-rq3m-89rc | 2023 | BSD-3-Clause | 1 (1) |
| path-traversal | copyparty | GHSA-pxfv-7rr3-2qjg | 2023 | MIT | 1 (1) |
| path-traversal | dagster | GHSA-h7x8-jv97-fvvm | 2025 | Apache-2.0 | 1 (1) |
| sql-injection | arches | GHSA-gmpq-xrxj-xh8m | 2022 | AGPL-3.0 | 3 (3) |
| sql-injection | langgraph | GHSA-9rwj-6rc7-p77c | 2025 | MIT | 1 (1) |
| sql-injection | tortoise-orm | GHSA-9j2c-x8qm-qmjq | 2020 | Apache-2.0 | 12 (0) |
| ssrf | mobsf | GHSA-m435-9v6r-v5f6 | 2025 | GPL-3.0 | 1 (1) |
| ssrf | local-deep-research | GHSA-9c54-gxh7-ppjc | 2025 | MIT | 2 (2) |
| ssrf | glance | GHSA-j6mr-cm6x-h6jg | 2022 | Apache-2.0 | 1 (0) |
| ssti | skyvern | GHSA-h92g-3xc3-ww2r | 2025 | AGPL-3.0 | 1 (1) |
| ssti | nonebot2 | GHSA-59j8-776v-xxxg | 2024 | MIT | 1 (0) |
| ssti | spacy-llm | GHSA-793v-gxfp-9q9h | 2025 | MIT | 1 (1) |
| xss | django-unicorn | GHSA-c87f-fq5g-63r2 | 2021 | MIT | 1 (0) |
| xss | ckan | GHSA-6w9p-88qg-p3g3 | 2021 | AGPL-3.0 | 2 (0) |
| xss | sentry | GHSA-fm88-hc3v-3www | 2024 | FSL-1.1-Apache-2.0 | 2 (2) |
| xxe | biopython | GHSA-x3vf-39hj-gxr4 | 2025 | Biopython License / BSD-3-Clause | 1 (0) |
| xxe | python-docx | GHSA-34wj-p5jm-2p96 | 2022 | MIT | 2 (2) |
| xxe | guardrails | GHSA-f8hx-f4xw-c646 | 2024 | Apache-2.0 | 2 (2) |
| yaml-load | pyanyapi | GHSA-vg8g-jpm9-jh8r | 2022 | MIT | 1 (1) |
| yaml-load | django-tastypie | GHSA-qgvw-qc2q-gv5q | 2022 | BSD-3-Clause | 1 (1) |
| yaml-load | pydrive2 | GHSA-v5f6-hjmf-9mc5 | 2023 | Apache-2.0 | 1 (1) |

- クラス別件数: 3 件 = 13 クラス、1 件 = hardcoded-secret（候補 1 件のみ）、0 件 = jwt-verification・weak-password-hash（候補 0 件）。
- 公開年: 2020 1、2021 4、2022 10、2023 6、2024 4、2025 15。cve2（35/38 件が 2026 年の LLM・エージェント系）より分散しているが、2025 年の LLM 系（vllm、sglang、smolagents、langgraph、skyvern、spacy-llm、guardrails、local-deep-research）も含む。
- 古いコード（Python 2 時代）を含む: glance（2013）、tastypie（2011）、pyrad（2013）、turbogears 1.0。解析器が構文解析できない場合は、その分が見逃し・範囲外として数えられる。
- 採点範囲 `include` は正解ファイルの親ディレクトリ。salt の `salt/utils/`（.py/.html 非空行 69,017）だけが 60,000 行を超え、`salt/utils/gitfs.py` 自体にした。
- ライセンス: 第三者コードは一時ディレクトリに取得するだけでリポジトリに置かない。sentry は FSL（期間後 Apache-2.0 に移行するソース公開ライセンス）、biopython は二重ライセンス。

### 1.4 正解の付け方

cve2 と同じ（1 件 = 修正が変更したシンク呼び出しまたは欠陥のある検査、注入系はシンク行、秘密は代入行、局所的なシンクがない検査欠陥は検査の行）。cve3 で使った取り決め:

- 修正がそのクラスの箇所に触れていない場合は、勧告本文が根本原因として示す箇所（vllm の `recv_obj` の `pickle.loads`）。
- 修正が「検査を追加した」だけの欠陥（pgadmin4、glance、ckan）は、検査が挿入された位置の直後の処理行。
- 勧告が多数の呼び出しを挙げても、宛先ホストが固定の API 呼び出し（local-deep-research の europepmc・ncbi 宛て）は正解にしない（攻撃者が URL を決める 2 箇所だけ）。
- 修正が防御の強化として触れただけの箇所（langgraph の LIMIT 句、ストア側のフィルター値）は、勧告が脆弱性ではないと明記しているため正解にしない。
- 「検出可能」は cve2 と同じ定義。ORM 内部のクオート処理（tortoise-orm 12 箇所）、サンドボックスの網羅性（smolagents、nonebot2）、検査の論理（flask-security、biopython、salt）、
  認可・検証オプションの欠如（glance、ckan、pgadmin4）、フレームワークのフック順（rdiffweb）、ライブラリ API 内の CR/LF 検査（turbogears）、フロントエンドでの DOM 書き込み（django-unicorn）は false。

正解は `config/benchmark/ground-truth-cve3.json`（file:line と根拠のみ。第三者コード・秘密値は含めない。lxdui の固定鍵の値も記録していない）。
**スキャナー・切り出しを一度も実行していない状態で、別のコミット `dbe3c43052ec719c96e52c556d674c342d062047` で凍結した**（選定規則のコミット `bfdea90` の次）。凍結後、対象・正解・include は変えていない。
選定のために候補リポジトリを取得・閲覧したのは、修正コミットとその親の差分と、ライセンスファイル・正解行の確認だけである（`benchmark_oss.py --clone-only` での取得を含む）。

### 1.5 深刻度のメタデータ（凍結後に追加、コミット `a22c1f3`）

所有者の依頼で、凍結コミットの後に各勧告の深刻度を `cve3-targets.json` の `severity` に追加した。**値は勧告レコード自身から取ったもので、検査結果ではない**。
対象・正解・include・選定規則は変えていない（追加前後で `severity` 以外が一致することを確認）。**深刻度は選定にも、ルール・切り出しの調整にも使っていない**。

- 出典: §1.1 と同じ OSV 一括データ（sha256 で照合）の `severity[]`（CVSS のベクトル文字列と種類 `CVSS_V3`/`CVSS_V4`）と、GHSA の `database_specific.severity`。
- CVSS v3.0/v3.1 の基本値と質的評価は `scripts/cve3_severity.py` の決定的な関数で計算した（仕様書の式。丸めは v3.1 が Appendix A の Roundup、v3.0 が小数第 1 位への切り上げ）。版は記録に残す（v3.0 は copyparty・glance・pyanyapi、他は v3.1）。
  新しい依存は追加していない（uv.lock に CVSS ライブラリは無い）。参照ベクトルでの値を単体テストで確認した。
- CVSS v4.0 のベクトル（17 件にあり）は記録するが、基本値は公式のマクロベクトル表が必要なため**計算せず null**（推定しない）。CVSS が無い勧告は 0 件。v3 が無く v4 だけの勧告は vantage6 の 1 件。
- `uv run python scripts/cve3_severity.py --dump all.zip --check` で、記録が一括データから再計算した値と一致することを確かめられる。

| CVSS v3 | 勧告 |
|---|---|
| Critical（11） | searchor 9.8、pgadmin4 9.1、smolagents 9.9、apkleaks 9.3、paddle 9.6、vllm 9.8、lxdui 9.8、turbogears 9.8、spacy-llm 9.8、pyanyapi 9.8、django-tastypie 9.8 |
| High（9） | sglang 7.3、lemur 7.5、copyparty 7.5、arches 8.6、langgraph 7.3、mobsf 7.5、skyvern 8.5、sentry 7.1、python-docx 8.8 |
| Medium（17） | salt 6.7、python-socketio 6.4、pyrad 5.9、omero-web 4.8、taguette 5.4、nsupdate 5.3、rdiffweb 5.3、coderedcms 6.5、dagster 6.6、tortoise-orm 6.3、local-deep-research 6.3、glance 5.8、nonebot2 5.7、django-unicorn 6.1、ckan 5.4、biopython 4.9、guardrails 5.9 |
| Low（2） | flask-security 3.1、pydrive2 3.3 |
| v3 なし（1） | vantage6（CVSS v4 のみ。GHSA ラベル LOW） |

## 2. ベースライン（現行の製品で 1 回だけ測定、2026-12-02）

- 製品: 凍結コミット `dbe3c430` の AEGIS（後の `a22c1f3` は勧告のメタデータだけで製品は同じ。ルール・スキャナー・アダプター・切り出し・製品コードは未変更。変えたのは §5 のベンチマーク配線と測定用スクリプトだけ）。
- 環境: Python 3.13.18（uv 0.11.32）、Docker 29.9.3、Semgrep 1.187.0（`semgrep/semgrep@sha256:0c8dfa7a…3e062`）、Gitleaks 8.30.1（`zricethezav/gitleaks:v8.30.1`）、既定構成（Bandit・Opengrep 無効、ラッパー推定は既定値）。
  切り出しは製品の解析器（隔離コンテナ）と `SliceConfig` の既定値（深さ 4、1 切り出し 400 行・24,000 文字）。
- AI 査読は実行していない（コードはどこにも送っていない）。数値はすべて本環境での実測。

### 2.1 静的検出の再現率（cve2 と同じ方法）

```
uv run python scripts/benchmark_oss.py --set cve3 --fix-check --workdir WORK --out cve3.json
```

| 指標 | 値 |
|---|---|
| **勧告単位の再現率** | **11/40 = 0.275** |
| 勧告単位（検出可能な正解を含む 28 件） | **11/28 = 0.393** |
| 箇所単位の再現率 | 24/79 = 0.304 |
| 箇所単位（検出可能 54 件） | 24/54 = 0.444 |
| 修正コミットで指摘が消えた | (パス, ルール) 17 組中 13 組。勧告単位では全組が減った 7、一部が減った 1（arches）、減らない 3 |
| 未ラベルの指摘（範囲内、判定していない） | 224 件（範囲内 .py 231,460 行 + .html 18,434 行 = 249.9 KLOC あたり 0.90 件） |

当たった勧告（ルール）: searchor（`eval-dynamic`）、apkleaks・paddle 2/2（`subprocess-shell-true`）、vllm・python-socketio 5/5（`pickle-load`）、lemur 8/12（`insecure-random-secret`。`challenge` 変数の 4 箇所は外れ）、
arches 2/3（`sql-string-build`）、skyvern（`template-injection`）、pyanyapi・django-tastypie・pydrive2（`yaml-unsafe-load`）。

修正で消えなかった 4 組: vllm（2→2。修正は待ち受けアドレスの制限で `pickle.loads` は残るため妥当）、paddle（2→2。修正は入力の文字種検査の追加で `os.popen` は残る）、
apkleaks（1→1。修正後も `os.system` にクオートした文字列を渡す）。arches の `models/concept.py` は 2→3（修正後もテンプレート部分を `str.format` で組み立てるため件数比較では判定できない）。

クラス別（勧告単位）: yaml-load 3/3、command-injection 2/3、deserialization 2/3、code-eval 1/3、insecure-random 1/3、sql-injection 1/3、ssti 1/3、
hardcoded-secret 0/1、open-redirect・other・path-traversal・ssrf・xss・xxe は各 0/3。

検出可能なのに見逃した勧告 17 件（観察した形のみ記す。**ルールの調整には使わないこと**）: sglang（`ForkingPickler.loads`）、lxdui（埋め込み設定文字列内の鍵）、vantage6（`uuid.uuid1()` の既定鍵）、
pyrad（`random.randrange` の認証子）、omero-web・taguette（`request.GET`・`get_argument` 由来の redirect）、nsupdate（`CSRF_COOKIE_HTTPONLY = False`）、coderedcms・copyparty・dagster（パス結合後の open / 送信）、
langgraph（キー名の f-string を別関数で実行）、mobsf・local-deep-research（`requests.get` の URL が別経路から来る）、spacy-llm（`Environment()` と `from_string` が別の行）、sentry（HTML を f-string で組み立てる）、
python-docx・guardrails（lxml `XMLParser` の既定値）。

実行の状態: 2 回実行し、当たり 24・未ラベル指摘 224・見逃し 55・修正判定 17 組の一覧が完全一致。所要時間は全体 5 分 4 秒 / 5 分 1 秒（取得済み、修正コミットの検査込み）、うち 40 対象の検査 231.0 / 241.4 秒。
coderedcms の Semgrep が `partial`（scanner errors 2）だったが、構文解析できないのは範囲外の `project_template/*/website/migrations/0001_initial.py` の 2 ファイルで、正解ファイル（`coderedcms/views.py`）は解析できる。
copyparty はシンボリックリンク 3 件を製品の設計どおり書き出しから除外。範囲内の書き出し漏れは 0。

### 2.2 切り出しの網羅率（AL-048 / AL-049 と同じ方法）

**(a) 地図とスライスの上限（AL-048 の方法、`codemap_bench.py`、正解行 ±3 行、全種類のスライス）**

```
uv run python scripts/codemap_bench.py --set cve3 --workdir WORK --out codemap-cve3.json
```

| | 件数 | どれかのスライス | 入口からの経路 | 危険な呼び出しだけ | 関数内 | 危険な呼び出しの近く |
|---|---|---|---|---|---|---|
| 箇所（全体） | 79 | **47（0.595）** | 6 | 40 | 73 | 45 |
| 箇所（検出可能） | 54 | **46（0.852）** | 6 | 39 | 49 | 45 |
| 勧告 | 40 | **23（0.575）** | 4 | 19 | 36 | 21 |
| 勧告（検出可能） | 28 | **22（0.786）** | — | — | — | — |

優先度順に対象あたりの行数予算で読んだときの到達（勧告単位）: 1,000 行 20、2,000 行 21、5,000 行 22、10,000 行以上 23。
解析: 40 対象 283,640 行（範囲内 .py 259,488 行）、関数 10,688、危険な呼び出し 1,332、スライス 2,344（入口 1,012 / 危険な呼び出しだけ 1,021 / 入口だけ 311）、解析 32.5 秒、全体 34.7 秒。
地図が不完全（構文解析できないファイルを飛ばした）対象: pyrad 1、turbogears 51、coderedcms 2、django-tastypie 5 ファイル（Python 2 時代のコードやテンプレート）。turbogears の正解ファイル `controllers.py` は解析できなかった。

**(b) AI に読ませる切り出しに正解が入っていたか（AL-049 の「読ませた範囲」と同じ判定。許容幅なし）**

```
uv run python scripts/codemap_export_slices.py --set cve3 --workdir WORK --out slices-b1000.json
uv run python scripts/codemap_export_slices.py --set cve3 --workdir WORK --out slices-b2000.json --budget-lines 2000
uv run python scripts/codemap_export_slices.py --set cve3 --workdir WORK --out slices-fp.json --budget-lines 2000 --file-pass-lines 5000
uv run python scripts/slice_coverage.py --set cve3 --slices slices-….json --out cov.json
```

| 構成 | 切り出し数 | 読ませる行数（和集合） | **勧告（40）** | 勧告（検出可能 28） | 箇所（79） | 箇所（検出可能 54） |
|---|---|---|---|---|---|---|
| 既定（関数の切り出し 1,000 行） | 1,220 | 18,377 | **19（0.475）** | 19 | 43 | 43 |
| 関数の切り出し 2,000 行（AL-049 の最初の構成） | 1,799 | 25,890 | **19（0.475）** | 19 | 43 | 43 |
| 2,000 行 + ファイル単位の第 2 パス 5,000 行（AL-049 の追記の構成） | 2,330 | 106,525 | **32（0.800）** | 24 | 62 | 49 |

- 関数の切り出しだけ（1,000 行・2,000 行）では、検出不能（論理の欠陥）の 12 勧告が 1 件も入らない。予算を 1,000 → 2,000 行に増やしても勧告・箇所とも変わらない。
- 第 2 パスで 13 勧告増えた（うち 8 件は検出不能の勧告: smolagents、salt、flask-security、rdiffweb、tortoise-orm、nonebot2、django-unicorn、biopython。残り 5 件は sglang、vantage6、taguette、langgraph、mobsf）。
- copyparty・mobsf の正解は (a) の地図のスライスには入るが、優先度順の 2,000 行予算の書き出しには入らない。mobsf は第 2 パスで入り、copyparty は入らなかった。
- 第 2 パスでも入らなかった 8 勧告: pgadmin4、lxdui、nsupdate、turbogears、copyparty、glance、ckan、sentry（クラス別では code-eval 2/3、hardcoded-secret 0/1、other 1/3、path-traversal 2/3、ssrf 2/3、xss 1/3、他は 3/3）。
- ルールの当たり（11）はすべて第 2 パス構成の範囲に含まれるため、「ルール ∪ 読ませた範囲」も 32/40。

対象別・箇所別の値は [data/al061-cve3-baseline.json](data/al061-cve3-baseline.json)（各正解箇所について、ルールの当たり・地図の ±3 判定・3 構成の範囲判定）。

| クラス | 対象 | ルール | 地図 ±3 | 1,000 行 | 2,000 行 | 2,000 + 第 2 パス |
|---|---|---|---|---|---|---|
| code-eval | searchor | ○ | 1/1 | 1/1 | 1/1 | 1/1 |
| code-eval | pgadmin4 | — | 0/1 | 0/1 | 0/1 | 0/1 |
| code-eval | smolagents | — | 0/1 | 0/1 | 0/1 | 1/1 |
| command-injection | salt | — | 0/2 | 0/2 | 0/2 | 1/2 |
| command-injection | apkleaks | ○ | 1/1 | 1/1 | 1/1 | 1/1 |
| command-injection | paddle | ○ | 2/2 | 2/2 | 2/2 | 2/2 |
| deserialization | vllm | ○ | 1/1 | 1/1 | 1/1 | 1/1 |
| deserialization | sglang | — | 0/1 | 0/1 | 0/1 | 1/1 |
| deserialization | python-socketio | ○ | 5/5 | 5/5 | 5/5 | 5/5 |
| hardcoded-secret | lxdui | — | 0/1 | 0/1 | 0/1 | 0/1 |
| insecure-random | lemur | ○ | 12/12 | 12/12 | 12/12 | 12/12 |
| insecure-random | vantage6 | — | 0/1 | 0/1 | 0/1 | 1/1 |
| insecure-random | pyrad | — | 3/3 | 3/3 | 3/3 | 3/3 |
| open-redirect | flask-security | — | 0/1 | 0/1 | 0/1 | 1/1 |
| open-redirect | omero-web | — | 2/2 | 2/2 | 2/2 | 2/2 |
| open-redirect | taguette | — | 1/2 | 0/2 | 0/2 | 2/2 |
| other | nsupdate | — | 0/1 | 0/1 | 0/1 | 0/1 |
| other | rdiffweb | — | 0/1 | 0/1 | 0/1 | 1/1 |
| other | turbogears | — | 0/1 | 0/1 | 0/1 | 0/1 |
| path-traversal | coderedcms | — | 1/1 | 1/1 | 1/1 | 1/1 |
| path-traversal | copyparty | — | 1/1 | 0/1 | 0/1 | 0/1 |
| path-traversal | dagster | — | 1/1 | 1/1 | 1/1 | 1/1 |
| sql-injection | arches | ○ | 3/3 | 3/3 | 3/3 | 3/3 |
| sql-injection | langgraph | — | 0/1 | 0/1 | 0/1 | 1/1 |
| sql-injection | tortoise-orm | — | 0/12 | 0/12 | 0/12 | 6/12 |
| ssrf | mobsf | — | 1/1 | 0/1 | 0/1 | 1/1 |
| ssrf | local-deep-research | — | 2/2 | 2/2 | 2/2 | 2/2 |
| ssrf | glance | — | 0/1 | 0/1 | 0/1 | 0/1 |
| ssti | skyvern | ○ | 1/1 | 1/1 | 1/1 | 1/1 |
| ssti | nonebot2 | — | 0/1 | 0/1 | 0/1 | 1/1 |
| ssti | spacy-llm | — | 1/1 | 1/1 | 1/1 | 1/1 |
| xss | django-unicorn | — | 0/1 | 0/1 | 0/1 | 1/1 |
| xss | ckan | — | 0/2 | 0/2 | 0/2 | 0/2 |
| xss | sentry | — | 0/2 | 0/2 | 0/2 | 0/2 |
| xxe | biopython | — | 1/1 | 0/1 | 0/1 | 1/1 |
| xxe | python-docx | — | 2/2 | 2/2 | 2/2 | 2/2 |
| xxe | guardrails | — | 2/2 | 2/2 | 2/2 | 2/2 |
| yaml-load | pyanyapi | ○ | 1/1 | 1/1 | 1/1 | 1/1 |
| yaml-load | django-tastypie | ○ | 1/1 | 1/1 | 1/1 | 1/1 |
| yaml-load | pydrive2 | ○ | 1/1 | 1/1 | 1/1 | 1/1 |

「地図 ±3」は (a) の全種類のスライス（予算なし、入口だけのスライスを含む、±3 行）、他の 3 列は (b) の書き出し（優先度順の予算内、入口だけの切り出しを除く、許容幅なし）で、判定基準が違う。

### 2.3 深刻度・クラス・CWE 別の内訳（勧告単位）

深刻度は勧告レコード自身の値（§1.5）。区分ごとの件数が小さいので、割合ではなく件数で示す（1 件の差が大きい）。
「関数の切り出し 2,000 行」「+ 第 2 パス」は §2.2 (b) の範囲判定（既定の 1,000 行は 2,000 行と同じ結果）。

CVSS v3 の質的評価（基本値は §1.5 の関数で計算。vantage6 は CVSS v4 のみで v3 なし）:

| 区分 | 勧告 | 検出可能を含む | ルール | 関数の切り出し 2,000 行 | + 第 2 パス |
|---|---|---|---|---|---|
| Critical（9.0–10.0） | 11 | 8 | 6 | 7 | 8 |
| High（7.0–8.9） | 9 | 9 | 3 | 4 | 7 |
| Medium（4.0–6.9） | 17 | 9 | 1 | 7 | 14 |
| Low（0.1–3.9） | 2 | 1 | 1 | 1 | 2 |
| CVSS v3 なし | 1 | 1 | 0 | 0 | 1 |

GHSA の深刻度ラベル（`database_specific.severity`。CVSS v4 がある勧告では v3 の評価と食い違うものがある: sglang・pyrad・spacy-llm・guardrails）:

| 区分 | 勧告 | 検出可能を含む | ルール | 関数の切り出し 2,000 行 | + 第 2 パス |
|---|---|---|---|---|---|
| CRITICAL | 10 | 7 | 6 | 6 | 7 |
| HIGH | 11 | 11 | 3 | 7 | 9 |
| MODERATE | 16 | 8 | 1 | 5 | 13 |
| LOW | 3 | 2 | 1 | 1 | 3 |

クラス別:

| クラス | 勧告 | 検出可能を含む | ルール | 関数の切り出し 2,000 行 | + 第 2 パス |
|---|---|---|---|---|---|
| code-eval | 3 | 1 | 1 | 1 | 2 |
| command-injection | 3 | 2 | 2 | 2 | 3 |
| deserialization | 3 | 3 | 2 | 2 | 3 |
| hardcoded-secret | 1 | 1 | 0 | 0 | 0 |
| insecure-random | 3 | 3 | 1 | 2 | 3 |
| open-redirect | 3 | 2 | 0 | 1 | 3 |
| other | 3 | 1 | 0 | 0 | 1 |
| path-traversal | 3 | 3 | 0 | 2 | 2 |
| sql-injection | 3 | 2 | 1 | 1 | 3 |
| ssrf | 3 | 2 | 0 | 1 | 2 |
| ssti | 3 | 2 | 1 | 2 | 3 |
| xss | 3 | 1 | 0 | 0 | 1 |
| xxe | 3 | 2 | 0 | 2 | 3 |
| yaml-load | 3 | 3 | 3 | 3 | 3 |

CWE 別（クラスを決めた CWE。§1.1 の規則 4）:

| CWE | 勧告 | 検出可能を含む | ルール | 関数の切り出し 2,000 行 | + 第 2 パス |
|---|---|---|---|---|---|
| CWE-22 | 3 | 3 | 0 | 2 | 2 |
| CWE-77 | 1 | 0 | 0 | 0 | 1 |
| CWE-78 | 2 | 2 | 2 | 2 | 2 |
| CWE-79 | 3 | 1 | 0 | 0 | 1 |
| CWE-89 | 3 | 2 | 1 | 1 | 3 |
| CWE-94 | 3 | 1 | 1 | 1 | 2 |
| CWE-113 | 1 | 0 | 0 | 0 | 0 |
| CWE-330 | 3 | 3 | 1 | 2 | 3 |
| CWE-502 | 6 | 6 | 5 | 5 | 6 |
| CWE-601 | 3 | 2 | 0 | 1 | 3 |
| CWE-611 | 3 | 2 | 0 | 2 | 3 |
| CWE-614 | 1 | 0 | 0 | 0 | 1 |
| CWE-798 | 1 | 1 | 0 | 0 | 0 |
| CWE-918 | 3 | 2 | 0 | 1 | 2 |
| CWE-1004 | 1 | 1 | 0 | 0 | 0 |
| CWE-1336 | 3 | 2 | 1 | 2 | 3 |

観察（件数が小さく、傾向の主張には使えない）: ルールの当たり 11 件のうち 6 件が Critical（Critical 11 件中 6）。Medium は 17 件中 1 件だが、
第 2 パス込みの範囲には 14 件入る（Medium には検出不能の論理欠陥型が 8 件含まれる）。

### 2.4 既存セットとの比較（参考）

| | cve（27） | cve2（38） | cve3（40） |
|---|---|---|---|
| ルール（勧告単位） | 11/27 = 0.407 | 5/38 = 0.132 | 11/40 = 0.275 |
| ルール（勧告単位、検出可能） | 11/23 = 0.478 | 5/22 = 0.227 | 11/28 = 0.393 |
| 関数の切り出し 2,000 行の範囲（勧告） | — | 16/38 | 19/40 |
| 2,000 行 + 第 2 パス 5,000 行の範囲（勧告） | 18/27 | 26/38 | 32/40 |

cve・cve2 の値は、そのセットを見た後のルール・切り出しの改善を含む時点のもの（別の時点・別の製品版）で、cve3 との差はセットの性質の差も含む。
ファイル単位の第 2 パスの順位づけの語は cve2 を見て作られたが、cve3 には一度も使っていないため、cve3 での 32/40 は偏りの少ない値として使える（ただし 1 回の測定）。

## 3. 制限

- **ラベル付けは 1 人（AI エージェント）**で第三者レビューなし。修正差分と勧告本文から位置を決めたため、修正が触れていない他の脆弱箇所は正解に含まれない。Q3（クラスの実例か）と「検出可能」の境界には判断を含む（§1.2 に判断の分かれる採否を明記）。
- 標本が小さい（40 勧告、クラスあたり 0〜3 件）。1 件の差が 2.5 ポイント。信頼区間は計算していない。jwt-verification・weak-password-hash は候補 0 件で測れない。
- 箇所単位の値は lemur（12）と tortoise-orm（12）に強く引きずられる。勧告単位を主指標とする。
- 母集団は cve と同じ 2020〜2025 年公開の GHSA で、勧告・リポジトリは重ならないが、cve を見て行ったルール改善が同じ傾向の勧告に効く可能性はある（cve2 は別の年だった）。
- 修正コミットが 1 つだけ参照されている勧告に限る。採点範囲は正解ファイルの親ディレクトリで、関数・ファイルをまたぐ解析は範囲内に限られる。
- 未ラベルの指摘 224 件は判定していない（誤検出率としては使えない）。`--fix-check` は (パス, ルール) の件数比較。
- 切り出しの網羅率は「読ませた範囲に正解が入っていたか」の上限で、AI が当てられるかは測っていない（AI 査読は未実施）。
- 測定は凍結後の 1 回（静的検出は同じ版で 2 回実行し一致を確認）。**このセットを見てルールや切り出しを直さないこと**。直した場合はこのセットは独立ではなくなるので、その旨を記録すること。

## 4. 凍結後の使い方

改善（AL-062 など）の効果は、改善を確定した後に §2 と同じコマンドで一度だけ測り、この基準値と比べる。新しく当たった・入った箇所を見て、さらに調整を重ねると cve3 も独立でなくなる。

## 5. 再現手順と変更

```
uv run python scripts/benchmark_oss.py --set cve3 --clone-only --workdir WORK --out clone.json
uv run python scripts/benchmark_oss.py --set cve3 --fix-check --workdir WORK --out cve3.json
uv run python scripts/codemap_bench.py --set cve3 --workdir WORK --out codemap-cve3.json
uv run python scripts/codemap_export_slices.py --set cve3 --workdir WORK --out slices.json [--budget-lines 2000] [--file-pass-lines 5000]
uv run python scripts/slice_coverage.py --set cve3 --slices slices.json --out cov.json
uv run python scripts/cve3_severity.py --dump all.zip --check
```

- 取得 1 分 9 秒（40 対象、浅い取得、作業ディレクトリ約 2.6 GB）。地図 34.7 秒、切り出しの書き出しは各構成約 35 秒。作業ディレクトリは測定後に削除した（第三者コードはリポジトリに置かない）。
- コミット: `bfdea90`（選定規則の固定）→ `dbe3c430`（対象・正解の凍結、配線、テスト）→ `a22c1f3`（勧告レコード由来の深刻度メタデータ、§1.5）→ ベースライン（本節の数値、`scripts/slice_coverage.py`、`docs/evidence/data/al061-cve3-baseline.json`）。
- `scripts/benchmark_oss.py`: `--set cve3`（cve2 と同じ照合・勧告単位の再現率・`--fix-check`）。`scripts/codemap_bench.py`: `CODEMAP_SETS` に cve3。既存セットの照合・指標の計算は変更していない。
- `scripts/slice_coverage.py`（新規、測定用）: 切り出し JSON の範囲判定を `ai_audit_bench.py` の `slice_coverage` と同じ基準で、勧告単位・検出可能限定・クラス別に出す。
- `tests/unit/test_benchmark_metrics.py`: cve3 のセット選択、既存全セット（除外候補のリポジトリを含む）との非重複、公開年、整形。`tests/unit/test_slice_coverage.py`: 合成データでの範囲判定。`tests/unit/test_cve3_severity.py`: CVSS v3 基本値の参照ベクトル、v4 を計算しないこと、記録の整合。
- 要件: FR04（静的解析）、FR05、FR21（AI 監査の入力範囲）。関連: [benchmark-independent2.md](benchmark-independent2.md)、[AL-048-codemap.md](AL-048-codemap.md)、[AL-049-blind-review-cve2.md](AL-049-blind-review-cve2.md)。
