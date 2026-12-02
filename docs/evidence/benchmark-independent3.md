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
**スキャナー・切り出しを一度も実行していない状態で、別のコミットで凍結した**（コミット SHA は §2 に記録）。
選定のために候補リポジトリを取得・閲覧したのは、修正コミットとその親の差分と、ライセンスファイル・正解行の確認だけである（`benchmark_oss.py --clone-only` での取得を含む）。
