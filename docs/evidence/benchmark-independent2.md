# 第 2 の独立評価セット（cve2 / realcode2）: 選定・凍結・ベースライン（2026-12-01）

[実世界評価（cve / realcode）](benchmark-realworld.md) は、[改善後の最終評価](final-evaluation-v2.md) で一度使われ、もう「未使用」ではない。
本書は、並行して進む変更（Opengrep による関数・ファイル間テイントの統合、オープンリダイレクト規則の調整）の**最終的な偏りのない試験**として使うため、
それらの変更の**前に**新しい独立セットを作り、凍結し、現行スキャナーでのベースラインを測ったものである。

- 方法は cve / realcode と同じ（選定規則を先に固定 → 正解を付けて別コミットで凍結 → その後にだけスキャナーを実行）。対象（勧告・リポジトリ）は既存セットと 1 件も重ならない。
- ベースライン = AEGIS コミット `21b92186`（ルール・スキャナー・アダプター・製品コードは未変更）。Semgrep 1.187.0、Gitleaks（固定イメージ）、既定構成（Bandit 無効、ラッパー推定は既定値）。
- 数値はすべて本環境での実測。**このセットを見てルールを直さないこと**（直すと次の評価が楽観的になる）。

## 1. 実勧告セット `--set cve2`

### 1.1 選定規則（候補のコードを読む前に固定）

1. 出典: OSV の PyPI 一括データ（`https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`、2026-11-30 取得、sha256 `6250cd9f…182b`）の `GHSA-*` レコード（GitHub 審査済み）。取り下げ済みを除く。
2. **選定窓（既存と別）**: 公開日 2018-01-01〜2019-12-31 と 2026-01-01〜2026-11-30。既存の cve セットは 2020〜2025 年。
3. **重複除外**: 既存セット（cve の対象・除外候補、heldout、realcode）の勧告 ID と、dev / heldout / cve / realcode のどれかで使ったリポジトリ（pygoat、DVGA、vulpy、dvpwa、DSVW、Tiredful-API、lets-be-bad-guys、skf-labs、cve の 27 リポジトリ、pythondotorg、djangoproject.com、flask、AEGIS 自身）を修正リポジトリとするレコードを除外。
4. クラス: 既存と同じ CWE 対応表（`cwe_class_map`）で最初に対応する CWE。対応しない場合、`other_cwes`（CWE-113/93 ヘッダー注入、90 LDAP、643 XPath、327 弱い暗号、1004/614 Cookie 属性、489/215 デバッグ、470 リフレクション＝AEGIS の「other」規則の対象）を含めば `other`。
5. 修正コミット: 参照 URL に GitHub のコミット URL がちょうど 1 つ。脆弱なコミット = その第 1 親。
6. **順序（既存と別）**: クラスごとに `sha256("cve2:" + GHSA id)` の昇順。クラスはアルファベット順。
7. 各クラスで Q1〜Q4（cve と同じ）を満たす先頭**最大 3 件**。全体で 1 リポジトリ 1 対象（既に選ばれたリポジトリの候補は飛ばす）。
8. 採点範囲 `include`: 正解ファイルの親ディレクトリ。そのディレクトリの .py/.html 非空行が 60,000 行を超える場合（テスト込みの概算）は正解ファイル自体（transformers・web2py・nltk・pydantic-ai の 4 件）。

選定作業は `config/benchmark/cve2-targets.json` に、除外した候補 16 件とその理由（Q1 取得不能 1、Q2 位置を特定できない・Java 2、Q3 クラス不一致 7、リポジトリ重複 6）を記録した。
Q3 の主な判断: changedetection.io（XPath によるファイル読み取りで、コード評価ではない）、apprise（リダイレクト時の認証ヘッダー転送で、オープンリダイレクトではない）、streamlit（キャッシュキーの衝突で、弱い暗号ではない）、taskweaver（コンテナのネットワーク分離）、datamodel-code-generator 2 件（生成コードへのデータ注入で、テンプレート本体は攻撃者が制御しない）、flask-reuploaded（欠陥はファイル名処理で、SSTI は結果）。

**凍結後の範囲変更 1 件**: 初回のベースライン実行は nicegui の `nicegui/elements/plotly/dist/index.js.map`（11 MB の同梱ビルド成果物）が製品の 1 ファイル上限（10 MB）を超えて書き出されず、スクリプトが「範囲内の書き出し漏れ」で中止した（結果は出ていない）。
`dist/` ディレクトリを `exclude_dir_names` に加えて再実行した（realcode の `static/` と同じ扱い）。`dist/` の下に正解はない。正解・対象・include は変えていない。

### 1.2 対象（38 勧告、正解 75 箇所、うち検出可能 52）

| クラス | 対象 | 勧告 | 公開 | ライセンス | 正解（検出可能） |
|---|---|---|---|---|---|
| code-eval | limnoria | GHSA-6g88-vr3v-76mf | 2019 | BSD-3-Clause | 3 (3) |
| code-eval | langflow | GHSA-8qpj-27x8-pwpq | 2026 | MIT | 2 (2) |
| code-eval | diffusers | GHSA-98h9-4798-4q5v | 2026 | Apache-2.0 | 3 (0) |
| command-injection | virtualenv | GHSA-x78j-v8h9-3j2q | 2026 | MIT | 1 (0) |
| command-injection | cai | GHSA-jfpc-wj3m-qw2m | 2026 | 研究用途ライセンス（上流部分は MIT） | 1 (1) |
| command-injection | glances | GHSA-qcpp-8x79-hhp3 | 2026 | LGPL-3.0 | 1 (0) |
| deserialization | lmdeploy | GHSA-2vh9-42vm-xmv2 | 2026 | Apache-2.0 | 1 (1) |
| deserialization | transformers | GHSA-69w3-r845-3855 | 2026 | Apache-2.0 | 1 (1) |
| deserialization | pyod | GHSA-997v-r4v7-9f3g | 2026 | BSD-2-Clause | 1 (1) |
| hardcoded-secret | gradio | GHSA-h3h8-3v2v-rg7m | 2026 | Apache-2.0 | 1 (1) |
| hardcoded-secret | lightrag | GHSA-f4vv-55c2-5789 | 2026 | MIT | 1 (1) |
| insecure-random | openssl-encrypt | GHSA-vfgx-5q85-58q3 | 2026 | Hippocratic License 3.0 | 13 (13) |
| jwt-verification | pyjwt | GHSA-p4g4-x82p-q773 | 2026 | MIT | 1 (0) |
| jwt-verification | mnemosyne | GHSA-xcw4-53cc-hv32 | 2026 | MIT | 1 (0) |
| jwt-verification | authlib | GHSA-wvwj-cvrp-7pv5 | 2026 | BSD-3-Clause | 2 (0) |
| open-redirect | kiwi-tcms | GHSA-gcwf-c25f-p9rv | 2026 | GPL-2.0 | 1 (1) |
| open-redirect | webob | GHSA-6hx8-3wjj-gr8g | 2026 | MIT（docs/license.txt） | 2 (0) |
| open-redirect | web2py | GHSA-rf8c-3f5p-xv45 | 2026 | LGPL-3.0 | 1 (0) |
| other | httpx2 | GHSA-h4x7-gw46-3wm6 | 2026 | BSD-3-Clause | 1 (0) |
| other | moonraker | GHSA-3jqf-v4mv-747g | 2026 | GPL-3.0 | 2 (2) |
| other | aiohttp | GHSA-494j-54xm-rwp3 | 2026 | Apache-2.0 | 1 (0) |
| path-traversal | ragas | GHSA-v2xr-wvrv-p969 | 2026 | Apache-2.0 | 1 (1) |
| path-traversal | nicegui | GHSA-w8wv-vfpc-hw2w | 2026 | MIT | 1 (0) |
| path-traversal | mcp-atlassian | GHSA-p6hp-93wp-fh6p | 2026 | MIT | 3 (3) |
| sql-injection | geopandas | GHSA-6497-prx7-gpmq | 2026 | BSD-3-Clause | 1 (1) |
| sql-injection | django | GHSA-gvg8-93h5-g6qq | 2026 | BSD-3-Clause | 1 (0) |
| sql-injection | mem0 | GHSA-7587-9684-52r6 | 2026 | Apache-2.0 | 3 (3) |
| ssrf | nltk | GHSA-6ww7-3frv-cqxh | 2026 | Apache-2.0 | 1 (0) |
| ssrf | weblate | GHSA-xrwr-fcw6-fmq8 | 2026 | GPL-3.0 | 1 (1) |
| ssrf | pydantic-ai | GHSA-cg7w-rg45-pc59 | 2026 | MIT | 1 (0) |
| ssti | mcp-context-forge | GHSA-vwf3-4xxj-qg6h | 2026 | Apache-2.0 | 1 (1) |
| ssti | dynaconf | GHSA-pxrr-hq57-q35p | 2026 | MIT | 2 (1) |
| xss | geonode | GHSA-rwcv-whm8-fmxm | 2026 | GPL-2.0 | 6 (6) |
| xss | slippers | GHSA-w7rv-gfp4-j9j3 | 2026 | MIT | 1 (1) |
| xss | indico | GHSA-cw24-x4mj-fw3q | 2026 | MIT | 2 (0) |
| xxe | pysaml2 | GHSA-c2vx-49jm-h3f6 | 2018 | Apache-2.0 | 6 (6) |
| yaml-load | pyyaml | GHSA-rprw-h62v-c2w7 | 2019 | MIT | 2 (0) |
| yaml-load | docling-core | GHSA-vqxf-v2gg-x3hc | 2026 | MIT | 1 (1) |

クラス別件数: 3 件 = code-eval、command-injection、deserialization、jwt-verification、open-redirect、other、path-traversal、sql-injection、ssrf、xss。
2 件 = hardcoded-secret（候補 2 件のみ）、ssti（候補 5 件中 2 件が Q1〜Q3 を満たす）、yaml-load（候補 2 件のみ）。
1 件 = insecure-random（候補 2 件、もう 1 件は gradio でリポジトリ重複）、xxe（候補 2 件、もう 1 件は Java）。**weak-password-hash は窓内に候補 0 件**で測れない。
窓の性質上 35/38 件が 2026 年公開で、LLM・エージェント系ライブラリが多い。

### 1.3 正解の付け方

cve と同じ（1 件 = 修正が変更したシンク呼び出しまたは欠陥のある検査、注入系はシンク行、秘密は代入行、局所的なシンクがない検査欠陥は検査の行）。追加した取り決め 2 点:

- 修正コミットがそのクラスの箇所に触れていない場合は、勧告本文が根本原因として示す箇所を正解とした（gradio のセッション署名鍵の固定接尾辞、lightrag の既定 JWT 署名鍵。どちらも修正後も同じ行が残る）。
- 「検出可能」は「パターンまたはテイント規則（関数をまたぐものを含む）が原理的にその行を指摘できる」。検査の網羅性（拒否リスト・サニタイザー・IP 正規化の漏れ）、ライブラリ内部の論理、生成スクリプト内のエスケープ、認可オプションの欠如は false。

正解は `config/benchmark/ground-truth-cve2.json`（file:line と根拠のみ。第三者コード・秘密値は含めない）。**スキャナー実行前にコミット `19a07224` で凍結**した。

### 1.4 ベースライン結果（コミット `21b92186` のスキャナー）

```
uv run python scripts/benchmark_oss.py --set cve2 --fix-check --out /tmp/cve2.json
```

| 指標 | 値 |
|---|---|
| **勧告単位の再現率** | **5/38 = 0.132** |
| 勧告単位（検出可能な正解を含む 22 件） | **5/22 = 0.227** |
| 箇所単位の再現率 | 12/75 = 0.160 |
| 箇所単位（検出可能 52 件） | 12/52 = 0.231 |
| 修正コミットで指摘が消えた | 3/5（limnoria 3→0、geopandas 2→0、docling-core 1→0） |
| 未ラベルの指摘（範囲内、判定していない） | 283 件（範囲内 .py 397,105 行 + .html 4,564 行 = 401.7 KLOC あたり 0.70 件） |

当たった勧告: limnoria（`eval` 3/3 箇所）、geopandas（`text(f"...")`）、lightrag（既定 JWT 秘密）、geonode（テンプレートの `|safe` 6/6）、docling-core（`yaml.load(FullLoader)`）。
修正で消えなかった 2 件はどちらも妥当: geonode は修正後も `|sanitize_html|safe` の形で `|safe` が残る（規則はサニタイズを区別しない）、lightrag は修正が当該行を変えていない。

クラス別（勧告単位）: code-eval 1/3、hardcoded-secret 1/2、sql-injection 1/3、xss 1/3、yaml-load 1/2、その他のクラス（command-injection、deserialization、insecure-random、jwt-verification、open-redirect、other、path-traversal、ssrf、ssti、xxe）は 0。

検出可能なのに見逃した主な勧告と、現行規則との差（規則ファイルで確認）:

| 対象 | 見逃した形 | 現行規則 |
|---|---|---|
| lmdeploy / transformers / pyod | zmq `recv_pyobj()`、`torch.load(...)`、`joblib.load(...)` | `pickle-load` は `pickle`/`cPickle`/`dill`/`jsonpickle`/`marshal` の名前だけ |
| pysaml2（6 箇所） | 標準 `xml.etree.ElementTree.fromstring` | `xxe-external-entities` は `resolve_entities=True`・`setFeature(...external..., True)` だけ |
| openssl-encrypt（13 箇所） | パスワード由来シードでの `random.shuffle`/`np.random.shuffle` | `insecure-random-secret` は代入先の変数名が token/key 等の場合だけ |
| moonraker | `ldap3` の `conn.search(base, filter)` 用のフィルター f-string | `ldap-injection` のシンクは `search_s`/`search_st`/`search_ext_s`（python-ldap）だけ |
| mcp-context-forge / dynaconf | 関数が返す `Environment` に対する `.from_string(...)` | `template-injection` は `jinja2.Environment(...).from_string` の直結形だけ |
| mem0 | 別行で組んだ f-string を `execute_statement(statement=...)` へ | `sql-string-build` は `execute`/`raw`/`text` 系のシンクだけ |
| langflow / cai / ragas / mcp-atlassian / weblate / kiwi-tcms / slippers / gradio | 関数引数・ツール引数・設定値が流れる形、属性経由の redirect、文字列連結の秘密 | テイント規則の入力元は web フレームワークのリクエストだけで、関数・ファイルをまたがない |

### 1.5 既存 cve セットとの比較（同じスキャナー）

| | cve（2020–2025、27 件） | cve2（2018–19・2026、38 件） |
|---|---|---|
| 勧告単位 | 11/27 = 0.407（final-evaluation-v2.md、改善後） | 5/38 = 0.132 |
| 勧告単位（検出可能） | 11/23 = 0.478 | 5/22 = 0.227 |
| 箇所単位 | 14/73 = 0.192 | 12/75 = 0.160 |

cve の値は改善の過程で一度見られたセットでのもので、cve2 との差の一部はセットの性質（2026 年の LLM・エージェント系ライブラリが多く、検出不能な検査欠陥型の勧告が 16/38 件）による。どちらの値も「見逃しの少ない検査」ではないことを示す。

## 2. 実コードセット `--set realcode2`

### 2.1 選定規則と対象（検査前に固定）

- 既存セットで使っていない、財団または確立した保守組織が運営する、意図的に脆弱でない Python Web アプリケーション 3 本（ライブラリではない）:
  pypi/warehouse（PSF の PyPI 本体、Pyramid）、netbox-community/netbox（Django）、wagtail/wagtail（Django CMS）。cve2 の 38 リポジトリとも重ならない。
- 2026-11-30 に既定ブランチ先頭（`git ls-remote <url> HEAD`）で固定。
- 範囲: 主パッケージ直下のサブディレクトリをアルファベット順に取り、共通の除外（`tests/`・`test/`・`migrations/`・`fixtures/`・`static/`・`tests.py`・`test_*.py`・`*.js`）後の .py/.html 非空行の累計が 40,000 行以下に収まるものを採る（超えるものは飛ばして次へ。0 行のディレクトリとパッケージ直下のモジュールは含めない）。

| 対象 | 固定コミット | ライセンス | 範囲 | 範囲内の行数（.py / .html） |
|---|---|---|---|---|
| warehouse | `a8e35ed1b5bcd0cbfa4e2015ad4cf9d5c9378329` | Apache-2.0 | `warehouse/` 下 28 ディレクトリ（accounts、admin、api、…、forklift、…、tuf。manage・oidc・organizations・packaging・subscriptions・templates・utils は予算超過で除外） | 29,786 / 9,719 |
| netbox | `d05e1acf407f1d8bfcae05ff60adfdb7cbaf38e3` | Apache-2.0 | `netbox/` の account、circuits、core、ipam、templates、tenancy、wireless | 29,462 / 10,040 |
| wagtail | `bf14d6cb3fecb54a67d0602a8942f2e044b3c71b` | BSD-3-Clause | `wagtail/` の actions、admin、bin、locales、management、search | 32,516 / 7,453 |

### 2.2 判定と結果

全 40 件を 1 件ずつ固定コミットで読み、`config/benchmark/triage-realcode2.json` に (target, path, line, rule_id) で凍結した（判定の定義は realcode と同じ）。2 回実行して同一の 40 件・未判定 0 件・古い判定 0 件。

| 対象 | 指摘 | true-issue | acceptable | false-positive | 指摘 / KLOC |
|---|---|---|---|---|---|
| warehouse | 21 | 0 | 5 | 16 | 0.53 |
| netbox | 9 | 0 | 7 | 2 | 0.23 |
| wagtail | 10 | 0 | 7 | 3 | 0.25 |
| **合計** | **40** | **0** | **19** | **21** | **0.34**（119.0 KLOC） |

- 適合率（true-issue のみを正）: **0/40 = 0.000**。
- 適合率（acceptable も正）: **19/40 = 0.475**（realcode の改善後 0.895 より大幅に低い）。

ルール別:

| ルール | 件数 | 判定 |
|---|---|---|
| `aegis.python.hardcoded-secret-key` | 16 | すべて false-positive。warehouse の `EventTagEnum`（`enum.StrEnum` のサブクラス）のメンバー 12 件（"account:password:reset" 等のイベント名）、OAuth の `TOKEN_URL`（公開エンドポイント URL）2 件、`PASSWORD_FIELD = "password"`（フィールド名）、開発用モック OAuth の実行時生成トークン |
| `aegis.html.template-safe-filter` | 9 | acceptable（同じテンプレート内の定数 HTML、管理者設定のバナー HTML、開発者が定義するヘルプ・アイコン・ウィジェット設定 JSON） |
| `aegis.python.open-redirect` | 4 | すべて false-positive。netbox は `safe_for_redirect()`、wagtail 3 件は直前の `if` で `url_has_allowed_host_and_scheme(...)` を確認済み |
| `aegis.python.dynamic-import` | 4 | acceptable（自パッケージの CLI モジュール、運用者設定の `SESSION_ENGINE`・`PLUGINS`、`wagtail start` のプロジェクト名衝突確認） |
| `aegis.python.html-marked-safe-interpolated` | 3 | acceptable 2（定数バッジ・定数ヘルプ文）、false-positive 1（netbox `core/tables/jobs.py:104`、直前で `conditional_escape` 済み） |
| `aegis.python.path-traversal-from-input` | 2 | acceptable（warehouse のアップロード名は `_validate_filename` が `/`・`\` を拒否し、正規表現で形式を強制した後に一時ディレクトリで使う） |
| `aegis.python.eval-dynamic` | 1 | acceptable（netbox `nbshell --command`、サーバー CLI の運用者入力） |
| `aegis.python.weak-password-hash` | 1 | acceptable（Have I Been Pwned の k-匿名 API が SHA-1 を要求。`usedforsecurity=False`、保存しない） |

### 2.3 凍結後の使い方

ルール変更後に `--set realcode2` を実行すると、判定ファイルに無い指摘は `untriaged`、消えた指摘は `stale` として出る（`triage.per_target` に対象別の内訳）。
未判定が 1 件でもあれば適合率は出さない（検査不能を合格にしない）。新しい指摘は判定を追記してから値を出すこと。追記した判定は凍結時の判定と区別して記録する。

## 3. 見つかった製品上の問題（本タスクでは未修正）

1. **`hardcoded-secret-key` の列挙型除外が `enum.StrEnum` のサブクラスに効かない**: final-evaluation-v2.md で「列挙型を除外」と修正済みとされるが、warehouse の `class EventTagEnum(enum.StrEnum)` を継承した入れ子クラス（`class EventTag: class Account(EventTagEnum)`）のメンバー 12 件が指摘された。realcode2 の誤検出 21 件中 16 件がこの規則。
2. **`open-redirect` が `if url_has_allowed_host_and_scheme(...)` / `safe_for_redirect(...)` の条件で守られた redirect を指摘する**: realcode2 の 4 件すべて。並行して調整中の規則の評価にこのセットを使う場合、これらが消えるかで効果を測れる（このセットを見て調整しないこと）。
3. **製品の 1 ファイル上限（10 MB）で同梱ビルド成果物（`*.js.map`）が書き出されない**: 製品では「部分的な検査」として扱われるはずで（final-evaluation-v2.md）、ベンチマークは範囲内の欠けとして中止した。対象の正解には影響しない。
4. cve2 の見逃しの型（§1.4 の表）: `torch.load`・`joblib.load`・`recv_pyobj`、標準 `xml.etree`、`ldap3` の `search`、ラッパー関数経由の `from_string`、関数引数からの流れ。

## 4. 制限

- **ラベル付け・判定は 1 人（AI エージェント）**で第三者レビューなし。勧告本文と修正差分から位置を決めたため、修正が触れていない他の脆弱箇所は正解に含まれない。「検出可能」の境界には判断を含む。
- 標本が小さい（38 勧告、クラスあたり 0〜3 件）。クラス別の値は 1 件で大きく動く。信頼区間は計算していない。weak-password-hash は測れない。
- 選定窓の都合で 2026 年公開（LLM・エージェント系ライブラリ）に偏る。cve との差はスキャナーの性能差だけでなくセットの性質の差を含む。
- 修正コミットが 1 つだけ参照されている勧告に限る。pyyaml は勧告が参照する 2018 年のコミット（`load` の既定 Loader の変更）をそのまま使った。
- `include` は正解ファイルの親ディレクトリ（大きいパッケージは当該ファイル）で、関数・ファイルをまたぐ解析は範囲内のファイル間に限られる（例: cai のラッパー `run_command` は範囲外の `src/cai/tools/common.py`）。
- 未ラベルの指摘 283 件は判定していない（誤検出率としては使えない）。
- realcode2 は品質の高い大規模プロジェクトの一部（各 ≤40 KLOC）で、範囲の選び方（アルファベット順の予算内）は機械的で代表性を保証しない。acceptable / false-positive の境界には判断を含むが、true-issue は 0 件で厳格な適合率（0.000）は境界に依存しない。
- `--fix-check` は (パス, ルール) の件数比較で、同じファイルの別の同種指摘が増減すると誤判定しうる。

## 5. 再現手順と変更

```
uv run python scripts/benchmark_oss.py --set cve2 --fix-check --out /tmp/cve2.json
uv run python scripts/benchmark_oss.py --set realcode2 --out /tmp/realcode2.json
```

- 実測: cve2 は 38 対象 + 修正 5 対象の検査で 5 分 36 秒（取得済みの状態）、realcode2 は 1 分 15 秒（取得込み）。cve2・realcode2 とも 2 回実行し、当たり・未ラベル指摘・修正判定（realcode2 は全指摘と判定）の一覧が完全一致。
- `config/benchmark/cve2-targets.json`・`ground-truth-cve2.json`（スキャナー実行前にコミット `19a07224` で凍結。その後の変更は §1.1 の `dist/` 除外のみ）、`config/benchmark/triage-realcode2.json`（対象と全 40 件の判定）。
- `scripts/benchmark_oss.py`: `--set cve2`（cve と同じ照合・勧告単位の再現率・`--fix-check`）、`--set realcode2`（realcode と同じ人手判定の突き合わせ）、`triage.per_target`（対象別の判定・未判定件数）。既存セットの照合・指標の計算は変更していない。
- `tests/unit/test_benchmark_metrics.py`: 対象別の判定集計、セット選択、既存セットとの非重複（リポジトリ・勧告・公開年）、cve2 / realcode2 ファイルの整合性。
- 要件: FR04（静的解析）、FR06（秘密情報検出）。関連: [benchmark-realworld.md](benchmark-realworld.md)、[final-evaluation-v2.md](final-evaluation-v2.md)。
