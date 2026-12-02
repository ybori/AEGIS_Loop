# 第 4 の独立評価セット（cve4）: 選定・凍結（AL-089、2026-12-02）

> **このセットを見てルール・切り出し・プロンプト・予算を直さないこと**（直すと次の評価が楽観的になり、独立セットとして使えなくなる）。

cve3（[benchmark-independent3.md](benchmark-independent3.md)）は切り出しの既定値を選ぶのに使ったため、もう独立していない。
本書は、次の改善（AL-090 の構成 A・B・C の比較など）の効果を偏りなく測るため、AL-061 と同じ方法
（選定規則を先に固定 → 正解を付けて別コミットで凍結 → その後にだけスキャナー・切り出し・AI を実行）で作る第 4 の実勧告セット `cve4` の記録である。
AL-090 の費用を抑えるため、AL-061 と違い **中小規模の対象 10〜15 件** に絞る。

**本節（§1.1）は、どの候補の勧告 ID・リポジトリも一覧にする前、候補のコードを読む前に、単独のコミットとして固定した。**
固定の前に見たのは、OSV 一括データの集計値だけである（公開年ごとの件数と、下の除外を適用した後のクラスごとの残り件数。個々の勧告は見ていない）。

## 1. 実勧告セット `--set cve4`

### 1.1 選定規則（候補を一覧にする前に固定）

1. **出典**: OSV の PyPI 一括データ（`https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`、2026-12-02 09:30 UTC 取得
   （応答の Last-Modified は 2026-12-02 07:33:24 GMT）、38,396,743 バイト、sha256 `688ab5ad6f2237be993128d2fb984c692b45caf6b4edb1ba84323cb3d7638649`）の
   `GHSA-*` レコード（GitHub 審査済み）。取り下げ（`withdrawn`）済みを除く。`affected[]` に PyPI のパッケージを 1 つ以上持つもの。
2. **選定窓**: 公開 2018-01-01〜2026-11-30（この一括データの GHSA レコードがある全期間。2026-12 は取得日の前日・当日分で更新中の可能性があるため除く）。
   - 既存の窓は cve = 2020〜2025、cve2 = 2018〜2019 と 2026-01〜11、cve3 = 2020〜2025（cve の残り）で、**使われていない窓はもう無い**。
     そこで、全期間の母集団から既に使った・候補として見た勧告・リポジトリ・パッケージをすべて除き、新しい塩の擬似乱順で選ぶ。
   - 公開年ごとの件数（取り下げを除く GHSA）: 2018 113、2019 106、2020 141、2021 515、2022 1,338、2023 502、2024 674、2025 704、2026-01〜11 2,598、2026-12 9。
     うち規則 4・5（対応表の CWE と修正コミット URL がちょうど 1 つ）を満たすもの: 2018 15、2019 15、2020 20、2021 62、2022 130、2023 100、2024 163、2025 186、2026-01〜11 481、2026-12 1。
3. **重複除外**（どれか 1 つに当たれば除く）:
   - 勧告 ID: cve・cve2・cve3 の `targets` と `skipped_candidates`、heldout、realcode、realcode2 の各ファイルに現れる GHSA ID（計 146 件）。
   - CVE 別名: 上の勧告のレコード（この一括データ）の `aliases` と別名を共有するレコード。
   - **パッケージ**: 上の勧告のレコードの `affected[]` にある PyPI パッケージ名（PEP 503 で正規化）を 1 つでも含むレコード。
   - リポジトリ（`owner/repo`、大文字小文字を区別しない、末尾 `.git` を除く）: dev（pygoat、Damn-Vulnerable-GraphQL-Application、vulpy、dvpwa）、
     heldout（DSVW、Tiredful-API、lets-be-bad-guys、skf-labs）と heldout の除外候補（Vulnerable-Flask-App）、cve・cve2・cve3 の対象と除外候補のすべてのリポジトリ、
     realcode（pythondotorg、djangoproject.com、flask）、realcode2（warehouse、netbox、wagtail）、AEGIS 自身（ybori/AEGIS_Loop）、
     および本リポジトリの文書・設定で言及した外部ツール・連携先のリポジトリ（semgrep/semgrep、opengrep/opengrep、gitleaks/gitleaks、aquasecurity/trivy、sigstore/cosign、DefectDojo/django-DefectDojo、security/advanced-security）を修正リポジトリとするレコード。
4. **クラス**: AL-061 と同じ CWE 対応表（`cwe_class_map`）で `database_specific.cwe_ids` の最初に対応する CWE。CWE-502 は要約に yaml を含めば yaml-load、
   CWE-347 は要約・本文に jwt を含むものだけ。対応しない場合、`other_cwes`（CWE-113/93/90/643/327/1004/614/489/215/470）を含めば `other`。
5. **修正の特定**: 参照 URL に `https://github.com/<owner>/<repo>/commit/<40 桁>` がちょうど 1 つ（1 リポジトリ・1 SHA）。脆弱なコミット = その第 1 親。
6. **順序（既存と別の塩）**: クラスごとに `sha256("cve4:" + GHSA id)`（UTF-8、16 進小文字）の昇順。クラスはアルファベット順。
7. **規模の上限（Q5、選定の前に決定）**: 脆弱なコミットでリポジトリが追跡する全 `*.py` ファイル（`git ls-tree -r`、テスト・例・同梱コードを含む）の
   **非空行の合計が 20,000 行以下**。理由:
   - AL-090 の構成 B（全関数を単位に厳密に読む）・C（B ＋ 呼び出しグラフ）は、採点範囲のすべての関数を新しいコンテキストで読むため、費用が範囲の行数にほぼ比例する。
     15 件 × 20,000 行 = 最大 300,000 行で、cve3 全 40 対象の範囲内 .py 231,460 行と同程度に収まる（実際の範囲は正解ファイルの親ディレクトリなので、これより小さい）。
   - 範囲ではなくリポジトリ全体で数えるのは、構成 C の呼び出しグラフや呼び出し元・先の要約が範囲外のコードにも及ぶため、その費用も抑えるため。
   - 上限は件数の多寡ではなく費用から決めた（候補の行数分布は見ていない）。上限で除いた候補は理由とともに記録する。
8. **件数（10〜15 件）と採り方**:
   - 第 1 巡: クラスをアルファベット順に処理し、各クラスで Q1〜Q5 を満たす先頭の **1 件** を採る。全体で 1 リポジトリ 1 対象（既に採ったリポジトリの候補は飛ばして記録する）。
     第 1 巡で 15 件に達したらそこで止める。
   - 第 1 巡が 10 件未満なら第 2 巡: クラスをアルファベット順に、各クラスの次の合格候補を 1 件ずつ採り、**合計 10 件に達した時点で止める**。
     それでも 10 件に届かなければ第 3 巡以降を同様に行う。候補が尽きたクラスは飛ばす。窓・規則・上限を後から広げない（10 件に届かなければ届かないまま記録する）。
9. **Q1〜Q4**（AL-061 と同じ）:
   - Q1 修正コミットとその親が GitHub から取得でき、親との差分が実際の修正である。
   - Q2 脆弱なコード（シンク、または欠陥のある検査）が親コミットの Python ソースかサーバー側テンプレートにあり、修正差分から位置を特定できる
     （修正がその箇所に触れない場合は勧告本文が根本原因として名指しする箇所）。JS/TS/Java などの他言語、依存更新のみ、設定名の変更のみは不可。
   - Q3 勧告の内容がそのクラスの実例である（CWE を副次的に挙げただけの DoS、パスワード以外のハッシュ用途、検査器の検出漏れなどは不可）。
   - Q4 脆弱なコミットにライセンスファイルがある（ライセンスを記録。第三者コードはリポジトリに置かない）。
   - 判定の順は Q1 → Q5（行数）→ Q2 → Q3 → Q4。最初に落ちた理由を記録する。
10. **採点範囲 `include`**: 正解ファイルの親ディレクトリ（AL-061 と同じ。Q5 により 60,000 行を超える場合は起こらないが、規則は同じとする）。
    共通の除外 `exclude_dir_names` は `["dist"]`（AL-061 と同じ）。
11. **正解の付け方**: AL-061（[benchmark-independent3.md](benchmark-independent3.md) §1.4）と同じ。
    1 件 = 修正が変更したシンク呼び出しまたは欠陥のある検査。注入系はシンク行、設定・秘密は代入行、局所的なシンクのない検査欠陥は検査の行。
    修正がそのクラスの箇所に触れない場合は勧告本文が根本原因とする箇所。検査を追加しただけの修正は、検査が挿入された位置の直後の処理行。
    固定の宛先への呼び出しや、勧告が脆弱性ではないと明記した防御の強化箇所は正解にしない。
    「検出可能」は AL-061 と同じ定義（パターンまたはテイント規則（関数をまたぐものを含む）が原理的にその行を指摘できる。検査・サニタイザーの網羅性、ライブラリ内部の論理、認可・検証オプションの欠如などは false）。
12. **独立性の約束**: 凍結コミットまで、cve4 の対象に対してスキャナー（Semgrep・Gitleaks・Bandit・Opengrep）、地図・切り出し、AI、ベンチマーク用スクリプトを一度も実行しない。
    候補について読むのは、勧告本文、修正コミットとその親の差分、ライセンスファイル、正解行の確認、Q5 の行数の集計だけ。何も調整しない。
    深刻度は AL-064 の形式で勧告レコードから写すだけで、選定には使わない。

### 1.2 選定の結果と除外（選定ログ）

規則の適用結果（`config/benchmark/cve4-targets.json` の `selection_rule`）: 規則 4・5 を満たし窓内のレコードのうち、勧告 ID の重複で 146 件、CVE 別名の重複で 0 件、
リポジトリの重複で 431 件、パッケージの重複で 14 件を除いた（窓外は 2026-12 の 1 件）。残り 581 件のクラス別候補数は
path-traversal 170、xss 130、ssrf 59、deserialization 54、command-injection 47、code-eval 44、open-redirect 25、sql-injection 19、other 17、xxe 8、yaml-load 4、ssti 3、insecure-random 1、
**hardcoded-secret 0、jwt-verification 0、weak-password-hash 0**（この 3 クラスは測れない）。

規則 8 の第 1 巡で 13 クラスすべてに合格候補があり、**13 件**（10〜15 件の範囲内）になったため、第 2 巡は行っていない。
候補を見た順（クラスごとの `sha256("cve4:" + id)` 順）に 59 件を判定し、46 件を除外、13 件を採った。除外の内訳: **Q5（行数の上限）38**、Q2 5、Q1/Q2 1、Q3 1、Q4 1。
リポジトリ重複による除外は 0（同じリポジトリの候補 h2o-3・flyto-core・yt-dlp・MONAI は、どれも先に Q5 で落ちた）。
各候補の理由は `skipped_candidates` に英語で記録した。

| クラス | 勧告 | リポジトリ | 理由 |
|---|---|---|---|
| code-eval | GHSA-58m3-rcvp-f9ww | h2oai/h2o-3 | Q5: 171,909 行 |
| code-eval | GHSA-gjgx-rvqr-6w6v | mesop-dev/mesop | Q5: 39,434 行 |
| command-injection | GHSA-42h4-v29r-42qg | yt-dlp/yt-dlp | Q5: 205,447 行 |
| command-injection | GHSA-g3gw-q23r-pgqm | yt-dlp/yt-dlp | Q5: 229,216 行 |
| command-injection | GHSA-w889-685w-c8fh | python-pillow/Pillow | Q5: 64,178 行 |
| command-injection | GHSA-h9f9-h6gm-wc85 | flytohub/flyto-core | Q5: 189,145 行 |
| command-injection | GHSA-cj5w-8mjf-r5f8 | jupyterlab/jupyterlab-git | Q2: 修正は TypeScript（`src/commandsAndMenu.tsx`）だけ。端末に `cd <path>` を送るのはフロントエンド |
| command-injection | GHSA-9w7f-m4j4-j3xw | Gerapy/Gerapy | Q5: 23,462 行 |
| command-injection | GHSA-mq26-g339-26xf | pypa/pip | Q5: 197,011 行 |
| deserialization | GHSA-x563-6hqv-26mr | ibis-project/ibis | Q5: 127,703 行 |
| deserialization | GHSA-2vj5-px25-gjrp | pytorchlightning/pytorch-lightning | Q5: 76,484 行 |
| deserialization | GHSA-gh9r-c94j-cmp5 | stanfordnlp/stanza | Q5: 94,219 行 |
| deserialization | GHSA-r54c-2xmf-2cf3 | modelscope/ms-swift | Q5: 65,237 行 |
| deserialization | GHSA-h7xg-cmpp-48hf | h2oai/h2o-3 | Q5: 171,909 行 |
| deserialization | GHSA-vxp9-wv2f-wqmw | apache/superset | Q5: 24,252 行 |
| deserialization | GHSA-r38r-qp28-2m63 | python-rope/rope | Q5: 29,026 行 |
| deserialization | GHSA-wfq2-52f7-7qvj | trailofbits/fickling | Q3: pickle 検査器の検出漏れ（runpy が拒否リストにない）。パッケージ自身の逆シリアル化ではない（cve3 の picklescan と同じ判断） |
| deserialization | GHSA-hrmc-jmp7-mpm2 | h2oai/h2o-3 | Q5: 173,286 行 |
| deserialization | GHSA-8278-88vv-x98r | tenable/integration-jira-cloud | Q4: 脆弱なコミットにライセンスファイルがない（setup.py が MIT と宣言するだけ） |
| deserialization | GHSA-5wvp-7f3h-6wmm | apache/arrow | Q5: 85,341 行 |
| deserialization | GHSA-mwgj-7x7j-6966 | facebookresearch/ParlAI | Q5: 99,723 行 |
| deserialization | GHSA-w69q-w4h4-2fx8 | google-deepmind/reverb | Q2: 脆弱なコードと修正が C++（`reverb/cc/tensor_compression.cc`） |
| deserialization | GHSA-89gg-p5r5-q6r4 | Project-MONAI/MONAI | Q5: 216,330 行 |
| deserialization | GHSA-3r7g-mq96-7hhc | PyTables/PyTables | Q5: 83,582 行 |
| deserialization | GHSA-p8cm-mm2v-gwjm | Project-MONAI/MONAI | Q5: 209,623 行 |
| deserialization | GHSA-74vm-8frp-7w68 | WaterFutures/EPyT-Flow | Q5: 42,022 行 |
| deserialization | GHSA-5qwj-342r-h886 | erdogant/pypickle | Q1/Q2: 参照コミットの親（版 1.2.0）は既定で制限つきの unpickler を使っており、参照コミットはそれを許可リスト方式に書き直すもの。勧告（1.1.5 以前）の無制限の読み込みは親にはなく、位置を特定できない |
| open-redirect | GHSA-v936-j8gp-9q3p | matrix-org/synapse | Q5: 159,274 行 |
| other | GHSA-r374-rxx8-8654 | paramiko/paramiko | Q5: 26,556 行 |
| path-traversal | GHSA-579p-qf78-fqm2 | clearml/clearml | Q5: 187,671 行 |
| path-traversal | GHSA-h36j-8vv3-cj52 | onnx/onnx | Q5: 80,779 行 |
| path-traversal | GHSA-h6m2-r6h9-4c44 | blacklanternsecurity/bbot | Q5: 62,312 行 |
| path-traversal | GHSA-6wcv-rj3c-mhv3 | tmatens/compose-lint | Q5: 48,432 行 |
| path-traversal | GHSA-wxcx-gg9c-fwp2 | pytorch/serve | Q5: 31,402 行 |
| path-traversal | GHSA-3363-2ph6-35wh | pipecat-ai/pipecat | Q5: 154,222 行 |
| path-traversal | GHSA-vvxm-vxmr-624h | open-webui/open-webui | Q5: 71,125 行 |
| sql-injection | GHSA-x783-xp3g-mqhp | MervinPraison/PraisonAI | Q5: 542,110 行 |
| sql-injection | GHSA-2vpq-fh52-j3wv | snowflakedb/snowflake-connector-python | Q5: 60,880 行 |
| ssrf | GHSA-h47f-gmjp-m7rr | oscal-compass/compliance-trestle | Q5: 60,756 行 |
| ssrf | GHSA-c9hr-64h3-gxpc | flytohub/flyto-core | Q5: 195,161 行 |
| ssrf | GHSA-824w-x939-6cmc | tensorzero/tensorzero | Q5: 24,575 行 |
| ssrf | GHSA-hhfx-wfvq-7g9c | microsoft/mcp | Q2: 脆弱なコードと修正が C#（`KustoClient.cs`・`ResourceHealthService.cs`） |
| xss | GHSA-p6rw-44q7-3fw4 | jupyter/nbdime | Q2: 修正（マージの第 1 親との差分）は `packages/` 下の TypeScript だけ |
| xss | GHSA-947x-pv47-pp3q | webrecorder/pywb | Q5: 22,407 行 |
| xss | GHSA-6hcj-qrw3-m66q | beancount/fava | Q2: 修正は `frontend/` 下の TypeScript / Svelte だけ |
| xxe | GHSA-f5gc-p5m3-v347 | petl-developers/petl | Q5: 28,276 行 |

判断を含む採用（記録のため明示）:

- **banks**（code-eval）: レコードの CWE は CWE-470（other の対象）と CWE-94 の順で、対応表で最初に対応するのは CWE-94。攻撃者がテンプレート本文に書いた `import_path` を
  `importlib.import_module` + `getattr` で解決して呼ぶ（任意の関数を選んで実行できる）ため、コードの評価の実例として採った（入力が「実行するコードの選択」であり、データではない）。
- **lookatme**（command-injection）: Markdown のコードブロックに書かれたコマンドを、既定で読み込まれる terminal 拡張が実行する。コマンド文字列そのものが信頼できない入力から来るため OS コマンド実行の実例とした
  （cve3 の pgadmin4 と同じく「入力がスクリプトか、データか」で判断）。修正は拡張の自動読み込みの停止と確認プロンプトの追加で、実行箇所には触れない。
- **restrictedpython**（other）: 最初に対応するのは other_cwes の CWE-470。書式文字列のフィールド解決（`string.Formatter.get_field`）で属性を外部入力が選べるサンドボックス脱出で、
  外部入力による属性の選択（CWE-470）の実例として採った。拒否リストの網羅性の問題なので検出不能扱い。
- **wsgidav**（sql-injection）: 脆弱なのはパッケージに同梱された `wsgidav/samples/` の MySQL プロバイダーで、既定では有効でない（勧告に明記）。Q2 の「Python ソース」に当たるため採った。

Q5 の行数は、脆弱なコミットの `git ls-tree -r` で追跡される `*.py` blob（シンボリックリンクとサブモジュールは数えない）の非空行の合計で、各対象の `py_lines_repo` に記録した。
取得は `git init` + `git fetch --depth 2 origin <修正コミット>` で、作業ツリーは作っていない（第三者コードを展開・実行していない）。

### 1.3 対象（13 勧告、正解 27 箇所、うち検出可能 22。検出可能な正解を含む勧告 10）

| クラス | 対象 | 勧告 | 公開 | ライセンス | .py 非空行 | 正解（検出可能） | CVSS v3 | GHSA |
|---|---|---|---|---|---|---|---|---|
| code-eval | banks | GHSA-64vx-6h2c-rjh7 | 2026 | MIT | 2,985 | 1 (1) | 7.5 High | HIGH |
| command-injection | lookatme | GHSA-c84h-w6cr-5v8q | 2020 | MIT | 3,208 | 1 (1) | 9.3 Critical | CRITICAL |
| deserialization | rediswrapper | GHSA-vrcf-g539-x6h3 | 2019 | MIT | 516 | 1 (1) | 9.8 Critical | CRITICAL |
| insecure-random | python-oauth2 | GHSA-rv8h-p43r-4x5r | 2022 | MIT | 2,210 | 3 (3) | 3.7 Low | MODERATE |
| open-redirect | django-grappelli | GHSA-9x43-5qcq-h79q | 2023 | BSD-3-Clause | 2,057 | 5 (5) | 6.1 Medium | MODERATE |
| other | restrictedpython | GHSA-hp3v-5vw7-fx9w | 2026 | ZPL-2.1 | 5,276 | 1 (0) | 8.4 High | HIGH |
| path-traversal | blender-mcp | GHSA-4h8q-hh2j-755w | 2026 | MIT | 4,003 | 1 (1) | 5.3 Medium | MODERATE |
| sql-injection | wsgidav | GHSA-p6gw-4frg-j7jw | 2026 | MIT | 15,479 | 6 (6) | v3 なし（v4 のみ） | HIGH |
| ssrf | python-utcp | GHSA-ppx3-28rw-8fpf | 2026 | MPL-2.0 | 16,874 | 2 (0) | 4.7 Medium | MODERATE |
| ssti | psiturk | GHSA-9mq4-9556-6qxq | 2023 | MIT | 6,558 | 2 (2) | 8.8 High | HIGH |
| xss | collective-task | GHSA-4r9h-x77w-mffv | 2022 | GPL-2.0-or-later（`docs/LICENSE.GPL`） | 1,756 | 2 (0) | 6.1 Medium | MODERATE |
| xxe | svglib | GHSA-3vcg-8p79-jpcv | 2021 | LGPL-3.0 | 2,601 | 1 (1) | 9.8 Critical | CRITICAL |
| yaml-load | transmute-core | GHSA-w9cp-3x79-2p8p | 2023 | MIT | 4,566 | 1 (1) | 9.8 Critical | CRITICAL |

固定したコミット（脆弱 = 修正の第 1 親 / 修正）:

| 対象 | リポジトリ | 脆弱なコミット | 修正コミット | 採点範囲 `include` |
|---|---|---|---|---|
| banks | masci/banks | `3c9d09ddccf20dc020853c9a68306d373a31bbab` | `e443f112b80a20ac24438afe4eb8f8a746a8396d` | `src/banks/extensions/` |
| lookatme | d0c-s4vage/lookatme | `f5d5f8b907ec37e54d49dcc69b35fc009e1760d3` | `72fe36b784b234548d49dae60b840c37f0eb8d84`（マージ） | `lookatme/contrib/` |
| rediswrapper | frostming/rediswrapper | `45b6364761dec9d0660e6ec265b79030ea703635` | `748f60bafd857c24f65683426f665350e2c3f91b`（マージ） | `rediswrapper/` |
| python-oauth2 | joestump/python-oauth2 | `25f46b840a3ae58a91c794990f4aa7e55159c5c2` | `82dd2cdd4954cd7b8983d5d64c0dfd9072bf4650` | `oauth2/` |
| django-grappelli | sehmaschine/django-grappelli | `55f88d661c28598d059cf81dbfd38dacb945662f` | `4ca94bcda0fa2720594506853d85e00c8212968f` | `grappelli/views/` |
| restrictedpython | zopefoundation/RestrictedPython | `bd256e6ad046a6739ada1a01b812057ac7bc8098` | `3b47440070b91f8807c2b2998aca99e94783639a` | `src/RestrictedPython/` |
| blender-mcp | ahujasid/blender-mcp | `584e892695deb28d8f09b258db981006bbb1b229` | `30a3308446cd8f81a9446e5a2ed657c0d8d86072` | `""`（リポジトリ直下。正解ファイル `addon.py` の親） |
| wsgidav | mar10/wsgidav | `67abdbd7d622fcf29aefdfbd0c9910de9e0c8b3d` | `6f35776c9188f130ab044ce557015d51aaa83500` | `wsgidav/samples/` |
| python-utcp | universal-tool-calling-protocol/python-utcp | `244df66da6be64bcda2702a8d198b685f52ea46a` | `fc3268e2a62e1181f91a63faf0a9bcee7639db29` | `plugins/communication_protocols/gql/src/utcp_gql/`、`…/websocket/src/utcp_websocket/` |
| psiturk | NYUCCL/psiTurk | `231d566ea3a76534a507dd68840524952c10d5d9` | `47787e15cecd66f2aa87687bf852ae0194a4335f` | `psiturk/` |
| collective-task | collective/collective.task | `42f9df8278dff97a37629f5a5482002a3f50969d` | `1aac7f83fa2c2b41d59ba02748912953461f3fac` | `src/collective/task/browser/` |
| svglib | deeplook/svglib | `c20d0ea234b734a1f1b04658c9cd6a45b47756ae` | `35686a130ed260c71a382a8f83d41fd31a46704d` | `svglib/` |
| transmute-core | toumorokoshi/transmute-core | `ff118e01e42bc224cdf2d7523c3b287aae40d669` | `29bf82eb8ed9926d31eec90aec482ecc0dcb23f0` | `transmute_core/contenttype_serializers/` |

- 各対象の脆弱なコミットが修正コミットの第 1 親であることを、取得したオブジェクトで確かめた（`git rev-parse <fix>^1`）。
- クラス別: 13 クラス各 1 件。hardcoded-secret・jwt-verification・weak-password-hash は候補 0 件で測れない。
- 公開年: 2019 1、2020 1、2021 1、2022 2、2023 3、2026 5。
- リポジトリ全体の .py 非空行は 516〜16,874 行（合計 68,089 行）。cve3 の対象（salt・sentry など大規模なものを含む）より小さい。
- ライセンス: 第三者コードは作業ディレクトリ（git に無視させた一時ディレクトリ）に取得するだけでリポジトリに置かない。collective-task はルートではなく `docs/LICENSE.GPL`・`docs/LICENSE.rst` にある（cve3 の omero-web と同じ扱い）。

### 1.4 正解（27 箇所）

AL-061（[benchmark-independent3.md](benchmark-independent3.md) §1.4）と同じ取り決め。正解は `config/benchmark/ground-truth-cve4.json`（file:line と根拠のみ。第三者コードは含めない）。
各行は、取得したオブジェクトから脆弱なコミットの該当行を表示して確かめた。

| 対象 | パス:行 | クラス | CWE | 検出可能 | 根拠（要約） |
|---|---|---|---|---|---|
| banks | `src/banks/extensions/completion.py:95` | code-eval | CWE-94 | true | テンプレート本文の Tool JSON の `import_path` を `importlib.import_module` で解決（次行の `getattr` で任意の関数） |
| lookatme | `lookatme/contrib/terminal.py:73` | command-injection | CWE-78 | true | Markdown の terminal コードブロックのコマンドで `urwid.Terminal(shlex.split(...))` を起動（勧告が terminal.py を名指し。修正はこの行に触れない） |
| rediswrapper | `rediswrapper/models.py:206` | deserialization | CWE-502 | true | `to_value()` が redis の値をすべて `pickle.loads`（文字列は pickle せずに保存していた） |
| python-oauth2 | `oauth2/__init__.py:167` | insecure-random | CWE-330 | true | `generate_nonce()` が `random.randint` |
| python-oauth2 | `oauth2/__init__.py:172` | insecure-random | CWE-330 | true | `generate_verifier()` が `random.randint` |
| python-oauth2 | `oauth2/__init__.py:512` | insecure-random | CWE-330 | true | `Request.make_nonce()` が `random.randint` |
| django-grappelli | `grappelli/views/switch.py:39, 43, 50, 54, 69`（5 箇所） | open-redirect | CWE-601 | true | `redirect(request.GET.get("redirect"))`。同じ関数内の検査は `startswith("/")` だけで `//host` を通す（局所的なシンクがあるのでシンク行） |
| restrictedpython | `src/RestrictedPython/Guards.py:257` | other | CWE-470 | false | `safer_getattr` が `string.Formatter` とその `get_field` 等を拒否しない。修正は検査の挿入だけなので、挿入位置の直後の行 |
| blender-mcp | `addon.py:831` | path-traversal | CWE-22 | true | API 応答のキー `include_path` を `os.path.join(temp_dir, ...)` した先へ `open(..., "wb")` |
| wsgidav | `wsgidav/samples/mysql_dav_provider.py:391, 404, 443, 456, 497, 508`（6 箇所） | sql-injection | CWE-89 | true | URL のレコードキー `pri_key_value` を連結した SELECT の `cursor.execute`（3 関数 × 数値・文字列の分岐）。表名は実在の表と照合済みと勧告が述べるため、`DESCRIBE` 等の表名連結は正解にしない |
| python-utcp | `plugins/communication_protocols/gql/src/utcp_gql/gql_communication_protocol.py:44` | ssrf | CWE-918 | false | `_enforce_https_or_localhost` の `startswith("http://127.0.0.1")` 等の接頭辞検査（`http://127.0.0.1.attacker.example` を通す）。シンクは別関数なので検査の行 |
| python-utcp | `plugins/communication_protocols/websocket/src/utcp_websocket/websocket_call_template.py:87` | ssrf | CWE-918 | false | `validate_url` の同じ接頭辞検査（`ws://localhost.evil.com` を通す） |
| psiturk | `psiturk/experiment.py:384` | ssti | CWE-1336 | true | `insert_mode()` が `request.args["mode"]` をテンプレート文字列に連結した後の `render_template_string`（advertisement） |
| psiturk | `psiturk/experiment.py:410` | ssti | CWE-1336 | true | 同上（give_consent） |
| collective-task | `src/collective/task/browser/table.py:61` | xss | CWE-79 | false | `UserColumn.renderCell` が氏名を無害化せずに返す（z3c.table のセル描画の意味論が要る。局所的な HTML の組み立てはない） |
| collective-task | `src/collective/task/browser/table.py:120` | xss | CWE-79 | false | `AssignedGroupColumn.renderCell` がグループ名を無害化せずに返す（勧告が名指し） |
| svglib | `svglib/svglib.py:1433` | xxe | CWE-611 | true | `etree.XMLParser` を `resolve_entities` の既定値で作る（cve3 の python-docx・guardrails と同じ扱い） |
| transmute-core | `transmute_core/contenttype_serializers/yaml_serializer.py:30` | yaml-load | CWE-502 | true | リクエスト本文への `yaml.load(raw_bytes, Loader=yaml.Loader)` |

CWE は各勧告でクラスを決めた CWE（規則 4）。正解にしなかった箇所: collective-task の `ReviewStateColumn`（同じ修正で無害化されたが、ワークフロー設定のラベルで利用者の入力ではない）、
python-utcp の OAuth2 の `token_url` への POST（同じ修正コミットで直っているが別の勧告 GHSA-8cp3-qxj6-px34・GHSA-9qhg-99ww-9mqc の箇所）、
wsgidav の表名・列名の連結（防御の強化）。

### 1.5 深刻度のメタデータ（AL-064 の形式）

各対象の `severity` に、§1.1 と同じ一括データ（sha256 で照合）の勧告レコードの `severity[]` と GHSA の `database_specific.severity` を写した。**選定には使っていない**（対象を決めた後に付けた）。
`scripts/advisory_severity.py` に `--set cve4`（一括データの出所は選定に使った `osv_dump`）を加えただけで、計算は変えていない。

- `uv run python scripts/advisory_severity.py --set cve4 --dump all.zip --check` → `ok: 13 advisories`。
- 既存セットの出力が変わらないこと: AL-061 の一括データ（sha256 `3f0c3db0…af1f`）で cve・cve2・cve3 の `--check` がそれぞれ `ok: 27 / 38 / 40 advisories`。
  さらに 3 セットを書き換えモードで再生成し、ファイルがバイト単位で変わらないこと（`git status` で差分なし、cve3 の sha256 `42b86cab…3d21` は AL-064 の記録と一致）を確かめた。

| CVSS v3（基本値は AL-061 の関数で計算、全件 v3.1） | 勧告 |
|---|---|
| Critical（4） | lookatme 9.3、rediswrapper 9.8、svglib 9.8、transmute-core 9.8 |
| High（3） | banks 7.5、restrictedpython 8.4、psiturk 8.8 |
| Medium（4） | django-grappelli 6.1、blender-mcp 5.3、python-utcp 4.7、collective-task 6.1 |
| Low（1） | python-oauth2 3.7 |
| v3 なし（1） | wsgidav（CVSS v4 のみ。GHSA ラベル HIGH） |

- GHSA ラベル: CRITICAL 4、HIGH 4、MODERATE 5。v3 の区分とラベルが食い違うのは python-oauth2（3.7 Low / MODERATE）の 1 件。
- CVSS v4 のベクトルは 10 件にあり記録したが、基本値は計算せず null（AL-061 と同じ）。

### 1.6 凍結と未使用の記録

- 選定規則のコミット: `0e0ac3d`（§1.1 のみ。候補を一覧にする前）。
- **対象・正解の凍結コミット: `e42598a24ff3f15a01d1ef72e89d59813e42e5a7`**（`config/benchmark/cve4-targets.json`・`ground-truth-cve4.json` を追加したコミット）。凍結後、対象・正解・include は変えない。
  凍結後のコミット（SHA の記録と Issue の更新）は文書だけで、2 つの JSON には触れていない。
- **cve4 は、凍結の時点でどの評価にも使っていない**。cve4 の対象に対して、スキャナー（Semgrep・Gitleaks・Bandit・Opengrep）、地図・切り出し（codemap・slicer）、AI、
  ベンチマーク用スクリプト（`benchmark_oss.py`・`codemap_bench.py`・`codemap_export_slices.py`・`slice_coverage.py`・`ai_audit_bench.py`）を一度も実行していない。
  候補について行ったのは、勧告本文の閲覧、`git fetch --depth 2` での修正コミットと親の取得、差分・ライセンスファイル・正解行の閲覧、Q5 の行数の集計だけである。ルール・切り出し・プロンプト・予算は何も変えていない。
- 単体テスト（`tests/unit/test_benchmark_metrics.py`、`test_advisory_severity.py`、全セットを回す `test_ai_audit_bench.py` の対象ガード）は cve4 の JSON（URL・コミットの形式、整形、非重複）を読むだけで、対象のコードを取得・解析・実行しない。
- 最初の使用は AL-090（構成 A・B・C の比較）の予定。使ったら、その時点で本書に「どの評価に使ったか」を追記すること。
- **使用の記録（2026-12-02、AL-090 段 2）**: [事前登録](AL-090-prereg.md)（コミット `50764ac`）の後に、`scripts/abc_packets.py --set cve4` で
  対象を取得し、隔離コンテナで地図（codemap）を作り、構成 A の切り出しと A・B・C の盲検査読パケットを作った（AI は不使用、採点・範囲の数え上げはしていない。
  正解ファイルは開いていない）。マニフェストは [data/al090-manifest.json](data/al090-manifest.json)。このとき `benchmark_oss.subset_commit` の
  空の include（blender-mcp）の不具合を直した（AL-090-prereg.md §14）。

## 2. 既知の偏りと制限

- **ラベル付けは 1 人（AI エージェント）**で第三者レビューなし。修正差分と勧告本文から位置を決めたため、修正が触れていない他の脆弱箇所は正解に含まれない。
  Q3（クラスの実例か）と「検出可能」の境界には判断を含む（§1.2 の判断を含む採用 4 件、§1.4 の detectable）。
- **標本が小さい**: 13 勧告、クラスあたり 1 件。1 件の差が 7.7 ポイント。クラス別の比較には使えない。信頼区間は計算していない。hardcoded-secret・jwt-verification・weak-password-hash は測れない。
- **規模の上限による偏り**: Q5 で 38 件（判定した 59 件の 64%）を除いた。大規模なフレームワーク・ML 基盤（h2o-3、MONAI、pip、yt-dlp、superset など）は入らず、
  小さなライブラリ・単機能のツールに偏る。小さい対象では範囲が狭く切り出しも短いため、cve3 より再現率・範囲の網羅率が高く出る可能性がある。cve3 との数値の直接比較には注意すること。
- **箇所単位の偏り**: wsgidav（6）と django-grappelli（5）で正解 27 箇所の 41% を占める。勧告単位を主指標とする。
- **検出可能でない勧告は 3 件**（restrictedpython、python-utcp、collective-task）。うち 2 件は接頭辞・拒否リストの網羅性で、AI の論理の読解を測る材料はこの 3 件しかない。
- **母集団の重なり**: 2018〜2026-11 の全期間から既存の勧告・リポジトリ・パッケージを除いて選んだ。cve2（2026 年の LLM・エージェント系が多い）や cve（2020〜2025）を見て行ったルール改善が、
  同じ傾向の勧告（banks・blender-mcp・python-utcp などの 2026 年の LLM 周辺ツール）に有利に働く可能性は残る。
- **規則を固定する前に集計値を見た**: §1.1 の前に、公開年ごとの件数に加え、除外を適用した後のクラスごとの残り件数（個々の勧告は見ていない）を見た。
  件数の範囲（10〜15）と第 1 巡の 1 クラス 1 件はこれと矛盾しないように決めており、この集計が規則の形に影響した可能性はある。
- **古いコード**: python-oauth2（Python 2 時代）、rediswrapper（`basestring`）、collective-task（Plone / Python 2 互換）。解析器が構文解析できない場合は見逃し・範囲外として数えられる。
- **修正の形**: lookatme は「既定で読み込まれる拡張」の問題で、修正は正解行に触れない。python-utcp の修正コミットは他の 2 勧告の修正も含む。lookatme・rediswrapper の修正はマージコミット（第 1 親との差分を使った）。
- **範囲の取り方**: blender-mcp は正解ファイルがリポジトリ直下のため `include` が `""`（リポジトリ全体、4,003 行）。wsgidav の範囲 `wsgidav/samples/` は既定で無効なサンプルのコード。
- 修正コミットの URL がちょうど 1 つの勧告に限る（AL-061 と同じ）。

## 3. 再現手順

```
# 一括データ（sha256 を照合）
curl -o all.zip https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
sha256sum all.zip   # 選定に使ったのは 688ab5ad…8649（同じ URL でも日々更新されるため、再取得では一致しない）
# 各候補: 修正コミットとその第 1 親だけを取得（作業ツリーは作らない）
git init REPO && git -C REPO fetch --depth 2 https://github.com/<owner>/<repo>.git <fix_sha>
git -C REPO ls-tree -r <fix_sha>^1   # *.py blob の非空行を数える（Q5）
# 深刻度
uv run python scripts/advisory_severity.py --set cve4 --dump all.zip --check
```

- 候補の一覧（規則 1〜6 の適用）と行数の集計は一時スクリプトで行い、リポジトリには置いていない（規則は §1.1 に機械的に再現できる形で書いた）。
  各候補の判定結果は `skipped_candidates` と各対象の `py_lines_repo` に残した。
- 取得: 59 候補の浅い取得で作業ディレクトリ約 140 MB（Q5 で落ちた大きなリポジトリは測定後すぐ削除）。作業ディレクトリは凍結後に削除した（第三者コードはリポジトリに置かない）。
- 依存: 新しい依存は追加していない。ネットワークは OSV の一括データ（osv-vulnerabilities.storage.googleapis.com）と GitHub（HTTPS の git fetch）だけ。どちらも遮断されなかった。

## 4. 変更とコミット

- `0e0ac3d` docs: 選定規則の固定（§1.1 のみ）。
- `e42598a` 凍結コミット: `config/benchmark/cve4-targets.json`・`ground-truth-cve4.json`（新規）、本書 §1.2〜§3、
  `scripts/advisory_severity.py`（`--set cve4` の追加のみ）、`scripts/benchmark_oss.py`（`--set cve4` の配線。cve3 と同じ機構、照合・指標の計算は不変）、
  `scripts/codemap_bench.py`（`CODEMAP_SETS` に cve4）、`tests/unit/test_benchmark_metrics.py`（セット選択、既存全セットとの非重複、窓、整形、行数の上限、1 クラス 1 件）、
  `tests/unit/test_advisory_severity.py`（cve4 の深刻度の整合と書式）。配線は実行していない（cve4 に対してはどのスクリプトも未実行）。
- 要件: FR04（静的解析）、FR05、FR21（AI 監査の入力範囲）。テスト: T21。関連: [AL-089](../issues/AL-089.md)、[benchmark-independent3.md](benchmark-independent3.md)、[eval-metrics.md](eval-metrics.md)。
- 凍結後: 本書に凍結コミットの SHA を記録し、[AL-089](../issues/AL-089.md) の受入基準を更新（文書のみ）。
