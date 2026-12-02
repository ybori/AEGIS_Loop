# 第 5 の独立評価セット（cve5）: 選定・凍結（AL-096、2026-12-02）

> **このセットを見てルール・切り出し・プロンプト・予算・グラフ参照を直さないこと**（直すと次の評価が楽観的になり、独立セットとして使えなくなる）。

cve4（[benchmark-independent4.md](benchmark-independent4.md)）は AL-090（構成 A・B・C の比較）で使ったため、もう独立していない。
また AL-090（[AL-090-abc-comparison.md](AL-090-abc-comparison.md) §5）では、cve4 にファイルをまたぐ正解が 3 箇所・2 勧告しかなく、
グラフ参照（ADR-031）の効果を測れなかった。本書は、**ファイルをまたぐ脆弱性を多く含む**第 5 の実勧告セット `cve5` を、
AL-061・AL-089 と同じ方法（選定規則を先に固定 → 正解を付けて別コミットで凍結 → その後にだけスキャナー・切り出し・AI を実行）で作る記録である。

**本節（§1.1）は、どの候補の勧告 ID・リポジトリも一覧にする前、候補のコードを読む前に、単独のコミットとして固定した。**
固定の前に行ったのは、OSV 一括データの取得と sha256 の計算だけである（一括データの中身は開いていない）。
ただし、AL-089 の記録（benchmark-independent4.md §1.1・§1.2）にある同じ一括データの集計値（公開年ごとの件数、cve4 の除外後のクラスごとの残り件数）と、
cve4 の除外候補の一覧（本セットでは除外の対象）は、作業の前提として読んでいる（§2 の偏りを参照）。

## 1. 実勧告セット `--set cve5`

### 1.1 選定規則（候補を一覧にする前に固定）

1. **出典**: OSV の PyPI 一括データ（`https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`、2026-12-02 14:41 UTC 取得
   （応答の Last-Modified は 2026-12-02 07:33:24 GMT）、38,396,743 バイト、sha256 `688ab5ad6f2237be993128d2fb984c692b45caf6b4edb1ba84323cb3d7638649`）の
   `GHSA-*` レコード（GitHub 審査済み）。取り下げ（`withdrawn`）済みを除く。`affected[]` に PyPI のパッケージを 1 つ以上持つもの。
   - この一括データは、AL-089（cve4）が選定に使ったものと **sha256 が同一**である（OSV 側が更新していない）。そのため、cve4 の判定（除外候補を含む）と同じ母集団から、
     既に使った・見たものを除いて選ぶことになる。
2. **選定窓**: 公開 2018-01-01〜2026-11-30（AL-089 と同じ。2026-12 は更新中の可能性があるため除く）。使われていない窓は無いので、全期間の母集団から下の除外をすべて適用し、新しい塩の擬似乱順で選ぶ。
3. **重複除外**（どれか 1 つに当たれば除く。すべて機械的に、本規則のコミットの親 `eba7c0d` の時点のリポジトリから抜き出す）:
   - **勧告 ID**: リポジトリが追跡するすべてのテキストファイル（`git grep -I`）に現れる `GHSA-xxxx-xxxx-xxxx`（cve・cve2・cve3・cve4 の `targets` と `skipped_candidates`、
     heldout、realcode、realcode2、正解ファイル、docs の評価記録などを含む）。
   - **CVE 別名**: 上と同じ範囲に現れる `CVE-YYYY-NNNN…`、および上の勧告のレコード（この一括データ）の `aliases`。これらと `id` または `aliases` が 1 つでも重なるレコード。
   - **パッケージ**: 上の勧告のレコードの `affected[]` にある PyPI パッケージ名（PEP 503 で正規化）を 1 つでも含むレコード。
   - **リポジトリ**（`owner/repo`、大文字小文字を区別しない、末尾 `.git` を除く）: 同じ範囲に現れるすべての `github.com/<owner>/<repo>`（dev・heldout・cve〜cve4・realcode・realcode2 の対象、
     スクリプト内の dev 対象、文書で言及した外部ツールを含む）、`config/benchmark/*.json` の `"repo": "<owner>/<repo>"`（cve〜cve4 の除外候補）、
     および次の固定の一覧: AEGIS 自身（ybori/AEGIS_Loop）、dev（adeyosemanputra/pygoat、dolevf/Damn-Vulnerable-GraphQL-Application、fportantier/vulpy、anxolerd/dvpwa）、
     heldout の除外候補（we45/Vulnerable-Flask-App）、ツール・連携先（semgrep/semgrep、returntocorp/semgrep、opengrep/opengrep、gitleaks/gitleaks、zricethezav/gitleaks、
     aquasecurity/trivy、sigstore/cosign、DefectDojo/django-DefectDojo、security/advanced-security、PyCQA/bandit、joernio/joern）。修正リポジトリがこれらのどれかなら除く。
4. **クラス**: AL-089（cve4-targets.json の `cwe_class_map`・`other_cwes`）と同じ。`database_specific.cwe_ids` の最初に対応する CWE。CWE-502 は要約に yaml を含めば yaml-load、
   CWE-347 は要約・本文に jwt を含むものだけ。対応しない場合、`other_cwes` を含めば `other`。
5. **修正の特定**: 参照 URL に `https://github.com/<owner>/<repo>/commit/<40 桁>` がちょうど 1 つ（1 リポジトリ・1 SHA）。脆弱なコミット = その第 1 親。
6. **順序（新しい塩）**: クラスごとに `sha256("cve5:" + GHSA id)`（UTF-8、16 進小文字）の昇順。クラスはアルファベット順。塩の文字列は `cve5:` で、本コミットで固定する。
7. **規模の上限（Q5）**: 脆弱なコミットでリポジトリが追跡する全 `*.py` ファイル（`git ls-tree -r`、テスト・例・同梱コードを含む。シンボリックリンクとサブモジュールは数えない）の
   **非空行（`\n` で区切り、空白以外の文字を含む行）の合計が 20,000 行以下**。理由:
   - cve5 の最初の用途は、グラフ参照（ADR-031）の効果を、全関数を読ませる構成（AL-090 の B・C 型）で測ることと想定する。その費用は範囲の行数にほぼ比例する。
     AL-090 は cve4（13 対象、上限 20,000 行、リポジトリ合計 68,089 行）で、範囲 20,058 行に対し構成 B が約 180 万字、C が約 188 万字だった。**実測のある規模に揃える**ため、上限は cve4 と同じにする。
   - ファイルをまたぐ対象では採点範囲を広げる（規則 11）ので、範囲の行数は cve4 より増える。上限を上げるとそれがさらに大きくなるため、上げない。
   - リポジトリ全体で数えるのは、呼び出しグラフや呼び出し元・先の要約が範囲外のコードにも及ぶため（AL-089 と同じ）。上限は費用から決めた（cve5 の候補の行数分布は見ていない）。
8. **ファイルをまたぐ脆弱性の定義（機械的。ツールを実行せず、修正差分とファイル配置だけから決める）**。勧告ごとに次の 2 つを判定し、**どちらかが真なら `cross_file = true`**。両方の結果と根拠を記録する。
   - **X1（差分の規則）**: 修正コミットとその第 1 親の差分（`git diff --name-status -M <親> <修正>`）で、次をすべて満たす **数える Python ファイル** が **2 つ以上** ある。
     1. 拡張子が `.py`。
     2. 脆弱なコミットに存在する（変更 `M`・削除 `D`・名前の変更 `R` の旧パス。修正で新しく追加された `A` のファイルは数えない。脆弱なコードの流れは親コミットにあるため）。
     3. テスト・付随物でない: パスの途中のディレクトリ名に `test`・`tests`・`testing`・`migrations`・`docs`・`doc`・`examples`・`example` を含まず、
        ファイル名が `test_*.py`・`*_test.py`・`tests.py`・`conftest.py`・`setup.py`・`noxfile.py` でない。
     4. 差分にコードの変更がある: 追加または削除された行のうち、前後の空白を除いて空でなく `#` で始まらない行が 1 つ以上あり、かつ、その変更行のすべてが次のどれかだけ、ということはない:
        (a) docstring の中の行、(b) `import` / `from … import` 文、(c) 版番号の代入（`__version__`・`version =`・`VERSION =` を含む行）。(a) の判定（docstring の範囲）は差分の前後の文脈を読んで行い、判断として記録する。
   - **X2（流れの規則）**: 勧告が述べる攻撃の流れで、**入口**（攻撃者の入力が対象のコードに入る最初の Python 関数）と**シンク**（正解の行。正解がサーバー側テンプレートにある場合は、その値でテンプレートを描画する Python の呼び出し）が、
     **別の `.py` ファイルにある**。入口は次の順で決める: (1) 勧告本文が名指しする関数・エンドポイント・コマンド、(2) 修正差分に含まれるテストが呼ぶ公開関数・エンドポイント、
     (3) シンクを含む関数を、脆弱なコミットのソースで関数名の文字列検索（`git grep -n -w <名前>`）により呼び出し元へたどり、Web のルート・ビュー・CLI コマンド・公開 API（`_` で始まらない、
     パッケージ外から呼べる関数）に着いたところ。入口からシンクまで、関数名で確認できる直接の呼び出しの鎖を記録する（`path:line` の列）。
     どれでも入口を決められない場合、鎖が名前でたどれない場合（動的な呼び出し・登録表など）は **X2 = false（未確定）** とし、理由を記録する（またがると推定して数えない）。
     正解が複数ある勧告は、どれか 1 つで成り立てば真。
   - 文字列検索（`git grep`）と差分・ソースの閲覧だけを使う。構文解析器・地図（codemap）・切り出し・スキャナー・AI は使わない。
     AL-090 の機械的な定義（地図の呼び出しの辺。AL-090-prereg.md §7）は地図の作成が要るため凍結前には使えない。凍結後の評価で、参考値として別に計算してよい。
9. **件数・割合と採り方**:
   - **目標 18 勧告 = ファイルをまたぐ枠 12 ＋ またがない枠 6**（ファイルをまたぐ割合 2/3。件数は 15〜20 の範囲）。全体で 1 リポジトリ 1 対象。
   - クラスをアルファベット順に巡回し、各クラスの順番では、そのクラスの候補を規則 6 の順に（前回の続きから）判定して、**Q1〜Q5 に合格し、かつ属する枠（規則 8 の `cross_file`）に空きがある最初の 1 件**を採る。
     合格したが枠が埋まっている候補は「枠が満杯」として記録して飛ばし（後で戻らない）、同じクラスの次の候補へ進む。既に採ったリポジトリの候補も記録して飛ばす。
     クラスの候補が尽きたらそのクラスを飛ばす。次のクラスへ進み、最後のクラスの後は最初のクラスに戻る（第 2 巡以降）。
   - **両方の枠が埋まった時点（18 件）で止める**。全クラスの候補が尽きたら、その時点で止める。窓・規則・上限・枠を後から変えない。
     15 件に届かない場合や、ファイルをまたぐ勧告が半分に届かない場合は、そのまま記録する。
10. **Q1〜Q4**（AL-061・AL-089 と同じ）:
    - Q1 修正コミットとその親が GitHub から取得でき、親との差分が実際の修正である。
    - Q2 脆弱なコード（シンク、または欠陥のある検査）が親コミットの Python ソースかサーバー側テンプレートにあり、修正差分から位置を特定できる
      （修正がその箇所に触れない場合は勧告本文が根本原因として名指しする箇所）。JS/TS/Java などの他言語、依存更新のみ、設定名の変更のみは不可。
    - Q3 勧告の内容がそのクラスの実例である（CWE を副次的に挙げただけの DoS、パスワード以外のハッシュ用途、検査器の検出漏れなどは不可）。
    - Q4 脆弱なコミットにライセンスファイルがある（ライセンスを記録。第三者コードはリポジトリに置かない）。
    - 判定の順は Q1 → Q5（行数）→ Q2 → Q3 → Q4 → 規則 8（枠の判定）。最初に落ちた理由を記録する。
11. **採点範囲 `include`**: 次のファイルの親ディレクトリの和集合（`""` = リポジトリ直下）。ある接頭辞が別の接頭辞に含まれる場合は短い方だけを残す。
    - すべての対象: 正解ファイル。
    - `cross_file = true` の対象: 加えて、X2 の入口のファイル（X2 が真の場合）と、X1 で数えた Python ファイル（X1 が真の場合）。ファイルをまたぐ流れの両端が採点範囲に入るようにするため。
    - 共通の除外 `exclude_dir_names` は `["dist"]`（AL-061・089 と同じ）。範囲の .py 非空行も `py_lines_include` として記録する（費用の見積もり用。選定には使わない）。
12. **正解の付け方**: AL-061・AL-089（[benchmark-independent3.md](benchmark-independent3.md) §1.4、[benchmark-independent4.md](benchmark-independent4.md) §1.1 規則 11）と同じ。
    1 件 = 修正が変更したシンク呼び出しまたは欠陥のある検査。注入系はシンク行、設定・秘密は代入行、局所的なシンクのない検査欠陥は検査の行。
    修正がそのクラスの箇所に触れない場合は勧告本文が根本原因とする箇所。検査を追加しただけの修正は、検査が挿入された位置の直後の処理行。
    固定の宛先への呼び出しや、勧告が脆弱性ではないと明記した防御の強化箇所は正解にしない。「検出可能」は AL-061 と同じ定義。
    **ファイルをまたぐかどうかは正解の位置を変えない**（入口の行は正解にせず、`cross_file` の根拠として対象ごとに記録する）。
13. **独立性の約束**: 凍結コミットまで、cve5 の対象・候補に対してスキャナー（Semgrep・Gitleaks・Bandit・Opengrep）、地図・切り出し（codemap・slicer）、AI、
    ベンチマーク用スクリプト（`benchmark_oss.py`・`codemap_bench.py`・`codemap_export_slices.py`・`slice_coverage.py`・`ai_audit_bench.py`・`abc_*.py`）を一度も実行しない。
    候補について行うのは、勧告本文の閲覧、修正コミットとその親の取得（作業ツリーを作らない）、差分・ライセンスファイル・正解行の閲覧、`git grep` による関数名の検索（規則 8 の X2）、Q5 と範囲の行数の集計だけ。何も調整しない。
    深刻度は AL-064 の形式で勧告レコードから写すだけで、選定には使わない。

### 1.2 選定の結果と除外（選定ログ）

規則の適用結果（`config/benchmark/cve5-targets.json` の `selection_rule`）: 規則 4・5 を満たし窓内のレコードのうち、勧告 ID の重複で 207 件、CVE 別名の重複で 1 件、
リポジトリの重複で 508 件、パッケージの重複で 17 件を除いた（窓外は 2026-12 の 1 件）。残り **439 件**のクラス別候補数は
path-traversal 136、xss 113、code-eval 35、command-injection 35、ssrf 33、deserialization 29、open-redirect 21、other 14、sql-injection 13、xxe 6、ssti 2、yaml-load 2、
**hardcoded-secret 0、insecure-random 0、jwt-verification 0、weak-password-hash 0**。
除外に使った集合は、`eba7c0d` のリポジトリ全体から機械的に抜き出した GHSA ID 207 件、CVE ID 122 件（勧告レコードの別名を合わせて 416 件）、パッケージ 195 件、リポジトリ 233 件。

規則 9 の巡回で 107 件を判定し、**18 件を採り（ファイルをまたぐ 12、またがない 6）、89 件を除外**した。除外の内訳: **Q5（行数の上限）64**、枠が満杯（合格したが、またがない枠が埋まっていた）15、Q3 5、Q2 4、Q4 1。
リポジトリの重複による除外は 0（同じリポジトリの候補 whoogle-search の command-injection 候補は先に Q3 で落ちた）。
各候補の理由は `skipped_candidates` に英語で記録した。

- **第 1 巡**（12 クラスを 1 回ずつ）: またがない 6 件（pandas-ai、dcnnt-py、flask-oidc、gemini-bridge、whoogle-search、wlc）と、ファイルをまたぐ 5 件（pyfory、httplib2、postgraas-server、document-merge-service、pywps）。
  xss の wlc でまたがない枠が埋まった。yaml-load は 2 件とも Q5 で落ち、候補が尽きた。
- **第 2 巡**（またぐ枠だけが空いている）: code-eval から順に pptagent、binderhub、rpc-py、khoj、（other は候補が尽きた）、opendiamond、scitokens、libtaxii の 7 件。
  ssrf の libtaxii で両方の枠が埋まり（18 件）、そこで止めた。ssti・xss・xxe には第 2 巡の番が来ていない。

| 巡 | クラス | 勧告 | リポジトリ | 理由 |
|---|---|---|---|---|
| 1 | command-injection | GHSA-g84q-54hf-36rg | significant-gravitas/autogpt | Q5: 32,374 行 |
| 1 | command-injection | GHSA-w3fx-mc44-mf6j | Chainlit/chainlit | Q5: 26,446 行 |
| 1 | command-injection | GHSA-h4mw-j7qp-8mwm | anthropics/claude-agent-sdk-python | Q5: 30,787 行 |
| 1 | command-injection | GHSA-j28r-j54m-gpc4 | google/slo-generator | Q3: `migrations/migrator.py` の `yaml.load(Loader=yaml.Loader)`。YAML の安全でない読み込みで、OS コマンド注入ではない（最初の CWE-78 でクラスが決まった） |
| 1 | command-injection | GHSA-2689-cw26-6cpj | benbusby/whoogle-search | Q3: 設定トークンの `pickle.loads`（`app/models/config.py`）。逆シリアル化で、OS コマンド注入ではない |
| 1 | command-injection | GHSA-hpr6-f4vq-mxch | localstack/localstack | Q5: 38,965 行 |
| 1 | deserialization | GHSA-v7mh-3jgf-r26c | openstack/swift | Q5: 43,874 行 |
| 1 | deserialization | GHSA-xv5p-fjw5-vrj6 | fugue-project/fugue | Q5: 35,419 行 |
| 1 | deserialization | GHSA-wf5f-4jwr-ppcp | pdfminer/pdfminer.six | Q5: 21,807 行 |
| 1 | deserialization | GHSA-mw35-8rx3-xf9r | ray-project/ray | Q5: 976,546 行 |
| 1 | deserialization | GHSA-33xw-247w-6hmc | bentoml/BentoML | Q5: 61,811 行 |
| 1 | deserialization | GHSA-x4x5-jv3x-9c7m | Qiskit/qiskit-ibm-runtime | Q5: 32,308 行 |
| 1 | deserialization | GHSA-rcxc-3w2m-mp8h | NVIDIA/NVFlare | Q5: 47,646 行 |
| 1 | deserialization | GHSA-53q9-r3pm-6pq6 | pytorch/pytorch | Q5: 1,491,290 行 |
| 1 | deserialization | GHSA-747f-ww56-4q4h | kedro-org/kedro | Q5: 29,703 行 |
| 1 | deserialization | GHSA-36fq-jgmw-4r9c | keras-team/keras | Q5: 217,151 行 |
| 1 | other | GHSA-w235-7p84-xx57 | tornadoweb/tornado | Q5: 37,972 行 |
| 1 | path-traversal | GHSA-rrh3-cwwj-g5mg | PreferredAI/cornac | Q5: 39,475 行 |
| 1 | sql-injection | GHSA-7gj6-22m4-qfhx | eosphoros-ai/DB-GPT | Q5: 116,112 行 |
| 1 | ssrf | GHSA-jgvc-94c8-3chc | geopython/pygeoapi | Q5: 41,832 行 |
| 1 | ssrf | GHSA-45gf-fjxp-cjpq | pipeboard-co/meta-ads-mcp | Q5: 25,774 行 |
| 1 | ssrf | GHSA-mrmq-3q62-6cc8 | bentoml/BentoML | Q5: 62,630 行 |
| 1 | ssrf | GHSA-h8rc-w822-q8vq | openstack/swift | Q5: 344,114 行 |
| 1 | ssrf | GHSA-m238-fmcw-wh58 | HumanSignal/label-studio | Q5: 42,498 行 |
| 1 | ssrf | GHSA-fp53-qcf8-2xx2 | bugsink/bugsink | Q5: 34,803 行 |
| 1 | xss | GHSA-9cg4-9hv5-3376 | huashengdun/webssh | Q2: DOM の XSS（`static/js/main.js` の `status.html(text)`）。テンプレートの変更は CSS だけ |
| 1 | xss | GHSA-q99p-78hp-xg5c | graphite-project/graphite-web | Q5: 29,543 行 |
| 1 | xxe | GHSA-7r9x-qrpr-3cxw | Wallvon/mofh | Q3: 標準 `xml.etree` の実体展開による DoS（外部実体は解決しない）。XXE ではない |
| 1 | xxe | GHSA-ccgm-3xw4-h5p8 | pikepdf/pikepdf | 枠が満杯: またがない（X1 は `models/metadata.py` だけ。`_xml.py` は修正で追加。X2: XMP の読み出しと解析が同じファイル） |
| 1 | yaml-load | GHSA-297x-2qf3-jrj3 | run-llama/llama-hub | Q5: 34,541 行 |
| 1 | yaml-load | GHSA-hrf3-622q-8366 | NVIDIA/NVFlare | Q5: 46,028 行（クラスの候補が尽きた） |
| 2 | code-eval | GHSA-p2xp-xx3r-mffc | pyinstaller/pyinstaller | Q5: 59,000 行 |
| 2 | code-eval | GHSA-jx3q-5rgf-vrrr | refraction-ray/xalpha | 枠が満杯: またがない（X1 は `info.py` だけ。`fundinfo(code)` と `eval` が同じファイル） |
| 2 | code-eval | GHSA-8xwf-cr4r-856r | openstack/vitrage | Q5: 45,314 行 |
| 2 | code-eval | GHSA-cx63-2mw6-8hw5 | pypa/setuptools | Q5: 89,119 行 |
| 2 | code-eval | GHSA-cpqf-3c3r-c9g2 | cobbler/cobbler | Q5: 35,250 行 |
| 2 | code-eval | GHSA-m3v4-v5gx-7wf5 | maziyarpanahi/openmed | Q5: 27,457 行 |
| 2 | code-eval | GHSA-7x99-8x99-xc54 | SalesforceAIResearch/uni2ts | Q5: 20,080 行 |
| 2 | code-eval | GHSA-ghq9-vc6f-8qjf | torchgeo/torchgeo | Q5: 52,880 行 |
| 2 | code-eval | GHSA-3496-9g83-7v6x | andialbrecht/sqlparse | Q3: 出力フィルターが生成するコード片のエスケープ不足。パッケージ自身は評価しない（勧告: 整形だけでは実行されない）。cve3 の GitPython と同じ判断 |
| 2 | code-eval | GHSA-xj56-p8mm-qmxj | hiyouga/LLaMA-Factory | Q5: 27,963 行 |
| 2 | command-injection | GHSA-2h4w-29cv-2cmv | ag2ai/ag2 | Q5: 155,661 行 |
| 2 | command-injection | GHSA-mq5p-2mcr-m52j | jupyterhub/nbgitpuller | 枠が満杯: またがない（X1 は `pull.py` だけ。X2 は未確定: ハンドラーは入れ子関数を `threading.Thread(target=...)` で起動し、名前による呼び出しで `gp.pull()` に届かない） |
| 2 | command-injection | GHSA-jqmf-mx4f-hfr6 | HKUDS/Vibe-Trading | Q5: 29,457 行 |
| 2 | deserialization | GHSA-mq84-hjqx-cwf2 | keras-team/keras | Q5: 228,460 行 |
| 2 | deserialization | GHSA-9fq2-x9r6-wfmf | numpy/numpy | Q5: 179,299 行 |
| 2 | deserialization | GHSA-f2f7-gj54-6vpv | hiyouga/LLaMA-Factory | Q5: 26,628 行 |
| 2 | deserialization | GHSA-4f3f-g24h-fr8m | keras-team/keras | Q5: 246,198 行 |
| 2 | deserialization | GHSA-cq46-m9x9-j8w2 | secdev/scapy | Q5: 210,663 行 |
| 2 | deserialization | GHSA-6px8-mr29-cj4r | iterative/datachain | Q5: 61,764 行 |
| 2 | deserialization | GHSA-pgp9-g5q8-j3wp | FunAudioLLM/InspireMusic | 枠が満杯: またがない（X1 は `cli/model.py` だけ。X2: 攻撃者のモデルファイルの中身が入るのは `torch.load` 自体） |
| 2 | open-redirect | GHSA-rcx2-m7jp-p9wj | jupyter/notebook | 枠が満杯: またがない（`notebook/auth/login.py` の中で完結） |
| 2 | open-redirect | GHSA-hj3f-6gcp-jg8j | tornadoweb/tornado | Q5: 37,409 行 |
| 2 | other | GHSA-6845-xw22-ffxv | vyperlang/vyper | Q5: 71,166 行 |
| 2 | other | GHSA-66x7-2r56-fj77 | buildbot/buildbot | Q5: 146,689 行 |
| 2 | other | GHSA-6pw3-h7xf-x4gp | Neoteroi/BlackSheep | Q5: 42,430 行 |
| 2 | other | GHSA-gcgx-chcp-hxp9 | HappyHackingSpace/gakido | Q4: 脆弱なコミットにライセンスファイルがない |
| 2 | other | GHSA-32pc-xphx-q4f6 | benoitc/gunicorn | 枠が満杯: またがない（`gunicorn/http/wsgi.py` の中で完結） |
| 2 | other | GHSA-cwxj-rr6w-m6w7 | scrapy/scrapy | Q5: 61,642 行 |
| 2 | other | GHSA-7prp-2623-8g45 | djust-org/djust | Q5: 275,570 行 |
| 2 | other | GHSA-vg9h-jx4v-cwx2 | obsidianforensics/unfurl | 枠が満杯: またがない（`unfurl/app.py` の中で完結） |
| 2 | other | GHSA-847f-9342-265h | python-hyper/h2 | 枠が満杯: またがない（X1 は `utilities.py` だけ。X2 は未確定: `receive_data` からヘッダー処理へはフレームの振り分け表 `_frame_dispatch_table` を通る） |
| 2 | other | GHSA-qqmf-gpg7-g8gw | Lightning-AI/pytorch-lightning | Q5: 112,987 行 |
| 2 | other | GHSA-6cc5-2vg4-cc7m | twisted/twisted | Q5: 304,478 行 |
| 2 | other | GHSA-7wc8-wvc4-m498 | miguelgrinberg/microdot | 枠が満杯: またがない（`Response.set_cookie` が入口でヘッダーも作る）。クラスの候補が尽きた |
| 2 | path-traversal | GHSA-q92x-2x5g-h365 | zenml-io/zenml | Q5: 259,295 行 |
| 2 | sql-injection | GHSA-59g6-v3vg-f7wc | cocoindex-io/cocoindex | Q5: 20,079 行 |
| 2 | sql-injection | GHSA-f2mf-q878-gh58 | Parsl/parsl | Q5: 31,440 行 |
| 2 | sql-injection | GHSA-xq59-7jf3-rjc6 | piccolo-orm/piccolo | Q5: 34,468 行 |
| 2 | sql-injection | GHSA-r5ph-4jxm-6j9p | lf-edge/ekuiper | Q2: 脆弱なコードと修正が Go（`internal/pkg/store/sql/sqlKv.go`） |
| 2 | sql-injection | GHSA-v9hf-5j83-6xpp | PyMySQL/PyMySQL | 枠が満杯: またがない（X1 は `converters.py` だけ。X2 は未確定: `escape_item` は `encoders` 表から引いた関数として `escape_dict` を呼ぶ） |
| 2 | sql-injection | GHSA-j6cv-98jx-mrwr | laowantong/mocodo | Q2: 脆弱なコードは PHP（`web/generate.php`）。Python の変更は版番号だけ |
| 2 | sql-injection | GHSA-r3jc-3qmm-w3pw | zopefoundation/Products.SQLAlchemyDA | 枠が満杯: またがない（`da.py` の `SAWrapper.query` を Zope が公開。認可の欠如） |
| 2 | ssrf | GHSA-4jc5-g844-4x33 | Linuxfabrik/lib | Q3: 別オリジンへのリダイレクトで呼び出し側の認証ヘッダーが残る（情報露出、CWE-200）。攻撃者がサーバーに宛先を渡す SSRF ではない |
| 2 | ssrf | GHSA-fqvv-jvhr-g5jc | ManoManoTech/firefighter-incident | Q5: 43,186 行 |
| 2 | ssrf | GHSA-pc36-qwjq-x68c | docling-project/docling | Q5: 133,788 行 |
| 2 | ssrf | GHSA-p59w-9gqw-wj8r | HumanSignal/label-studio | Q5: 35,212 行 |
| 2 | ssrf | GHSA-g53g-q539-93cv | clinical-genomics/scout | Q5: 56,374 行 |
| 2 | ssrf | GHSA-56v3-jrq2-4q9m | dmunozv04/iSponsorBlockTV | 枠が満杯: またがない（SSDP 応答の処理と GET が `dial_client.py` の中） |
| 2 | ssrf | GHSA-6wgj-66m2-xxp2 | ray-project/ray | Q5: 670,031 行 |
| 2 | ssrf | GHSA-mr4r-hcgx-8p4h | crewAIInc/crewAI | Q5: 229,518 行 |
| 2 | ssrf | GHSA-687h-xw6f-q2qw | Lookyloo/PlaywrightCapture | 枠が満杯: またがない（`capture.py` の中で完結） |
| 2 | ssrf | GHSA-fhq3-2gf3-8f3j | MISP/misp-modules | Q5: 41,289 行 |
| 2 | ssrf | GHSA-ch3g-4xvr-674q | opencve/opencve | Q5: 41,158 行 |
| 2 | ssrf | GHSA-2g59-m95p-pgfq | Chainlit/chainlit | Q5: 24,233 行 |
| 2 | ssrf | GHSA-55v6-g8pm-pw4c | danielgatis/rembg | 枠が満杯: またがない（`/api/remove` と取得が `s_command.py` の中） |
| 2 | ssrf | GHSA-9gr7-gh74-qg9x | apache/streampipes | Q2: 修正は TypeScript / Angular の UI（`ui/src/app/...`）だけ |
| 2 | ssrf | GHSA-434r-7c99-hwf3 | HKUDS/nanobot | Q5: 98,551 行 |
| 2 | ssrf | GHSA-38rv-5jqc-m2cv | recurly/recurly-client-python | 枠が満杯: またがない（`Resource.get` が URL を作って要求する。`resource.py` の中） |

判断を含む扱い（記録のため明示）:

- **規則 8 の解釈**（規則の文面に書いていない点。すべての候補に同じように当てた）:
  1. X2 の手順 (1)「勧告本文が名指しする関数」は、**攻撃者が入力を渡す入口として**名指ししている場合だけに使う。脆弱な関数だけを名指ししている場合（postgraas-server の
     `create_postgres_db`、InspireMusic の `load_state_dict`）は (2)・(3) で決める。libtaxii は勧告が「parse メソッドに渡す文字列」と書くので (1) により `parse` が入口。
  2. 入口は「攻撃者が制御するデータが対象のコードに最初に入る関数」とした。Web・RPC・MCP のサーバーはルート・ハンドラー・ツール、引数で攻撃者のデータを受け取るライブラリは
     その公開関数（pyfory の `Fory.deserialize`、scitokens の `SciToken.deserialize`）、利用者が開く攻撃者のファイルは読み込む箇所（InspireMusic の `torch.load`、pikepdf の XMP の読み出し）。
  3. 「関数名でたどれる呼び出し」は、呼び出し式が呼び出し先の関数名・メソッド名を書いているもの（受け手の型は解決しない。地図の `name` の辺に相当）。変数に入れた関数の呼び出し
     （pywps の `request_parser()`、PyMySQL の `encoder(...)`）、振り分け表（h2）、スレッドの `target`（nbgitpuller）は鎖を切る。これにより nbgitpuller・h2・PyMySQL は
     X2 が未確定（false）となり、またがない枠が満杯のため除外した。
  4. X1 は修正コミットの差分全体を数える。同じコミットが別の勧告も直している場合（pptagent の `mcp_server.py`・`utils.py` は別の勧告 GHSA-pxhg-7xr2-w7xg の修正）や、
     並行する別ファイルを同じように直した場合（httplib2 の python2/python3、opendiamond の 4 つのストア、khoj の 2 つのルート）も、規則どおり X1 = true とした。
  5. X1 の「import だけの変更」には、import の差し替えで同じ名前の関数を安全な実装に替えるもの（pywps の `inputs.py`・`outputs.py`、opendiamond の `augment_store.py`）も含めた（数えない）。
  6. X2 は入口と**正解の行**を比べる（規則の文面どおり）。whoogle-search は正解（規則 12 の「挿入した検査の直後の行」）が `app/routes.py` にあるため、実際の HTTP 要求
     （`app/request.py` の `requests.get`）が別ファイルでも X2 = false。
- **Q3 の判断**: binderhub（と除外した nbgitpuller）は、URL のリポジトリ名が `git ls-remote` / `git clone` の引数に `--` なしで入る**オプション注入**で、`--upload-pack` 等により任意のコマンドが実行される。
  勧告がコード実行と書くため command-injection の実例とした（cve3 の GitPython は code-eval のクラスで不採用だったが、ここは OS コマンドの実行なので採った）。
  sqlparse は、パッケージ自身がコードを評価しないので code-eval の実例ではないとした（cve3 の GitPython と同じ考え方）。
  Products.SQLAlchemyDA（認可の欠如で任意の SQL を実行できる）は sql-injection の実例として合格扱いにしたが、またがないため枠が満杯で除外した（結果に影響しない）。
- **正解の位置の判断**: gemini-bridge は修正が検査（`_resolve_path`・`_prepare_inline_payload`）だけを直し、勧告がシンクとして名指しする `_read_file_for_inline` の
  `open` 2 箇所を正解にした。rpc-py は修正が登録表から PickleSerializer を外しただけで、勧告が原因とする `pickle.loads` を正解にした。opendiamond は修正が
  `os.path.join` を `safe_join` に替えたが、勧告が名指しする `send_file` の 3 箇所を正解にした（cve3 の coderedcms と同じく、パス連結ではなく読み出しの行）。
  pywps の `inputs.py:236`・`complexvalidator.py` の 3 行は、行そのものは変わっていないが、修正が import でパーサーを差し替えた攻撃者の入力の解析箇所なので正解にした
  （`outputs.py` の出力の解析と、スキーマの URL・同梱スキーマの解析は攻撃者の入力ではないので正解にしない）。wlc は `<th>` の見出し（API の応答の鍵）も正解にした。
  pyfory の `_fory.py:507` は、既定の設定（型登録が必須）では到達しない経路だが、修正が取り除いた pickle の読み込みなので正解にした。
- **検出可能でない正解**は 3 箇所（pandas-ai の拒否リストの網羅性、httplib2 のライブラリ内部の CR/LF の扱い 2 箇所）。document-merge-service の
  `jinja2.Environment`（サンドボックスなし）は、パターンで原理的に指摘できるので true とした。

Q5 の行数は AL-089 と同じく、脆弱なコミットの `git ls-tree -r` で追跡される `*.py` blob（シンボリックリンクとサブモジュールは除く）の非空行の合計（各対象の `py_lines_repo`）。
取得は `git init --bare` + `git fetch --depth 2 --filter=blob:none origin <修正コミット>` のあと、`*.py` の blob だけを ID 指定で取得した（作業ツリーは作っていない。第三者コードを展開・実行していない）。
**行数の集計は、判定の順番が来る前に、まとめて先に計算した候補がある**（取得したのは 202 件、うち判定に至らなかったのは 95 件）。先に計算したのは行数と変更ファイルの数だけで、
勧告本文やコードは読んでいない。判定の順は規則 6 の塩で決まっており、先に計算した値で順番や判定を変えていない。

### 1.3 対象（18 勧告、正解 43 箇所、うち検出可能 40。ファイルをまたぐ勧告 12）

| クラス | 対象 | 勧告 | 公開 | ライセンス | .py 非空行（全体） | 範囲 | 正解（検出可能） | ファイルをまたぐ | X1 | X2 | 巡 | CVSS v3 | GHSA |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| code-eval | pandas-ai | GHSA-w832-v3c6-m6rg | 2023 | MIT | 4,877 | 2,750 | 1 (0) | またがない | — | — | 1 | なし | HIGH |
| code-eval | pptagent | GHSA-89g2-xw5c-v95p | 2026 | MIT | 11,643 | 5,802 | 1 (1) | またぐ | ○ | ○ | 2 | 8.6 High | HIGH |
| command-injection | dcnnt-py | GHSA-8p42-7597-p2f6 | 2024 | MIT | 1,858 | 858 | 1 (1) | またがない | — | — | 1 | 6.3 Medium | MODERATE |
| command-injection | binderhub | GHSA-9jjr-qqfp-ppwx | 2021 | BSD-3-Clause | 8,358 | 4,395 | 1 (1) | またぐ | — | ○ | 2 | 9.6 Critical | CRITICAL |
| deserialization | pyfory | GHSA-538v-3wq9-4h3r | 2025 | Apache-2.0 | 12,091 | 5,946 | 3 (3) | またぐ | ○ | ○ | 1 | 9.8 Critical | CRITICAL |
| deserialization | rpc-py | GHSA-8rq8-f485-7v8x | 2022 | Apache-2.0 | 1,484 | 820 | 1 (1) | またぐ | — | ○ | 2 | 9.8 Critical | CRITICAL |
| open-redirect | flask-oidc | GHSA-f9q6-69fh-4w5w | 2022 | BSD-2-Clause | 723 | 284 | 1 (1) | またがない | — | — | 1 | 7.4 High | HIGH |
| open-redirect | khoj | GHSA-564j-v29w-rqr6 | 2024 | AGPL-3.0 | 17,673 | 3,767 | 5 (5) | またぐ | ○ | — | 2 | 6.5 Medium | MODERATE |
| other | httplib2 | GHSA-gg84-qgv9-w4pq | 2020 | MIT (Httplib2 Software License) | 11,707 | 4,984 | 2 (0) | またぐ | ○ | — | 1 | 6.8 Medium | MODERATE |
| path-traversal | gemini-bridge | GHSA-c5px-58j2-7fqp | 2026 | MIT | 651 | 407 | 2 (2) | またがない | — | — | 1 | 6.2 Medium | MODERATE |
| path-traversal | opendiamond | GHSA-x2pc-fqrw-hc7f | 2022 | EPL-1.0 | 11,823 | 1,497 | 3 (3) | またぐ | ○ | — | 2 | 9.3 Critical | CRITICAL |
| sql-injection | postgraas-server | GHSA-vghm-8cjp-hjw6 | 2023 | Apache-2.0 | 1,828 | 684 | 6 (6) | またぐ | — | ○ | 1 | 9.8 Critical | CRITICAL |
| sql-injection | scitokens | GHSA-rh5m-2482-966c | 2026 | Apache-2.0 | 3,829 | 1,692 | 5 (5) | またぐ | — | ○ | 2 | 9.8 Critical | CRITICAL |
| ssrf | whoogle-search | GHSA-q97g-c29h-x2p7 | 2024 | MIT | 2,863 | 2,554 | 1 (1) | またがない | — | — | 1 | 9.1 Critical | CRITICAL |
| ssrf | libtaxii | GHSA-836c-xg97-8p4h | 2021 | BSD-3-Clause | 10,273 | 8,172 | 1 (1) | またぐ | ○ | — | 2 | 9.8 Critical | CRITICAL |
| ssti | document-merge-service | GHSA-v5gf-r78h-55q6 | 2024 | GPL-3.0 | 2,799 | 1,097 | 1 (1) | またぐ | — | ○ | 1 | 7.2 High | HIGH |
| xss | wlc | GHSA-gx2m-mcc2-r4p3 | 2026 | GPL-3.0-or-later | 3,381 | 1,808 | 3 (3) | またがない | — | — | 1 | 5.1 Medium | MODERATE |
| xxe | pywps | GHSA-p9wf-3xpg-c9g5 | 2021 | MIT | 9,729 | 4,526 | 5 (5) | またぐ | ○ | — | 1 | 7.5 High | HIGH |

- **ファイルをまたぐ勧告は 12/18（67%）**。うち X2（入口と正解が別ファイル）が真なのは 7 件（pptagent、binderhub、pyfory、rpc-py、postgraas-server、scitokens、document-merge-service）、
  X1 だけで真なのは 5 件（khoj、httplib2、opendiamond、libtaxii、pywps）、両方が真なのは 2 件（pptagent、pyfory）。
  X1 だけの 5 件のうち 3 件（httplib2、opendiamond、khoj）は、並行する別ファイルの同じ欠陥を直したもので、1 つの流れがファイルをまたぐわけではない（§2）。
  **流れがファイルをまたぐことを主張できるのは X2 の 7 件**で、グラフ参照の効果を測るときは、この 7 件を部分集合としても報告すること。
- ファイルをまたぐ勧告の正解は 34 箇所、またがない勧告の正解は 9 箇所。
- クラス別: code-eval・command-injection・deserialization・open-redirect・path-traversal・sql-injection・ssrf は各 2（またぐ 1・またがない 1）、other・ssti・xss・xxe は各 1。
  hardcoded-secret・insecure-random・jwt-verification・weak-password-hash は候補 0 件、yaml-load は 2 件とも Q5 で落ちて、測れない。
- 公開年: 2020 1、2021 3、2022 3、2023 2、2024 4、2025 1、2026 4。
- リポジトリ全体の .py 非空行は 651〜17,673 行（合計 117,590 行）。範囲（`include` 内で採点範囲に入る .py）は合計 52,043 行（ファイルをまたぐ 12 件で 43,382 行、またがない 6 件で 8,661 行）。
- 各対象の脆弱なコミットが修正コミットの第 1 親であることを、取得したオブジェクトで確かめた。pywps と libtaxii の修正コミットはマージで、第 1 親との差分を使った。

固定したコミット（脆弱 = 修正の第 1 親 / 修正）:

| 対象 | リポジトリ | 脆弱なコミット | 修正コミット | 採点範囲 `include` |
|---|---|---|---|---|
| pandas-ai | gventuri/pandas-ai | `b452b3b878ec1f5552472a857a7a6e11c61381b1` | `3aac79be8fc1d18b53d66a566adddbbdd2b38ad5` | `pandasai/` |
| pptagent | icip-cas/PPTAgent | `858da237342f4fdf9e6c3e47baaef6f44647c8f0` | `418491a9a1c02d9d93194b5973bb58df35cf9d00` | `pptagent/` |
| dcnnt-py | cyanomiko/dcnnt-py | `4084ea18f96d9a953315f5555fca45f26639b8be` | `b4021d784a97e25151a5353aa763a741e9a148f5` | `dcnnt/plugins/` |
| binderhub | jupyterhub/binderhub | `034430adc8ed379135f3ef46ee6ca650781ef67c` | `195caac172690456dcdc8cc7a6ca50e05abf8182` | `binderhub/` |
| pyfory | apache/fory | `3ee85f4c54a7f48330edf2d78b64daa5b3ce22b3` | `379b948ecae5c3b849e5bdb3997978c9a163e40b` | `python/pyfory/` |
| rpc-py | abersheeran/rpc.py | `3d5c31916a597f8bdd3260c50d6ec398da1c421c` | `491e7a841ed9a754796d6ab047a9fb16e23bf8bd` | `rpcpy/` |
| flask-oidc | puiterwijk/flask-oidc | `e4ce56af043a55118db288f6252f3af3543a9dcf` | `f2ef8b4ffa445be00f6602e446e60916f4ee4d30` | `flask_oidc/` |
| khoj | khoj-ai/khoj | `86a3505d894553d1ef7f8af1fe52ec3ba3f646d7` | `4daf16e5f916641304e11d56a6071ad365c21a18` | `src/khoj/routers/` |
| httplib2 | httplib2/httplib2 | `9413ffc973a2dc90abf787509ee82238345d5602` | `a1457cc31f3206cf691d11d2bf34e98865873e9e` | `python2/httplib2/`、`python3/httplib2/` |
| gemini-bridge | eLyiN/gemini-bridge | `bb3ad9e44dba04092abc2e2a8af83223f10402db` | `8f3b85afd02b692c4bc974b5176e12fb277ea801` | `src/` |
| opendiamond | cmusatyalab/opendiamond | `d2f20ffff793f88335f2c0244679d7193295abe2` | `398049c187ee644beabab44d6fece82251c1ea56` | `opendiamond/dataretriever/` |
| postgraas-server | blue-yonder/postgraas_server | `bd4f1b88e7008a3abd4dbe05c26e7b20bbb99649` | `7cd8d016edc74a78af0d81c948bfafbcc93c937c` | `postgraas_server/` |
| scitokens | scitokens/scitokens | `66b075c35da18f8364276553513a53c596b4b8e3` | `3dba108853f2f4a6c0f2325c03779bf083c41cf2` | `src/scitokens/` |
| whoogle-search | benbusby/whoogle-search | `8830615abcf17e0cd3991fbf963debfb161784cd` | `3a2e0b262e4a076a20416b45e6b6f23fd265aeda` | `app/` |
| libtaxii | TAXIIProject/libtaxii | `c8e9c9bb67b32b3b7d05fa07b98df9b721246b04` | `23c6f7b69d99e965c8d53dc4710ae64da3fb4842`（マージ） | `libtaxii/` |
| document-merge-service | adfinis/document-merge-service | `696f920a66c7c9d45638f97c62f6480506d87fdb` | `a1edd39d33d1bdf75c31ea01c317547be90ca074` | `document_merge_service/api/` |
| wlc | WeblateOrg/wlc | `48df3b57f21c432212aa5ced0b24b88db119d647` | `0f3e58f6d7457b05d48ef40f579a172c4c8b8469` | `wlc/` |
| pywps | geopython/pywps | `711219792be8b3d6a175a81152282dc5046d412b` | `7d6b26a2e931df2feca0b7fb24f4d01610825aee`（マージ） | `pywps/app/`、`pywps/inout/`、`pywps/validator/` |

### 1.4 正解（43 箇所）とファイルをまたぐ根拠

正解は `config/benchmark/ground-truth-cve5.json`（file:line と根拠のみ。第三者コードは含めない）、ファイルをまたぐかどうかの記録は各対象の `cross_file`
（`flag`・`x1_diff`・`x1_counted_files`・`x2_flow`・`entry`・`chain`・`reason`）。各正解の行は、取得したオブジェクトから脆弱なコミットの該当行を表示して確かめ、
採点範囲（`target_in_scope`）に入ることを組み立て用の一時スクリプトで機械的に確かめた。

| 対象 | パス:行 | クラス | 検出可能 |
|---|---|---|---|
| pandas-ai | `pandasai/__init__.py:611` | code-eval | false |
| pptagent | `pptagent/apis.py:185` | code-eval | true |
| dcnnt-py | `dcnnt/plugins/notifications.py:58` | command-injection | true |
| binderhub | `binderhub/repoproviders.py:488` | command-injection | true |
| pyfory | `python/pyfory/_fory.py:507` | deserialization | true |
| pyfory | `python/pyfory/serializer.py:175, 206` | deserialization | true |
| rpc-py | `rpcpy/serializers.py:70` | deserialization | true |
| flask-oidc | `flask_oidc/__init__.py:327` | open-redirect | true |
| khoj | `src/khoj/routers/auth.py:107, 111, 133, 135` | open-redirect | true |
| khoj | `src/khoj/routers/web_client.py:123` | open-redirect | true |
| httplib2 | `python2/httplib2/__init__.py:1989` | other | false |
| httplib2 | `python3/httplib2/__init__.py:1794` | other | false |
| gemini-bridge | `src/mcp_server.py:156, 164` | path-traversal | true |
| opendiamond | `opendiamond/dataretriever/diamond_store.py:137` | path-traversal | true |
| opendiamond | `opendiamond/dataretriever/mixer_store.py:266` | path-traversal | true |
| opendiamond | `opendiamond/dataretriever/yfcc100m_mysql_store.py:128` | path-traversal | true |
| postgraas-server | `postgraas_server/backends/postgres_cluster/postgres_cluster_driver.py:22, 24, 43, 44, 50, 52` | sql-injection | true |
| scitokens | `src/scitokens/utils/keycache.py:83, 103, 140, 160, 226` | sql-injection | true |
| whoogle-search | `app/routes.py:479` | ssrf | true |
| libtaxii | `libtaxii/common.py:33` | ssrf | true |
| document-merge-service | `document_merge_service/api/jinja.py:101` | ssti | true |
| wlc | `wlc/main.py:250, 258, 268` | xss | true |
| pywps | `pywps/app/WPSRequest.py:88` | xxe | true |
| pywps | `pywps/inout/inputs.py:236` | xxe | true |
| pywps | `pywps/validator/complexvalidator.py:71, 128, 176` | xxe | true |

X2 が真の 7 件の入口と鎖（`chain` の要約。すべて `git grep` で関数名を検索して確かめた）:

| 対象 | 入口 | 鎖（呼び出し式が名前で呼ぶもの） |
|---|---|---|
| pptagent | `pptagent/mcp_server.py:256`（MCP ツール `generate_slide`） | → `_edit_slide`（`pptgen.py:493`）→ `execute_actions`（`apis.py:126`）→ `eval`（`apis.py:185`） |
| binderhub | `binderhub/builder.py:223`（`BuildHandler.get`） | → `provider.get_resolved_ref`（`repoproviders.py:478`）→ `subprocess.run`（`:488`） |
| pyfory | `python/pyfory/_fory.py:359`（`Fory.deserialize`） | → `_deserialize` → `deserialize_ref` → `typeinfo.serializer.read` → `PickleStrongCacheSerializer.read`（`serializer.py:174`） |
| rpc-py | `rpcpy/application.py:329`（`WsgiRPC.__call__`） | → `preprocess_body` → `serializer.decode` → `PickleSerializer.decode`（`serializers.py:69`） |
| postgraas-server | `postgraas_server/management_resources.py:122`（REST の POST） | → `postgraas_backend.create`（`backends/postgres_cluster/__init__.py:9`）→ `create_postgres_db`（`postgres_cluster_driver.py:30`） |
| scitokens | `src/scitokens/scitokens.py:257`（`SciToken.deserialize`） | → `keycache.getkeyinfo`（`utils/keycache.py:204`）→ `curs.execute`（`:226`） |
| document-merge-service | `document_merge_service/api/views.py:30`（`TemplateView.merge`） | → `engine.merge`（`engines.py:170`）→ `get_jinja_env`（`jinja.py:100`） |

CWE は各勧告でクラスを決めた CWE（規則 4）。正解にしなかった箇所: whoogle-search の `window()`（同じ修正コミットの別の勧告 GHSA-phg6-44m7-hx3h の箇所）と `config()`（パス・pickle の別の勧告）、
pptagent の `mcp_server.py`・`utils.py` の変更（別の勧告 GHSA-pxhg-7xr2-w7xg）、postgraas-server の `delete_database`・`delete_user`（修正が触れていない、引用符つきの識別子）、
pywps の `outputs.py:222` とスキーマの解析、libtaxii の `etree.XML`（ネットワークに出ない）、rpc-py の登録表の行（`serializers.py:113`・`:120`。原因の `pickle.loads` を正解にした）。

### 1.5 深刻度のメタデータ（AL-064 の形式）

各対象の `severity` に、§1.1 と同じ一括データ（sha256 で照合）の勧告レコードの `severity[]` と GHSA の `database_specific.severity` を写した。**選定には使っていない**（対象を決めた後に付けた）。
`scripts/advisory_severity.py` に `--set cve5`（一括データの出所は選定に使った `osv_dump`）を加えただけで、計算は変えていない。

- `uv run python scripts/advisory_severity.py --set cve5 --dump all.zip`（書き込み）→ `--check` で `ok: 18 advisories`。
- 既存セットの出力が変わらないこと: 同じ一括データ（cve4 の `osv_dump` と sha256 が同じ）で cve4 の `--check` が `ok: 13 advisories`、書き換えモードで再生成しても
  `cve4-targets.json` の sha256 が変わらない（`e99780a1…2abe`、コミット済みの内容と一致）。cve・cve2・cve3 は記録した一括データ（sha256 `3f0c3db0…af1f`）を今は取得できないため
  再生成していない。変更は `SETS` に 1 行を足しただけで、cve〜cve3 の経路は変わらない（単体テスト `test_recorded_severity_is_consistent` が記録の整合を確かめる）。

| CVSS v3（基本値は AL-061 の関数で計算） | 勧告 |
|---|---|
| Critical（8） | binderhub 9.6、pyfory 9.8、rpc-py 9.8、opendiamond 9.3、postgraas-server 9.8、scitokens 9.8、whoogle-search 9.1、libtaxii 9.8 |
| High（4） | pptagent 8.6、flask-oidc 7.4（v3.0）、document-merge-service 7.2、pywps 7.5 |
| Medium（5） | dcnnt-py 6.3、khoj 6.5、httplib2 6.8、gemini-bridge 6.2、wlc 5.1 |
| Low（0） | — |
| CVSS なし（1） | pandas-ai（レコードに CVSS が無い。GHSA ラベル HIGH） |

- GHSA ラベル: CRITICAL 8、HIGH 5、MODERATE 5。v3 の区分とラベルはすべて一致（v3 の無い pandas-ai を除く）。
- ファイルをまたぐ 12 件: Critical 7、High 3、Medium 2。またがない 6 件: Critical 1（whoogle-search 9.1）、High 1、Medium 3、なし 1。
- CVSS v4 のベクトルは 6 件にあり記録したが、基本値は計算せず null（AL-061 と同じ）。

### 1.6 凍結と未使用の記録

- 選定規則のコミット: `f21349c`（§1.1 のみ。候補を一覧にする前。固定の前に行ったのは一括データの取得と sha256 の計算だけ）。
- **対象・正解の凍結コミット: `87a9c5931f1ac5938b0399da0ee90100c7af0226`**（`config/benchmark/cve5-targets.json`・`ground-truth-cve5.json` を追加したコミット）。凍結後、対象・正解・include・`cross_file` は変えない。
  凍結後のコミット（SHA の記録と Issue の更新）は文書だけで、2 つの JSON には触れていない。
- **cve5 は、凍結の時点でどの評価にも使っていない**。cve5 の対象・候補に対して、スキャナー（Semgrep・Gitleaks・Bandit・Opengrep）、地図・切り出し（codemap・slicer）、AI、
  ベンチマーク用スクリプト（`benchmark_oss.py`・`codemap_bench.py`・`codemap_export_slices.py`・`slice_coverage.py`・`ai_audit_bench.py`・`abc_packets.py`・`abc_score.py`）を一度も実行していない。
  候補について行ったのは、勧告本文の閲覧、修正コミットと親の取得（作業ツリーなし）、差分・ライセンスファイル・正解行の閲覧、`git grep` による関数名の検索、行数の集計だけ。
  ルール・切り出し・プロンプト・予算・グラフの問い合わせは何も変えていない。
- `benchmark_oss.py` などへの `--set cve5` の配線は**していない**（AL-089 は凍結時に配線したが、本 Issue の成果物は JSON と本書なので、最初に使う Issue で配線する。
  その際は `abc_score.py` の `FROZEN_SETS` と、`abc_packets.py`・`abc_score.py` のセット表にも cve5 を加えること）。
- 単体テスト（`tests/unit/test_benchmark_metrics.py` の `test_fifth_set_is_disjoint_from_all_existing_sets`・`test_cve5_files_are_well_formed`、
  `tests/unit/test_advisory_severity.py` の `test_recorded_severity_cve5`）は cve5 の JSON を読むだけで、対象のコードを取得・解析・実行しない。
- 使ったら、その時点で本書に「どの評価に使ったか」を追記すること。

## 2. 既知の偏りと制限

- **ファイルをまたぐ定義の弱さ**: X1 は差分のファイル数だけを見るため、並行する別ファイルの同じ欠陥（httplib2 の python2/python3、opendiamond の 4 ストア、khoj の 2 ルート）や、
  同じコミットの別の勧告の修正（pptagent）でも真になる。12 件のうち、1 つの攻撃の流れがファイルをまたぐと主張できるのは X2 の 7 件だけである。規則は選定前に固定したので、
  選定後に変えていない。評価では「cross_file（12）」と「X2（7）」の両方を報告すること。
- **X2 は人の読みに依存する**: 入口の決め方（§1.2 の解釈 1〜3）と、名前による鎖の追跡は、構文解析器を使わずに `git grep` で行った。鎖は名前だけで結んでおり、受け手の型は確かめていない
  （pyfory の `serializer.read`、postgraas-server の `postgraas_backend.create` など、同名のメソッドが複数ある）。逆に、動的な呼び出しで鎖が切れる対象（nbgitpuller・h2・PyMySQL・pywps）は、
  実際にはファイルをまたぐ流れでも X2 = false にした。AL-090 の地図に基づく定義（prereg §7）とは一致しない可能性がある。凍結後の評価で、地図による定義を参考値として計算するとよい。
- **枠による偏り**: またがない枠は第 1 巡の 10 クラス目（xss）で埋まり、第 2 巡はまたぐ候補だけを探した。第 2 巡は ssrf で止まったため、ssti・xss・xxe・other は 1 件ずつで、
  クラス間の件数が揃っていない。ファイルをまたぐ対象は、またがない対象より大きい（範囲の行数で 43,382 対 8,661）。範囲の広さの違いが再現率に影響する可能性がある。
- **標本が小さい**: 18 勧告。1 件の差が 5.6 ポイント（X2 の 7 件では 14.3 ポイント）。クラス別の比較には使えない。信頼区間は計算していない。
- **規模の上限による偏り**: Q5 で 64 件（判定した 107 件の 60%）を除いた。大規模なフレームワーク・ML 基盤は入らず、小中規模のライブラリ・単機能のサーバーに偏る（cve4 と同じ）。
- **ラベル付けは 1 人（AI エージェント）**で第三者レビューなし。修正差分と勧告本文から位置を決めたため、修正が触れていない他の脆弱箇所は正解に含まれない。
  正解の位置と Q3 の判断（§1.2）、「検出可能」の境界には判断を含む。
- **箇所単位の偏り**: postgraas-server（6）、scitokens（5）、khoj（5）、pywps（5）で正解 43 箇所の 49% を占める。勧告単位を主指標とする。
- **規則を固定する前に知っていた情報**: 同じ一括データ（sha256 が同じ）について、AL-089 の記録にある公開年ごとの件数と cve4 の除外後のクラス別件数、cve4 の除外候補 46 件を読んでいた。
  cve5 の候補・行数分布は規則の固定前に見ていない。
- **先に計算した行数**: 判定の順番が来る前に、95 件の候補（判定に至らなかったもの）の行数と変更ファイル数をまとめて計算した。コードと勧告本文は読んでおらず、順番は塩で決まっているが、記録として残す。
- **母集団の重なり**: 全期間から既存の勧告・リポジトリ・パッケージを除いて選んだ。cve2・cve4 と同じく 2026 年の LLM・MCP 周辺ツール（pptagent、gemini-bridge）を含む。
- **古いコード・特殊な構成**: httplib2（python2 の木）、rpc-py、pandas-ai（0.8 系）。pyfory は既定では Cython（`.pyx`）の経路を使い、`.py` は純 Python の代替経路である（`.pyx` は採点範囲の外）。
  解析器が構文解析できない場合は見逃し・範囲外として数えられる。
- **修正の形**: rpc-py（登録表の変更だけ）、gemini-bridge・opendiamond（修正が正解の行に触れない）、pywps・libtaxii（修正はマージコミット。第 1 親との差分）。
- 修正コミットの URL がちょうど 1 つの勧告に限る（AL-061 と同じ）。

## 3. 再現手順

```
# 一括データ（sha256 を照合）
curl -o all.zip https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
sha256sum all.zip   # 選定に使ったのは 688ab5ad…8649（同じ URL でも日々更新されるため、再取得では一致しないことがある）
# 各候補: 修正コミットとその第 1 親の木だけを取得し、*.py の blob を ID 指定で取得（作業ツリーは作らない）
git init --bare REPO && git -C REPO remote add origin https://github.com/<owner>/<repo>.git
git -C REPO config remote.origin.promisor true && git -C REPO config remote.origin.partialclonefilter blob:none
git -C REPO fetch --depth 2 --filter=blob:none origin <fix_sha>
git -C REPO ls-tree -r <fix_sha>^1                 # *.py blob の非空行を数える（Q5）
git -C REPO diff --name-status -M <fix_sha>^1 <fix_sha>   # 規則 8 の X1
git -C REPO grep -n -w <関数名> <fix_sha>^1        # 規則 8 の X2（入口からの鎖）
# 深刻度
uv run python scripts/advisory_severity.py --set cve5 --dump all.zip --check
```

- 候補の一覧（規則 1〜6 の適用）、Q5 と範囲の行数の集計、X1 の機械的な部分（ファイルの分類と変更行の判定）、JSON の組み立てと検証は一時スクリプトで行い、リポジトリには置いていない
  （規則は §1.1 に機械的に再現できる形で書いた）。各候補の判定結果は `skipped_candidates`、各対象の `py_lines_repo`・`py_lines_include`・`cross_file` に残した。
- 取得: 202 候補の部分取得で作業ディレクトリは約 190 MB（一括データ 37 MB を除く）。作業ディレクトリ（git に無視させた `var/cve5/`）は凍結後に削除した（第三者コードはリポジトリに置かない）。
- 依存: 新しい依存は追加していない。ネットワークは OSV の一括データ（osv-vulnerabilities.storage.googleapis.com）と GitHub（HTTPS の git fetch）だけ。どちらも遮断されなかった。

## 4. 変更とコミット

- `f21349c` docs: 選定規則の固定（§1.1 のみ）。
- `87a9c59` 凍結コミット: `config/benchmark/cve5-targets.json`・`ground-truth-cve5.json`（新規）、本書 §1.2〜§4、
  `scripts/advisory_severity.py`（`--set cve5` の追加のみ）、`tests/unit/test_benchmark_metrics.py`（既存全セットとの非重複、窓、整形、行数の上限、枠の割合、`cross_file` の整合）、
  `tests/unit/test_advisory_severity.py`（cve5 の深刻度の整合と書式）。
- 要件: FR04（静的解析）、FR05、FR21（AI 監査の入力範囲）。テスト: T21。関連: [AL-096](../issues/AL-096.md)、[benchmark-independent4.md](benchmark-independent4.md)、[AL-090-prereg.md](AL-090-prereg.md) §7、[AL-090-abc-comparison.md](AL-090-abc-comparison.md) §5。
- 凍結後: 本書に凍結コミットの SHA を記録し、[AL-096](../issues/AL-096.md) の受入基準を更新（文書のみ）。
