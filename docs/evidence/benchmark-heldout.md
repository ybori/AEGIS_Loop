# 静的検出精度ベンチマーク: 保留データ（held-out）4 本（2026-11-30）

[開発セットのベンチマーク](benchmark-detection.md) §7 の数値（適合率 0.846 / 再現率 0.588 / 検出可能のみの再現率 0.743）は、
同じ 4 本（PyGoat・DVGA・vulpy・DVPWA）の見逃しを見てルールを改善した後の値で、楽観的な可能性があると記録していた。
本書は、**ルール設計に一度も使っていない**意図的に脆弱な Python アプリ 4 本で同じ手順・同じ数え方を適用し、その楽観度を測った結果である。
ルール・Gitleaks 設定・アダプター・製品コードは一切変更していない（測定スクリプトのみ変更）。

## 1. 対象

| 対象（名前） | リポジトリ | 固定コミット | ライセンス | 採点範囲 |
|---|---|---|---|---|
| `dsvw` | `stamparm/DSVW` | `9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908` | Unlicense（パブリックドメイン） | 全体（実質 `dsvw.py` 1 ファイル） |
| `tiredful` | `payatu/Tiredful-API` | `0134124496b3c4f1b969e51a24fd8a059104fb98` | GPL-3.0 | 全体 |
| `badguys` | `mpirnat/lets-be-bad-guys` | `7cbf11014bfc6dc9e199dc0b8a64e4597bc2338f` | MIT | 全体 |
| `skf` | `blabla1337/skf-labs` | `35199b6f49658b75f860530c0f09b91e985198aa` | Apache-2.0（リポジトリの LICENSE。一部ラボのヘッダーは改変 AGPL に言及） | `python/` 配下の 11 ラボ |

- 選定: 候補のうち `we45/Vulnerable-Flask-App` はリポジトリにライセンスファイルがなく除外した。
- skf-labs のラボ選定は、コードを読む前に機械的規則で固定した: `python/` 直下のディレクトリ名を `LC_ALL=C` で整列し、
  `Attack-Server`・`skf-venv`・`Threat-modeling` を除いた 84 件の 1, 9, 17, … 番目（8 件おき）= 11 ラボ
  （Auth-bypass, CMD3, CSTI, Formula-injection, LFI, RaceCondition, Session-Management-1, Url-redirection-harder2, XSS-url,
  graphql-dos-resource-exhaustion, session-hijacking-xss）。
- 第三者コードはリポジトリに置かない（一時ディレクトリへ固定コミットだけを浅く取得し、終了時に削除）。

## 2. 方法

```
uv run python scripts/benchmark_oss.py --set heldout --out /tmp/heldout.json
uv run python scripts/benchmark_oss.py --out /tmp/dev.json          # 開発セット（既定、従来どおり）
```

- 対象一覧は `config/benchmark/heldout-targets.json`、正解は `config/benchmark/ground-truth-heldout.json`（86 件）。
- 開発セットと同じもの: クラス、数え方（1 箇所 = 1 件、秘密情報はリテラル 1 つ = 1 件、共有シンクと呼び出し元は別件、
  呼び出し元が定数だけのライブラリ関数の注入も 1 件）、除外（`tests/`・`tests.py`・`test_*.py`・`migrations/`・`*.js`）、
  照合（同じ対象・パス・クラスで行差 3 以内、1 対 1、使用済みの正解にだけ当たる指摘は「重複」として FP に数えない）、
  スキャナー（実 `SemgrepScanner` 1.187.0 + `GitleaksScanner` 8.30.1、隔離コンテナ）、ルール id → クラスの写像（`RULE_CLASS`）。
- 保留データ側で加えたもの（いずれも正解作成時＝スキャナー実行前に `heldout-targets.json` に記録）:
  - 対象ごとの `include`（パス接頭辞）。skf-labs は上記 11 ラボだけを採点する。
  - 同梱の静的資産ディレクトリ（`static/`）を正解・指摘の両方から除外。実測で範囲外になった指摘は 0 件で、この除外は結果に影響していない。
  - Tiredful の `client_cred.txt`（OAuth クライアントの秘密を含むコミット済みファイル）は `.py`/`.html` 以外だが、
    アプリの資格情報そのものなので 1 件として正解に含めた。
- **独立性**: 正解と対象一覧は、保留対象にスキャナーを一度も実行していない状態でコミット `daae45aa` に固定した。
  その後、正解は変更していない（§6 の事後観察は別記）。ラベル付けでは AEGIS のルールファイルを読まず、クラス一覧（`RULE_CLASS` の値）だけを前提にした。
- 実測: 新規取得から 4 対象の検査・採点まで約 54 秒（この環境、Docker 29.9.3）。2 回の実行で TP/FP/FN の一覧が完全一致。
  同じ版で開発セットを再実行し、§7 の値（TP 104 / FP 19 / FN 73）が再現することを確認した。

### 2.1 測定手順の修正（1 回目の実行で判明。正解は変更なし）

1 回目の実行では skf-labs をリポジトリ全体のまま書き出した。製品の `export_snapshot` は総量 200 MiB の上限に達すると
残りのファイルを `skipped`（"snapshot size limit"）に入れて書き出しを続けるだけで、例外にしない。
skf-labs では 11,403 ファイル中 771 件しか書き出されず（10,629 件が上限で除外、3 件が単一ファイル上限）、採点対象の 11 ラボは含まれなかった。
それでも Semgrep・Gitleaks は `success`・指摘 0 件を返し、skf の再現率は 0/37 と出た（全体 TP 20 / FP 0 / FN 66）。
これは検出能力ではなく書き出しの切り捨てによるものなので、測定スクリプトを次のように直して再実行した:

- `include` がある対象は、固定コミットの blob から `include` 配下だけを含むコミットを同じリポジトリ内に作って書き出す
  （`ls-tree` → `update-index --index-info` → `commit-tree`、作者・日時固定。生成 SHA は毎回 `7734ea83…`、書き出し 510 ファイル・除外 0）。
- 採点範囲のファイルが 1 件でも書き出されなかった場合は採点せず中止する（見逃しが「検出なし」に化けるのを防ぐ）。

**製品への含意（本タスクでは未修正）**: `scan_worker.py` は `export_snapshot` の戻り値（`skipped`）を見ていないため、
大きなリポジトリでは一部のファイルだけを検査したまま実行が成功扱いになりうる。「検査不能を合格にしない」に反する可能性があり、別 Issue として扱う必要がある。

**その後の修正（同日）**: `SnapshotInfo.coverage_gaps`（シンボリックリンクと検査器設定ファイル以外の除外）を追加し、`scan_worker` は欠けがあれば completed にせず partial（`snapshot_incomplete`）、`verify_worker` は検査未完了として verified にしないよう修正した。回帰テスト（`test_truncated_snapshot_is_not_completed`、`test_truncated_snapshot_is_never_verified`、`test_coverage_gaps_exclude_only_by_design_skips`）は修正を外すと失敗することを確認。

## 3. 結果（凍結した正解に対する値）

### 全体
| 指標 | 全体（86 件） | 静的に検出可能のみ（69 件） |
|---|---|---|
| TP / FP / FN | 40 / 1 / 46（重複 2） | 39 / 1 / 30 |
| 適合率 | **0.976**（40/41） | 0.975（39/40） |
| 再現率 | **0.465**（40/86） | **0.565**（39/69） |

- 範囲内の指摘 43 件（TP 40、FP 1、重複 2）。範囲外の指摘 0 件。
- 別の数え方（明記した代替値）: §5 のとおり TP のうち 1 件（skf `race.py:38` → 正解 `race.py:35`）は行差 3 の偶然の一致で、
  指摘の中身は正解の脆弱性と無関係である。これを FP とすると TP 39 / FP 2、適合率 0.951、再現率 0.453（検出可能のみの再現率は 0.565 のまま。当該正解は検出不能扱い）。
- `debug-enabled`（15/15）を除くと、検出可能のみの再現率は 24/54 = 0.444。

### 開発セットとの比較

| | 適合率 | 再現率 | 再現率（検出可能のみ） | 正解件数（検出可能） |
|---|---|---|---|---|
| 開発セット・ルール改善後（benchmark-detection.md §7） | 0.846 | 0.588 | **0.743** | 177（140） |
| 保留データ（本書） | 0.976 | 0.465 | **0.565** | 86（69） |
| 差 | +0.130 | −0.123 | **−0.178** | |

再現率（検出可能のみ）は 0.743 → 0.565 と 0.18 下がった。§7 の値はこの 4 本に過学習しており楽観的だった、と読むのが妥当である。
適合率は上がったが、保留データの指摘は 41 件と少なく、開発セットの FP の多くを占めた秘密情報・`|safe` の誤検出の材料（演習データの資格情報風の文字列、説明文中の `|safe` 等）が
保留対象にほとんど無かったことによる。適合率が改善したとは言えない（標本が小さい）。

### 対象別
| 対象 | 正解 | うち検出可能 | TP | FP | FN | 適合率 | 再現率 | 再現率（検出可能） |
|---|---|---|---|---|---|---|---|---|
| DSVW | 23 | 19 | 7 | 0 | 16 | 1.000 | 0.304 | 0.368 |
| Tiredful-API | 11 | 7 | 5 | 0 | 6 | 1.000 | 0.455 | 0.714 |
| lets-be-bad-guys | 15 | 12 | 8 | 0 | 7 | 1.000 | 0.533 | 0.667 |
| skf-labs（11 ラボ） | 37 | 31 | 20 | 1 | 17 | 0.952 | 0.540 | 0.613 |

### クラス別（保留データ / 開発セット改善後の検出可能のみの再現率）
| クラス | TP | FP | FN | 検出可能 TP/FN | 再現率（検出可能） | 開発セット（検出可能） |
|---|---|---|---|---|---|---|
| debug-enabled | 15 | 0 | 0 | 15/0 | 1.000 | 1.000（28/0） |
| hardcoded-secret | 6 | 0 | 5 | 6/5 | 0.545 | 0.638（44/25） |
| sql-injection | 6 | 0 | 0 | 6/0 | 1.000 | 1.000（7/0） |
| xss | 4 | 0 | 10 | 4/9 | **0.308** | 0.625（5/3） |
| code-eval | 3 | 0 | 0 | 3/0 | 1.000 | 1.000（2/0） |
| command-injection | 3 | 1 | 0 | 2/0 | 1.000 | 0.400（2/3） |
| other | 0 | 0 | 14 | 0/8 | **0.000** | 0.500（1/1） |
| path-traversal | 0 | 0 | 4 | 0/4 | **0.000** | 0.333（1/2） |
| weak-password-hash | 1 | 0 | 3 | 1/0 | 1.000 | 1.000（4/0） |
| deserialization | 1 | 0 | 0 | 1/0 | 1.000 | 1.000（2/0） |
| xxe | 1 | 0 | 0 | 1/0 | 1.000 | 1.000（1/0） |
| insecure-random | 0 | 0 | 1 | 0/1 | 0.000 | 1.000（4/0） |
| ssrf | 0 | 0 | 1 | 0/1 | 0.000 | 0.500（1/1） |
| ssti | 0 | 0 | 1 | 0/1 | 0.000 | -（0/0） |
| csrf | 0 | 0 | 2 | 0/1 | 0.000 | -（0/0） |
| idor/authz | 0 | 0 | 3 | 0/0 | - | -（0/0） |
| auth-logic | 0 | 0 | 1 | 0/0 | - | 0.000（0/1） |
| session-forgery | 0 | 0 | 1 | 0/0 | - | -（0/0） |

（`-` は分母 0。各クラスの件数は数件で、クラス別の再現率は 1 件で大きく動く。）

## 4. 見逃し（検出可能なのに見逃した 30 件）の内訳

| クラス | 件数 | 箇所と形（コードを読んで確認） |
|---|---|---|
| xss | 9 | Jinja の `{% autoescape false %}` ブロック内の `{{ }}`（skf `Formula-injection/templates/index.html:174,175`、`session-hijacking-xss/templates/loggedin.html:141`）。`href="{{x}}"`（`XSS-url/templates/index.html:142`）。AngularJS の `ng-app` ページ内の `{{x}}`（`CSTI/templates/index.html:141`）。フレームワークを使わず HTML 文字列を組み立てて `wfile.write` する形（DSVW `dsvw.py:25,46,59`）、Python 文字列内のインライン JS の `document.write(location.hash)`（`dsvw.py:8`） |
| other | 8 | オープンリダイレクト（`redirect(request.GET[...])` badguys `views.py:178`、skf `redirect.py:25`、`Location` ヘッダー DSVW `dsvw.py:70`）、`globals().get(入力)` による任意関数呼び出し（badguys `views.py:183`）、XPath 注入（`dsvw.py:35`）、ヘッダー注入（`dsvw.py:74`）、`app.config.update(dict(SESSION_COOKIE_HTTPONLY=False))`（skf `evil_server.py:11`、`Session-hijacking.py:14`） |
| hardcoded-secret | 5 | フォームの `attrs={'value': '<長い秘密>'}`（Tiredful `intro/forms.py:21,28`。値は高エントロピーだが Semgrep・Gitleaks とも指摘なし）、SQL 文字列内の初期利用者パスワード（skf `*/config/initializer.py:15` ×2）、XML 文字列リテラル内のパスワード（`dsvw.py:9`） |
| path-traversal | 4 | `open(request.form[...])` の直接の形（skf `LFI.py:18`）、`open(os.path.join(base, request.GET[...]))`（badguys `views.py:42`）、`file.save(os.path.join(dir, file.filename))`（skf `File-upload-cmd.py:26`）、`open(os.path.abspath(入力))`（`dsvw.py:29`） |
| ssrf / ssti / insecure-random / csrf | 各 1 | ラムダ経由の `urlopen`（`dsvw.py:29`）、利用者入力を `str.format` のテンプレートに使う（`dsvw.py:55`）、Cookie 文字列内の `random.choices`（`dsvw.py:62`。代入先の名前に token 等の手掛かりなし）、`MIDDLEWARE_CLASSES` に CSRF ミドルウェアがない（badguys `settings.py:99`） |

傾向: 開発セットで改善した書き方（`app.config['DEBUG']`、`SECRET_KEY` の直書き、`|safe`、`execute` への連結）は保留データでもよく当たった。
一方、開発セットに無かった書き方（`autoescape false` ブロック、`href` 属性、`redirect(入力)`、設定 dict 内の `SESSION_COOKIE_HTTPONLY=False`、
直接の `open(入力)`、フレームワーク外の HTML 組み立て）はほぼ取れていない。再現率の低下はこの「書き方の分布の違い」で説明できる。
DSVW（1 ファイルに 20 種以上の脆弱性を詰め込んだ素の `http.server` 実装）は検出可能のみで 0.368 と最も低い。

検出不能（設計・ロジック）の 17 件（認可漏れ 3、認証ロジック 1、署名のないセッション 1、平文パスワード 3、CSRF 1、DoS・スタックトレース・数式注入・デバッグツールバー等 other 6、
レース条件を伴うコマンド注入 1、保存型 XSS の保存側 1）は、想定どおり 0 件検出（ただし §5 の偶然一致 1 件を除く）。

## 5. 誤検出の分析（凍結値で FP 1 件、偶然一致の TP 1 件、重複 2 件）

| 指摘 | 判定 | 理由（コードを確認） |
|---|---|---|
| skf `python/RaceCondition/race.py:40`（`aegis.python.subprocess-shell-true`、command-injection） | **本物の誤検出** | `os.system("echo '... -- " + str(datetime.datetime.now()) + "' >> log.txt")`。連結されるのは現在時刻だけで攻撃者の入力は届かない |
| skf `python/RaceCondition/race.py:38`（同ルール）→ 正解 `race.py:35` に一致して TP 計上 | **偶然の一致（実質 FP）** | L38 は L40 と同じ時刻の連結で無害。正解 L35（利用者入力をシェルスクリプトへ書き込む）とは行差 3 で照合規則上一致しただけ。凍結値では TP のまま数え、§3 に代替値を併記 |
| skf `Auth-bypass/AUTH-Bypass.py:13`、`evil_server.py:10`（Gitleaks generic-api-key） | 重複（正しい指摘） | 同じ `SECRET_KEY` リテラルを Semgrep も指摘済み。FP には数えない |

正解の付け漏れとみられる FP は 0 件だった（スキャナー出力から見つかった見落としはない）。

## 6. 事後観察（スキャナー出力を見た後に気づいた点。正解は変更していない）

- 上記の `race.py:38` の偶然一致は、行差 3 の許容幅の副作用である。開発セットでも同種の一致があり得るが、未確認。
- 正解の付け方で迷い、結果に効きうる判断（凍結時のまま）:
  - DSVW `dsvw.py:8`（Python 文字列内のインライン JS の DOM XSS）を検出可能とした。静的 JS を採点範囲外にしている方針からは、除外する判断もありうる（除外すると検出可能の再現率は 39/68 = 0.574）。
  - Tiredful `client_cred.txt:2` を範囲に含めた（TP）。除外すると TP 39 / FN 46、検出可能の再現率 38/68 = 0.559。
  - skf の初期データ SQL 内の `'admin','admin'` を秘密情報として 2 件数えた（両方 FN）。開発セットの「利用者 dict のパスワード」に合わせた判断で、除外すると検出可能の再現率 39/67 = 0.582。
  - skf `Auth-bypass/templates/index.html:143` と `session-hijacking-xss/templates/index.html:142` の `{% autoescape false %}{{xss}}` は、ビューが `xss` を渡していないため脆弱でないとして数えていない（スキャナーも指摘していない）。
- いずれの代替判断でも、検出可能のみの再現率は 0.56〜0.58 の範囲で、開発セットの 0.743 との差（約 0.16〜0.18）は変わらない。

## 7. 制限

- **ラベル付けは 1 人（AI エージェント）**で、第三者のレビューを受けていない。開発セットの正解を作ったのと同系統のエージェントであり、
  「何を 1 件と数えるか」の癖は共通している可能性がある。AEGIS のルールの守備範囲（開発セット文書の §6・§7 に書かれた改善内容）を知った状態で正解を作っており、
  ルールファイルは読まなかったが、その知識は排除できない。
- **標本が小さい**: 正解 86 件（検出可能 69 件）、指摘 43 件。クラス別の値は数件単位で、差の多くは統計的に有意とは言えない。信頼区間は計算していない。
- **対象の偏り**: 4 本とも教材用の意図的に脆弱なアプリ。skf の 11 ラボはひな形が共通で、`app.config['DEBUG'] = True` が 11 件と多く、全体の TP を押し上げている（§3 に除外値を併記）。
  DSVW は 1 ファイルの特殊な書き方で、正解の 27% を占める。
- **skf-labs の採点範囲**: 11 ラボだけを書き出して検査した（§2.1）。製品にリポジトリ全体を登録した場合は書き出し上限で検査されない（測定値とは別の問題）。
- **数え漏れ**: 人が読んで見落とした脆弱性は FN にも FP にも現れない。
- **行の許容幅 3** の感度分析はしていない（§6 の偶然一致を参照）。
- 範囲外: 静的 JS、依存パッケージの脆弱性（Trivy）、能動検査で見つかる振る舞い。
- 数値はすべて本環境での実測（2026-11-30、Semgrep 1.187.0、Gitleaks 8.30.1、Docker 29.9.3）。ルールやスキャナーの版が変われば再測定が必要。

## 関連
- 要件: FR04（静的解析）、FR06（秘密情報検出）。開発セット: [benchmark-detection.md](benchmark-detection.md)
- 変更: `config/benchmark/heldout-targets.json`、`config/benchmark/ground-truth-heldout.json`（スキャナー実行前のコミット `daae45aa`）、
  `scripts/benchmark_oss.py`（`--set heldout`、`include`・静的資産の除外、部分集合コミットの書き出し、範囲内ファイルの書き出し漏れで中止、TP 一覧の出力）、
  `tests/unit/test_benchmark_metrics.py`（採点範囲と保留データファイルの検査）、本書
- 既知の制限: §7。ルール改善はしていない（保留データの見逃しを見てルールを直すと、この保留データも開発セットになる。改善後は新たな保留データでの測定が必要）。
- 残課題: `scan_worker` が書き出しの切り捨て（`skipped`）を無視して成功扱いにしうる点（§2.1）。
