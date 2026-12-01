# 固定 Semgrep ルール v2（検出の再現率改善）

- 測定日: 2026-11-30（本環境での実測のみ記載）
- スキャナー: `semgrep/semgrep:1.187.0`（`sha256:0c8dfa7a…`、`config/scanners.lock.json` の固定版）。Gitleaks は変更なし。
- ルールファイル: `packages/adapters/src/aegis_adapters/rules/semgrep-python-v1.yml`（ファイル名・マウント先は従来のまま。`rules_digest` は内容から自動で変わる）
- 関連要件: FR04（静的解析）、AL-012 / AL-040（ルール）、`docs/evidence/benchmark-detection.md` §6、`docs/evidence/benchmark-heldout.md` §4

## 1. 方針（過学習を避けるために守ったこと）

- ルールは **脆弱性の種類の一般知識**（OWASP / CWE、Flask・Django・aiohttp・標準ライブラリ `http.server`・lxml・python-ldap・PyCryptodome・cryptography の API）から設計した。
  ベンチマーク対象の特定の行・変数名・ファイル名に合わせた条件は入れていない。
- ベンチマークの見逃し一覧（開発セット §6、保留データ §4）は **どの種類を優先するか** の判断にだけ使った（XSS、オープンリダイレクト、パス、SSRF、SSTI、XPath・ヘッダー注入、Cookie 設定、DEBUG、秘密の直書き）。
- 誤検出の確認と絞り込みは、合成の陰性フィクスチャ、開発セット 4 本、AEGIS 自身のコードだけで行った。保留データの誤検出（§5）を見てからのルール変更はしていない。
- 各ルールに陽性・陰性の合成フィクスチャ（`fixtures/semgrep-cases/`）と、実 Semgrep での完全一致テストを付けた。

## 2. 追加・拡張したルール

### 2.1 新規ルール（11 本）

taint ルールの入口（source）は YAML アンカー `web-sources` で共有する: Flask の `request.*`、Django / DRF の `request.GET / POST / COOKIES / FILES / META / body / data`、
`request.query_params`、aiohttp の `request.query / rel_url / match_info / post() / json()`、`http.server` の `do_GET` 等の中の `self.path / self.headers / self.rfile.read()`。

| ルール id | 採点クラス | 考え方 |
|---|---|---|
| `aegis.python.open-redirect` | other | 入力 → `redirect` / `HttpResponseRedirect` / aiohttp `HTTPFound` 等 / `RedirectResponse` / `Location` ヘッダー。`url_for`・`reverse`・`int` と Referer（来た画面へ戻す）は除外。固定のサイト内パス（`"/x…" + 入力`、`f"/x…{入力}"`）や固定ホストで始まる URL は除外（`"/" + 入力` は `//evil` になり得るので残す） |
| `aegis.python.xss-response-from-input` | xss | 入力 → `make_response` / `Response` / `HttpResponse` / `Markup` / `mark_safe` / `format_html` の書式 / aiohttp の text/html 応答 / `self.wfile.write`、および Flask ルートが文字列の連結・書式・入力そのものを `return` する形。`html.escape` 等・`jsonify`・`render_template`・リダイレクト応答で無害化扱い。`mimetype=` / `content_type=` が文字列リテラルの応答は除外 |
| `aegis.python.path-traversal-from-input` | path-traversal | 入力 → `open` / `os.remove` 等 / `pathlib.Path` / `send_file` / `FileResponse` / アップロードの `.save(path)`。`secure_filename`・`safe_join`・`os.path.basename`・`int` で無害化扱い。`send_from_directory` は対象外（内部で安全に結合する） |
| `aegis.python.format-string-from-input` | ssti | 入力を `str.format` / `format_map` の **書式側** に使う形（`{0.__class__…}` で内部の値を読まれる） |
| `aegis.python.xpath-from-input` | other | 入力 → lxml の `.xpath()` / `XPath()`。ElementTree の `find*` は文字列の `find` や正規表現の `findall` と区別するため、XPath らしい文字列の組み立て（`[@`、`//x` 等）に限定 |
| `aegis.python.header-injection` | other | 入力 → `http.server` の `send_header` の値（`Location` は open-redirect 側）。Werkzeug・Django は改行入りヘッダーを拒否するため対象外 |
| `aegis.python.ldap-injection` | other | 入力 → python-ldap の `search_s / search_st / search_ext_s` のフィルター、`ldap3.Connection` の `search`。`escape_filter_chars` で無害化扱い |
| `aegis.python.reflection-from-input` | other | 入力の名前で `globals()[…]` / `locals()` / `vars()` / `getattr` を引く（信頼度 LOW） |
| `aegis.python.html-marked-safe-interpolated` | xss | `mark_safe` / `SafeString` / `Markup` / `format_html` に、f-string・`%`・`+`・`.format()` で組み立てた文字列を渡す形（taint 不要）。`Markup("…%s") % x` や `format_html("…{}", x)` の正しい使い方は対象外 |
| `aegis.html.template-autoescape-block-off` | xss | テンプレートの `{% autoescape false %}` / `{% autoescape off %}` ブロック内の `{{ }}`。generic の `...` は行数上限があるため、ブロック全体を正規表現で捉える |
| `aegis.python.weak-cipher` | other | DES・3DES・RC2・RC4・Blowfish・IDEA・CAST5、ECB モード（PyCryptodome / cryptography） |

### 2.2 既存ルールの拡張

| ルール id | 追加した形 |
|---|---|
| `ssrf-request-url` | 入口を上記の共有一覧へ拡大。`urllib.request.Request / urlretrieve`、`urllib.urlopen`、`urllib2.urlopen`、`http.client.HTTP(S)Connection`、`requests.request / httpx.request` の URL 引数、`requests.Session` / `httpx.Client` / `httpx.AsyncClient` / `aiohttp.ClientSession` 経由の `get/post/...` |
| `pickle-load` | `pickle.Unpickler`、`_pickle`、`dill`、`jsonpickle.decode`、`marshal`、`pandas.read_pickle`（要約文を「pickle-like format…」に変更） |
| `sql-string-build` | Django の `RawSQL` |
| `template-injection` | `mako.template.Template`、`django.template.Template`、`Engine().from_string`、`engines[…].from_string`（非リテラルのみ） |
| `debug-enabled` | `config.update(DEBUG=True)` / `dict(DEBUG=True)`、`{"DEBUG": True}`、`DebuggedApplication(evalex=True)`、`use_debugger=True` |
| `hardcoded-secret-key` | `os.environ[名前] = "…"`、`os.environ.setdefault / get`・`os.getenv` の既定値（名前が secret/password/token/api_key 等のときだけ。値の条件は既存と同じ 4 文字以上・32 桁以上の 16 進のみの値は除外） |
| `cookie-httponly-off` | `SESSION_COOKIE_HTTPONLY = False`、`update(SESSION_COOKIE_HTTPONLY=False)` / `dict(...)`、`{"SESSION_COOKIE_HTTPONLY": False}` |

検討して入れなかったもの: HMAC-MD5（HMAC としての実用上の破綻は知られておらず誤検出になりやすい）、`jinja2.Environment()` の autoescape 未指定（HTML 以外の生成にも使われ誤検出が多い。Bandit 側で扱える）、
`@csrf_exempt`（開発セットに多く、正解では設計判断として「検出不能」扱いのものが多い）、AngularJS の `{{ }}`（JS フレームワーク固有）、`href="{{ x }}"`（一般的な書き方で誤検出が多いと判断）。

### 2.3 付随する変更

- `semgrep.py` の `_CATEGORIES` / `_SUMMARIES`、`config/explanations/python-static-v1.json` の説明テンプレート（11 件、平易な日本語、禁止語なし）、`scripts/benchmark_oss.py` の `RULE_CLASS`。
- 説明・分類・要約の対応は `tests/unit/test_rule_catalog.py`（safety）で全ルールについて検証される。

## 3. フィクスチャとテスト

| ファイル | 内容 |
|---|---|
| `fixtures/semgrep-cases/app/positive_v2_flask.py` | Flask: リダイレクト、XSS（連結・`make_response`・`Response`・`Markup`）、パス（`open`・`send_file`・`.save`）、書式、XPath、`globals()`、SSRF（Session・`urllib.request.Request`）、LDAP、`"/" + 入力` のリダイレクト |
| `fixtures/semgrep-cases/app/positive_v2_django.py` | Django: `HttpResponseRedirect`・`redirect`、`HttpResponse` 連結、`mark_safe("…" % x)`、`format_html(f"…")`、`FileResponse(open(…))`、`RawSQL`、`Template(入力)` |
| `fixtures/semgrep-cases/app/positive_v2_stdlib.py` | `http.server`: `Location`、`send_header`、`wfile.write`、`urlopen` |
| `fixtures/semgrep-cases/app/positive_v2_misc.py` | 設定（DEBUG・Cookie の各形）、環境変数への秘密直書き・既定値、弱い暗号 4 形、`marshal`・`dill`、mako |
| `fixtures/semgrep-cases/templates/autoescape_off.html` | `autoescape false / off`、`{%- -%}` 形、10 行を超えるブロック |
| `negative_v2_flask.py` / `negative_v2_django.py` / `negative_v2_stdlib.py` / `templates/autoescape_on.html` | 無害化・`url_for`・固定パス・Referer・JSON 応答・`send_from_directory`・`secure_filename`・正しい `Markup`/`format_html`・正規表現の `findall`・`do_GET` 外の `path`・AES-GCM・環境変数からの読み込み 等。**指摘 0 件** |

`tests/integration/test_semgrep_docker.py::test_rules_v2_detected_without_false_positives` が陽性 49 件の完全一致と陰性 0 件を実 Semgrep（docker）で検証する。既存の期待値（`EXPECTED_CASES`・`EXPECTED_AL040`）は変更していない。

## 4. 測定結果（`scripts/benchmark_oss.py`、正解データは変更なし）

再現手順: `uv run python scripts/benchmark_oss.py --out dev.json` と `uv run python scripts/benchmark_oss.py --set heldout --out heldout.json`（docker と GitHub への接続が必要）。

### 4.1 開発セット（PyGoat / DVGA / vulpy / DVPWA、正解 177 件）

| | TP | FP | FN | 適合率 | 再現率 | 再現率（検出可能のみ） |
|---|---|---|---|---|---|---|
| v2 前 | 104 | 19 | 73 | 0.846 | 0.588 | 0.743 |
| v2 後 | 107 | 19 | 70 | **0.849** | **0.605** | **0.764** |

増えた TP 3 件: 秘密の環境変数の既定値 2（PyGoat `sec_misconfig/app.py:76,77`）、入力からのパス 1（PyGoat `ssrf_lab/app.py:22`）。減った TP・増えた FP はなし。
開発セットの残る見逃しは主に、名前に手掛かりのない秘密の直書き（23）と関数をまたぐコマンド注入（DVGA 3）で、今回のルールの守備範囲外。

途中経過（絞り込み前）では開発セットで FP が 5 件増えた: DVPWA の aiohttp `HTTPFound(f'/courses/{id}')`（固定パス）2、PyGoat の Referer へのリダイレクト
`redirect(request.referrer or …)` 2、それを包む `make_response(redirect(...))` の XSS 1。
これを受けて「固定のサイト内パスで始まる URL」「Referer」「リダイレクト応答」を除外し、上表の値（FP 増加 0）になった。

### 4.2 保留データ（DSVW / Tiredful-API / lets-be-bad-guys / skf-labs 11 本、正解 86 件）

| | TP | FP | FN | 重複 | 適合率 | 再現率 | 再現率（検出可能のみ） |
|---|---|---|---|---|---|---|---|
| v2 前 | 40 | 1 | 46 | 2 | 0.976 | 0.465 | 0.565 |
| v2 後 | 51 | 8 | 35 | 2 | **0.864** | **0.593** | **0.725** |

| 対象 | 前: 適合率 / 再現率（検出可能） | 後: 適合率 / 再現率（検出可能） |
|---|---|---|
| DSVW | 1.000 / 0.368 | 0.875 / 0.368 |
| Tiredful-API | 1.000 / 0.714 | 1.000 / 0.714 |
| lets-be-bad-guys | 1.000 / 0.667 | 0.917 / 0.917 |
| skf-labs | 0.952 / 0.613 | 0.824 / 0.871 |

増えた TP 11 件: `autoescape false` ブロック内 3、入力からのパス 3（`open(request.form…)`、`os.path.join(base, request.GET…)`、`file.save(os.path.join(dir, file.filename))`）、
オープンリダイレクト 2、`globals().get(入力)` 1、設定 dict の `SESSION_COOKIE_HTTPONLY=False` 2。

**注意（保留データはもう「保留」ではない）**: 保留データの見逃し一覧（benchmark-heldout.md §4）を、優先する種類を選ぶために使った。
行や名前には合わせていないが、選んだ種類そのものが保留データの見逃しと重なるため、この再現率の改善は楽観的である。偏りのない評価は、ルール設計に一切使っていない別の正解セット（チーム D の凍結セット）で行う必要がある。

## 5. 適合率への影響

### 5.1 AEGIS 自身のコード（`apps/`・`packages/`・`worker/`・`scripts/`・`infra/`）

v1 と v2 の指摘は **同一の 6 件**（すべて v1 から存在するもの）。v2 で新たに増えた指摘は **0 件**。

### 5.2 保留データで増えた誤検出 7 件（コードを確認。ルールは変更していない）

| 指摘 | 内容 |
|---|---|
| skf の 5 つのラボの `templates/index.html`（`template-autoescape-block-off`） | 共通の画面部品で、`autoescape false` ブロック内の `{{ }}` が固定のコマンドの出力を表示している。ブロック内の値の出どころは追えないため、ルールの性質上の誤検出（利用者入力は届かない） |
| lets-be-bad-guys `views.py:53`（`xss-response-from-input`） | 入力のパスで読んだファイル内容を `HttpResponse(data, content_type=mimetypes.guess_type(...)[0])` で返す。パスの問題は正しく別に検出済み。`content_type` が式のため除外条件（文字列リテラルのみ）に当たらなかった |
| DSVW `dsvw.py:76`（`xss-response-from-input`） | 全応答を書き出す共通の `wfile.write`。正解は HTML を組み立てる各行（25・46・59）に付いており、書き出し行は正解に無い |

考えられる対策（未実施。保留データで見つけたため、別のデータで効果を確かめてから入れるべき）: ファイルから読んだ内容を XSS の入口から外す、`content_type` が式の応答の扱いを見直す。

## 6. 制限と注意

- **過学習の可能性**: §4.2 の注意のとおり。開発セットの数値も、同じ正解の見逃しを過去に見てルールを作った経緯があり楽観的。
- **関数・ファイルをまたぐ追跡はしない**: Semgrep OSS の taint は関数内のみ。入力を受け取る関数と危険な呼び出しが別の関数にある形（DVGA のラッパー等）は検出しない。
- **入口の一覧の限界**: FastAPI の引数、Django のクラスベースビューの `self.request`、フレームワーク独自の入力の取り方は入口に含めていない。`request` という名前でない変数に入った要求も追えない。
- **無害化の判定は関数名のみ**: 例えば `if not path.startswith(base): abort()` のような確認は無害化と見なさないため、確認済みのコードでも指摘されうる。逆に、`int()` 等を通した値は以後すべて安全と見なす。
- **XSS は応答の種類を限定的にしか見ない**: `content_type=` / `mimetype=` が文字列リテラルのときだけ除外する（リテラルが `text/html` でも除外される）。
- **重複**: 同じ行に 2 ルールが当たることがある（例: `Markup(f"…{入力}")` は `html-marked-safe-interpolated` と `xss-response-from-input` の両方）。
- **採点クラス**: 正解データに専用クラスが無い種類（オープンリダイレクト・XPath・ヘッダー・LDAP・リフレクション・弱い暗号）は `other` に写像した。正解に無い箇所に当たれば FP として数える。
- 数値はすべて本環境での 1 回の実測（2026-11-30）。異なるルール版・スキャナー版では再測定が必要。

## 変更履歴

- 2026-11-30: 新規 11 ルール、既存 7 ルールの拡張、フィクスチャ・実 Semgrep テスト・説明テンプレートを追加。
