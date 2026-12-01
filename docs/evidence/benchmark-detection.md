# 静的検出精度ベンチマーク: 意図的に脆弱な OSS 4 本（2026-11-30）

AEGIS Loop の静的検査（固定 Semgrep ルール 13 本 + Gitleaks）が、コードに実在する脆弱性をどれだけ見つけ（再現率）、
見つけたものがどれだけ正しいか（適合率）を、手作業で作った正解データに対して測った。
これまでの OSS 検証（[PyGoat](OSS-pygoat-validation.md)、[第 2 回](OSS-hard-validation.md)）は「検証者が選んだ脆弱性を見つけたか」
を数えていたが、今回は対象のコード全体を読んで脆弱箇所を列挙し、取りこぼしと誤検出の両方を数える。
ルールは変更していない（改善案は §6 に提案として記載）。

## 1. 対象と再現手順

| 対象 | コミット | 書き出しファイル数 |
|---|---|---|
| PyGoat `adeyosemanputra/pygoat` | `2aa4cc14f251e4a780e94e200aed6b36a5b15c21` | 463 |
| DVGA `dolevf/Damn-Vulnerable-GraphQL-Application` | `a961308c02d1fb462b192681c336b0739e432da7` | 129 |
| vulpy `fportantier/vulpy` | `5249cc8b05a1c37f6b2f757b1cf16a509c327122` | 111 |
| DVPWA `anxolerd/dvpwa` | `4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756` | 58 |

```
uv run python scripts/benchmark_oss.py --out /tmp/bench.json
```

- 一時ディレクトリへ固定コミットだけを浅く取得（`HEAD` が固定コミットであることを確認）し、終了時に削除する。第三者コードはリポジトリに置かない。
- 製品と同じ `export_snapshot`（`.git` を含まない書き出し）→ 実 `SemgrepScanner`（Semgrep 1.187.0、`semgrep-python-v1.yml`）と
  `GitleaksScanner`（8.30.1）を隔離コンテナ（`--network none` 等の既定の境界）で実行。
- 指摘をクラスへ写像（Semgrep ルール id → クラスはスクリプト内 `RULE_CLASS`、Gitleaks は全て `hardcoded-secret`）。
- 照合: 同じ対象・同じパス・同じクラスで行差 3 以内の正解に 1 対 1 で割り当てる（最も近い未使用の正解）。
  既に使われた正解にしか当たらない指摘は「重複」として別計上（今回は 0 件）。
- 採点範囲: `tests/`・`tests.py`・`test_*.py`・`migrations/`・`*.js` は正解・指摘の両方から除外。範囲外の指摘は 2 件（DVGA `tests/` 内のテスト用 JWT）。
- 実測: 新規取得から 4 対象の検査・採点まで約 30 秒（この環境、Docker 29.9.3）。2 回実行して結果が完全一致することを確認。
- 照合・指標のロジックは `tests/unit/test_benchmark_metrics.py`（ネットワーク・docker 不要）で検証。

## 2. 正解データの作り方

`config/benchmark/ground-truth.json`（177 件）。各対象のアプリケーションコード（`.py`）とサーバー側テンプレート（`.html`）を
**スキャナーを実行する前に**読み、脆弱箇所を 1 件ずつ記録した（クラス、行、`detectable`、根拠メモ）。
スキャナー実行前の状態はコミット `73c39077`（本ブランチの 1 つ目のコミット）に固定してある。README・解答資料はヒントとして使い、各件はコードで確認した。

- `detectable: true`（140 件）: パターンまたは taint ルールでその行を指摘できると考えられるもの（AEGIS に今ルールがあるかは問わない）。
- `detectable: false`（37 件）: 認可漏れ・業務ロジック・署名のないセッション等、実行時や業務の文脈が必要なもの。
- 行の決め方: 注入系はシンク呼び出しの行、設定・秘密は代入の行、テンプレートは危険な式の行。
- 数え方の方針（結果に強く効くもの）:
  - 秘密情報は**リテラル 1 つ = 1 件**（同じ dict 内の複数の資格情報も別件）。このため `hardcoded-secret` が 69 件（39%）を占める。
  - 共有シンク（DVGA `core/helpers.py:9` の `run_cmd`）と、そこへ入力を渡す呼び出し元（`core/views.py:211/345/352`）は別件。
  - 呼び出し元が今は定数しか渡さないライブラリ関数の注入（vulpy `good/libuser.py:61`）は脆弱として数え、
    同じ関数内の定数データだけを整形する SQL（vulpy `bad/db.py:19`、`bad/db_init.py:20`）は脆弱として数えない。
  - パスワードのハッシュ値リテラル（例 PyGoat `auth_failure_lab/app.py:53-71`）は秘密情報として数えない（弱いハッシュ自体は該当箇所で `weak-password-hash` として数える）。
  - 依存パッケージの既知脆弱性（Trivy の領分）、README の例示資格情報、開発用 docker-compose / 設定ファイルの既定 DB 資格情報は対象外。

### スキャナー出力を見た後の追加
**0 件**。誤検出 6 件をすべてコードで確認したが、見落としていた脆弱性はなかった（§4）。正解データはスキャナー実行前のコミットから変更していない。

## 3. 結果

### 全体
| 指標 | 全体（177 件） | 静的に検出可能のみ（140 件） |
|---|---|---|
| TP / FP / FN | 76 / 6 / 101 | 76 / 6 / 64 |
| 適合率 | **0.927**（76/82） | 0.927 |
| 再現率 | **0.429**（76/177） | **0.543**（76/140） |

- 範囲内の指摘 82 件（Semgrep 71、Gitleaks 11）。
- `hardcoded-secret` を除くと、検出可能のみの再現率は 45/71 = 0.634。

### 対象別
| 対象 | 正解 | うち検出可能 | TP | FP | FN | 適合率 | 再現率 | 再現率（検出可能） |
|---|---|---|---|---|---|---|---|---|
| PyGoat | 124 | 102 | 54 | 4 | 70 | 0.931 | 0.435 | 0.529 |
| DVGA | 22 | 14 | 6 | 0 | 16 | 1.000 | 0.273 | 0.429 |
| vulpy | 24 | 19 | 13 | 2 | 11 | 0.867 | 0.542 | 0.684 |
| DVPWA | 7 | 5 | 3 | 0 | 4 | 1.000 | 0.429 | 0.600 |

### クラス別
| クラス | TP | FP | FN | 適合率 | 再現率 | 検出可能 TP/FN | 再現率（検出可能） |
|---|---|---|---|---|---|---|---|
| hardcoded-secret | 31 | 4 | 38 | 0.886 | 0.449 | 31/38 | 0.449 |
| debug-enabled | 25 | 0 | 3 | 1.000 | 0.893 | 25/3 | 0.893 |
| auth-logic | 0 | 0 | 13 | - | 0.000 | 0/1 | 0.000 |
| idor/authz | 0 | 0 | 9 | - | 0.000 | 0/0 | - |
| weak-password-hash | 3 | 0 | 5 | 1.000 | 0.375 | 3/1 | 0.750 |
| xss | 1 | 0 | 7 | 1.000 | 0.125 | 1/7 | 0.125 |
| sql-injection | 7 | 2 | 0 | 0.778 | 1.000 | 7/0 | 1.000 |
| other | 0 | 0 | 6 | - | 0.000 | 0/2 | 0.000 |
| command-injection | 2 | 0 | 3 | 1.000 | 0.400 | 2/3 | 0.400 |
| insecure-random | 0 | 0 | 5 | - | 0.000 | 0/4 | 0.000 |
| session-forgery | 0 | 0 | 4 | - | 0.000 | 0/0 | - |
| path-traversal | 1 | 0 | 2 | 1.000 | 0.333 | 1/2 | 0.333 |
| code-eval | 1 | 0 | 1 | 1.000 | 0.500 | 1/1 | 0.500 |
| csrf | 0 | 0 | 2 | - | 0.000 | 0/0 | - |
| deserialization | 2 | 0 | 0 | 1.000 | 1.000 | 2/0 | 1.000 |
| ssrf | 1 | 0 | 1 | 1.000 | 0.500 | 1/1 | 0.500 |
| jwt-verification | 1 | 0 | 0 | 1.000 | 1.000 | 1/0 | 1.000 |
| ssti | 0 | 0 | 1 | - | 0.000 | 0/0 | - |
| xxe | 0 | 0 | 1 | - | 0.000 | 0/1 | 0.000 |
| yaml-load | 1 | 0 | 0 | 1.000 | 1.000 | 1/0 | 1.000 |

（`-` は分母 0。指摘も正解もないクラスは数値なしとし、0 や 1 で埋めない。）

## 4. 誤検出（FP 6 件、すべてコードで確認）

| 指摘 | 判定 | 理由 |
|---|---|---|
| PyGoat `dockerized_labs/auth_failure_lab/app.py:53, 59, 65, 71`（Gitleaks generic-api-key ×4） | 誤検出（方針依存） | 利用者のパスワードの SHA-256 値。鍵ではなく検証用ハッシュ。弱いハッシュ方式は同ファイル L213 を正解として計上済み。ハッシュ値も資格情報とみなす方針なら TP になり、適合率は 80/82 |
| vulpy `bad/db.py:19`（sql-string-build） | 誤検出 | 同じ関数内の定数タプルだけを `%` で整形。攻撃者の入力が届かない |
| vulpy `bad/db_init.py:20`（sql-string-build） | 誤検出 | 同上（初期化スクリプトの定数データ） |

## 5. 見逃し（FN）の主なもの

### 静的に検出可能なのに見逃したもの（64 件）
| クラス | 件数 | 代表例と理由 |
|---|---|---|
| hardcoded-secret | 38 | `SECRET_KEY` 系の名前に限定したルールのため、dict 内の資格情報（PyGoat `sde/app.py:9-15`、`sec_misconfig/app.py:12-77`）、利用者 dict のパスワード（`bopla_lab/app.py:48-50`）、ローカル変数の署名鍵（vulpy `good/libapi.py:10`、`sec_misconfig/app.py:98,115`）、`os.environ[...] = "..."` を見逃す。Gitleaks はエントロピーの低い値（プレースホルダー風の文字列）を拾わない |
| xss | 7 | テンプレート（`.html`）を検査していない。Jinja の `\|safe`（vulpy `*/templates/posts.view.html:23`、PyGoat `xss_lab/templates/lab1.html:30`, `lab2.html:24`）、`<script>` 内への埋め込み（`lab3.html:27`）、JS テンプレートリテラルでの HTML 組み立て（DVGA `templates/paste.html:70,138`） |
| insecure-random | 4 | `random` によるトークン・OTP・API キー生成（vulpy `bad/libapi.py:14`、PyGoat `auth_failure_lab/app.py:99` ほか）のルールがない |
| command-injection | 3 | DVGA の呼び出し元 `core/views.py:211,345,352`。共有シンク `core/helpers.py:9` は検出したが、関数をまたいだ追跡（taint）がないため入口は特定できない |
| debug-enabled | 3 | `app.debug = True`（PyGoat `sec_misconfig/app.py:8`）、`app.config["DEBUG"] = True`（`sde/app.py:7`）、aiohttp の `Application(debug=True)`（DVPWA `sqli/app.py:24`） |
| path-traversal | 2 | `open(os.path.join(dir, 入力))`（PyGoat `ssrf_lab/app.py:22`）、`glob`/`unlink` への連結（vulpy `bad/libapi.py:16`）。現ルールは関数引数の `+`/f-string 連結で `open` する形だけ |
| other | 2 | クッキーの `httponly=False`（DVPWA `sqli/middlewares.py:20`）、`X-Frame-Options: ALLOWALL`（PyGoat `security_headers_lab/app.py:53`） |
| code-eval / ssrf / xxe / weak-password-hash / auth-logic | 各 1 | `ImageMath.eval`（`a9_uckv_lab/app.py:94`）、シェル経由の curl による SSRF（DVGA `core/views.py:211`）、`setFeature(feature_external_ges, True)`（`xxe_lab/app.py:58`）、ソルトなし SHA-256（`auth_failure_lab/app.py:213`）、ヘッダー値を `glob` に連結した API キー認証（vulpy `bad/libapi.py:33`） |

### 設計・ロジックの問題（37 件、静的ルールの対象外）
認可漏れ（`idor/authz` 9）、業務ロジック・認証ロジック（`auth-logic` 12）、署名のないセッション（`session-forgery` 4）、
平文パスワード保存（`weak-password-hash` 4）、CSRF（2）、ファイル経由の SSTI（1）、ログ不足・スタックトレース露出・バッチ無制限など（`other` 4）、
予測可能なリセットトークン（1）。いずれも 0 件検出で、これは想定どおり（能動検査 AL-034〜037 や人のレビューの領分）。

### 過去の検証との関係
第 2 回検証は「DVGA 5/5、DVPWA 3/3」と記録したが、これは検証者が選んだ代表的な脆弱性に対する数え方だった。
コード全体を列挙した今回の基準では、DVGA の検出可能な再現率は 0.429、DVPWA は 0.600 である。両者は矛盾しないが、
「取りこぼしなし」は今回の基準では成り立たない。

## 6. 再現率を上げるルール改善案（提案のみ。本タスクではルールを変更していない）

効果の大きい順。括弧内は今回の FN のうち拾えると見込む件数（検出可能分）。実装時は合成フィクスチャで陽性・陰性を追加し、本ベンチマークで再測定すること。

1. **秘密情報ルールの拡張**（最大 38）: 名前が `(?i)(secret|passw(or)?d|api_?key|token|private_?key|credential)` に一致する変数・dict キー・`os.environ[...]` への
   文字列リテラル代入を指摘。空文字・明らかなダミー値の扱いと、パスワードハッシュ値の除外を決めないと FP が増える。
2. **テンプレートの XSS ルール**（7）: `generic` 言語で `*.html` / `*.jinja2` を対象に `|safe`、`{% autoescape false %}`、`<script>` 内の `{{ ... }}` を指摘。
   JS テンプレートリテラル → `append`/`innerHTML` は別ルール（JS 対象。静的 JS は現在採点範囲外）。
3. **debug-enabled の拡張**（3）: `$APP.debug = True`、`$APP.config["DEBUG"] = True`、`aiohttp.web.Application(..., debug=True, ...)`。
4. **insecure-random**（4）: `random.choices/randint/getrandbits` の結果が名前に token/otp/key/code を含む変数や return に入る箇所。
5. **path-traversal の拡張**（2）: `open(os.path.join(..., $X))` で `$X` が request 由来（taint）、`Path.glob` への連結。
6. **小さな追加**（各 1）: `ImageMath.eval`、`setFeature(feature_external_ges, True)` / `resolve_entities=True`、パスワード変数への `hashlib.sha256`（ソルトなし）、
   `set_cookie(..., httponly=False)`、`X-Frame-Options` の `ALLOWALL`。
7. **関数をまたぐ追跡**（3+1）: 呼び出し元の注入入口（DVGA）は Semgrep OSS の関数内 taint では届かない。ラッパー関数の引数をシンク扱いにする
   「ラッパー検出」ルールか、関数間解析が可能な手段の検討が必要（ライセンス・固定版の方針 ADR-007 に照らして ADR が要る）。

適合率への影響: 1. と 4. は FP を増やしやすい。今回の FP 6 件のうち 2 件（定数だけの SQL 整形）は、`%` の右辺がリテラルだけのときを除外すれば減らせる。

## 7. 制限

- **ラベル付けの偏り**: 正解は 1 人（AI エージェント）が作成し、第三者のレビューを受けていない。`detectable` の判定・クラス分け・
  「何を 1 件と数えるか」（特に秘密リテラル 1 つ = 1 件、共有シンクと呼び出し元を別件）は主観を含み、数え方を変えれば再現率は大きく動く。
  例: `hardcoded-secret` を「ファイルごと 1 件」に数えれば検出可能の再現率は上がる。
- **AEGIS の開発者が正解を作った**: ルールの守備範囲を知っている者が正解を作ると、検出しやすい形に寄る恐れがある。
  スキャナー実行前に正解をコミットして固定したが、ルールの知識そのものは排除できない。
- **行の許容幅 3**: 複数行にまたがる呼び出し（SQL を前の行で組み立てて後で実行する等）は許容幅に依存する。幅を変えた感度分析はしていない。
- **対象の偏り**: 4 本とも教材用の意図的に脆弱なアプリで、脆弱性の密度・形が実在のプロダクトと異なる。PyGoat が正解の 70% を占め、全体の数値を支配する。
- **数え漏れ**: 人が読んで見落とした脆弱性は FN にも FP にも現れない。スキャナーが指摘しなかった種類の見落としは今回の手順では見つからない。
- **範囲外**: 静的 JS、依存パッケージの脆弱性（Trivy）、能動検査で見つかる振る舞いは測っていない。
- 数値はすべて本環境での実測（2026-11-30）。異なるルール版・スキャナー版では再測定が必要。

## 関連
- 要件: FR04（静的解析）、FR06（秘密情報検出）、AL-012 / AL-014 / AL-040（ルール）
- 変更: `scripts/benchmark_oss.py`、`config/benchmark/ground-truth.json`、`tests/unit/test_benchmark_metrics.py`、本書
- 既知の制限: §7。ルール改善（§6）は別 Issue として扱う。

## 7. ルール改善後の再測定（同日、正解データは変更なし）

§6 の提案のうち、汎用的な書き方を捉えるものを実装し、同じ正解データ・同じ手順で再測定した。
正解データ（177 件、スキャナー実行前にコミット）は**一切変更していない**。

追加・拡張したルール: 秘密の直書き（名前・設定キー・辞書キー・キーワード引数が secret/password/token/api_key 等の文字列。
ハッシュ値と hash/digest を含む名前は除外）、テンプレートの `|safe`（`form.` は除外）、予測可能な乱数で作る token/otp/key 等、
DEBUG の各書き方（`app.debug = True`、`config["DEBUG"]`、`debug=True` 引数）、XXE（外部実体の有効化）、`ImageMath.eval`、
パスワードの塩なし SHA-2、`httponly=False`。各ルールは合成フィクスチャ（陽性・陰性）で回帰テストを追加。

| | TP | FP | FN | 適合率 | 再現率 | 再現率（検出可能なものだけ） |
|---|---|---|---|---|---|---|
| 改善前（§3） | 76 | 6 | 101 | 0.927 | 0.429 | 0.543 |
| 改善後 | 104 | 19 | 73 | **0.846** | **0.588** | **0.743** |

| 対象 | 適合率 | 再現率 | 再現率（検出可能） |
|---|---|---|---|
| PyGoat | 0.854 | 0.613 | 0.745 |
| DVGA | 0.875 | 0.318 | 0.500 |
| vulpy | 0.762 | 0.667 | 0.842 |
| DVPWA | 1.000 | 0.714 | 1.000 |

残る検出可能な見逃し 36 件: 秘密の直書き 25（値が短い・名前に手掛かりがない等）、コマンド注入 3（DVGA の別ファイルのラッパー経由。
Semgrep OSS は関数・ファイルをまたぐ追跡をしない）、XSS 3（JS テンプレートリテラル内）、パス 2、SSRF 1、その他 1。

増えた誤検出 13 件の内訳（コードを確認）:
- 正解データの付け漏れとみられるもの（正解は変更せず FP のまま計上）: 設定の秘密鍵直書き 1（PyGoat `pygoat/settings.py:179`）、
  `random.getrandbits` による鍵生成 1（vulpy `utils/skey.py:9`）、利用者のメッセージ・取得内容を `|safe` で出力 3（vulpy `messages.html` ×2、PyGoat `ssrf_lab/lab2.html:26`）。
- 本物の誤検出: 演習用データの資格情報らしき値 4（PyGoat `bopla_lab`）、初期データ用のパスワード生成 1（DVGA `setup.py:50`）、
  説明文中の例・CSRF トークン等の `|safe` 3。

**注意（過学習の可能性）**: ルールは同じ正解データの見逃しを見て作った。汎用的な書き方に限定し陰性フィクスチャで誤検出を確かめたが、
この数値はこの 4 本に対して楽観的な可能性がある。別の対象での測定（保留データ）が必要。
→ 保留データ 4 本での測定結果は [benchmark-heldout.md](benchmark-heldout.md)（検出可能のみの再現率 0.565、適合率 0.976）。
