# ADR-019 Opengrep による関数・ファイルをまたぐ taint 追跡（既定無効）

- 状態: 提案（レビュー待ち・実装済み・既定無効）
- 日付: 2026-12-01
- 関連: FR04, NFR08, T04, T22, ADR-007（検査ツールの固定版）, ADR-009（隔離）, ADR-017（ルール集のライセンス）,
  ADR-018（関数間解析の方式・Opengrep は保留）
- 機械可読版: [config/scanners.lock.json](../../config/scanners.lock.json)（`opengrep` 項目）
- 証跡: [docs/evidence/opengrep-adapter.md](../evidence/opengrep-adapter.md)

## 背景
ADR-018 は、Semgrep CE では Pro 機能である関数間・ファイル間の taint 追跡を、LGPL-2.1 のフォーク Opengrep 2.1.0 で
実測で確認したうえで、採用の前に次を決めることとして保留した。本 ADR はそれぞれに答える。

| ADR-018 の未決事項 | 本 ADR の決定（節） |
|---|---|
| バイナリの取得元固定と署名検証 | §1 公式リリースの固定版・sha256・cosign 署名を管理工程で検証し、scratch イメージに入れる |
| Semgrep との併用か置換か | §2 **併用**。Semgrep 固定ルール（関数内）はそのまま。Opengrep は Web 入力からの関数・ファイル間の流れだけを見る |
| Web 入力ソースの定義と保守 | §4 一般的な Web フレームワークの入口から一から書き、Python のデータとして 1 か所で定義して YAML に展開する |
| トレースの `sink_in_call` を報告位置にする正規化 | §3 最上位の `sink_in_call`（入口の関数の中の呼び出し）を報告位置にする。無ければシンク |
| 重複除去（`source-sink`）の扱い | §3 Opengrep は `--interfile-dedup-by=source-sink`、アダプターは同じ（ルール, 位置）を 1 件に畳む。Semgrep の同種・同位置の指摘とは §3.3 で重複除去 |

## 1. 供給網（取得・検証・イメージ）
- 版: **Opengrep 2.1.0**（タグ `v2.1.0` = コミット `68a00d2db5c33efc871c59524053887280f2cd7c`、`git ls-remote` で確認。2026-11-30 時点の最新タグ）。
- 取得元: `https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86`（静的リンクの ELF、161,695,104 バイト）。
  **管理工程で 1 回だけ**取得する（`infra/scanners/opengrep/build.sh`）。検査ごとには取得しない。
- 検証（build.sh が毎回行い、1 つでも失敗すれば中止）:
  1. sha256 `d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974` と照合（台本に固定）。リリースは checksum ファイルを
     公開していない（`SHA256SUMS`・`checksums.txt`・`*.sha256` は 404）。この値は ADR-018 の評価時（2026-11-30）と今回の取得で一致した値で、
     下記の署名検証に通ったバイナリのもの。
  2. **cosign 署名**: リリースに同梱の `opengrep_linux_x86.sig` / `.cert`（Sigstore の keyless 署名）を `cosign verify-blob` で検証する。
     証明書の主体（署名した workflow）を `https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main`、
     発行者を `https://token.actions.githubusercontent.com` の**完全一致**で要求する（上流の install.sh は正規表現 `https://github.com/opengrep/opengrep.+`）。
     cosign は透明性ログ（Rekor）と Sigstore の TUF ルートをオンラインで参照する。
- 検証したこと・していないこと（2026-12-01、この環境）:
  - した: 上記 sha256、cosign v2.4.1 による `verify-blob` が `Verified OK`（Rekor 照会を含む）、証明書の拡張で
    リポジトリ `opengrep/opengrep`・ref `refs/heads/main`・ソースコミット `68a00d2d…`（= タグ v2.1.0）・GitHub ホストのランナー・
    environment `release` を確認（`openssl x509`）。証明書の有効期間は 2026-11-25 14:52:56〜15:02:56 UTC。
  - cosign 自身: `github.com/sigstore/cosign` の v2.4.1 リリースの `cosign-linux-amd64` を、同じリリースの `cosign_checksums.txt` の
    sha256（`8b24b946…249b`）で照合しただけ。**cosign バイナリの署名は検証していない**（同じ GitHub リリースを信頼の根にしている）。
  - していない: ソースからの再ビルドによる一致確認（再現可能ビルドか）、静的バイナリに含まれる第三者ライブラリの一覧（SBOM）と
    各ライセンスの確認、arm64/macOS 版。
- イメージ: `FROM scratch` にバイナリ 1 個（`COPY --chmod=0555`）だけ、`USER 65534:65534`、`ENV HOME=/tmp`。シェル・Python・パッケージ管理は無い。
  `buildx --network none`、`SOURCE_DATE_EPOCH=0` + `rewrite-timestamp`。この環境で 2 回作り、同じダイジェスト
  **`sha256:9a4208a201cb8e9ed1118000a7f0b48c2588593655ede8fbb397049f2e8e51f7`**（`aegis-local/opengrep:2.1.0`）を得た。
  アダプターはこのダイジェストで `--pull never` 実行する。違うダイジェストのイメージしか無ければ実行できず error（→ run は partial）。
- ライセンス（LGPL-2.1。法務確認ではない。`license_status` は `confirmed_metadata_only`）:
  - AEGIS は Opengrep を**別プロセス（コンテナ）として実行**するだけで、リンクも改変もしない。AEGIS のコード（Apache-2.0）に LGPL の義務は及ばない。
  - AEGIS は**バイナリもイメージも再配布しない**。利用者の管理工程が公式リリースから取得して手元で作る（Bandit と同じ形）。
    この形では AEGIS 側に LGPL の配布義務（ライセンス文の同梱・対応するソースの提供）は生じない。
  - 将来イメージを配布する場合は、LGPL-2.1 の全文、著作権表示、対応するソース（タグ v2.1.0）の入手方法を添える必要がある。
    静的バイナリに含まれる第三者ライブラリのライセンスも確認が要る（未確認）。
  - ルールは AEGIS 自作（Apache-2.0）。`opengrep/opengrep-rules`（LGPL-2.1 + Commons Clause）と Semgrep Registry は使わない（ADR-017）。

## 2. 位置づけ
- Semgrep CE（固定ルール、関数内）を**置き換えない**。Opengrep は 2 つ目のエンジンとして、ルール `aegis.interfile.<class>` 9 本
  （command / code-eval / sql / path / ssrf / redirect / template / deserialization / yaml-load）だけを実行する。
- rule_namespace `aegis-interfile`、scanner 名 `opengrep`。分類はすべて「入口の守り」、確度 MEDIUM、重大度はルールの severity
  （ERROR→high、WARNING→medium）。説明は `config/explanations/opengrep-interfile-v1.json`（日本語 9 件、禁止語検査済み）。
- ADR-018 のラッパー推定（既定有効）は残す。両方が同じ呼び出し行を同じ種類で指摘したときは §3.3 で Opengrep 側を落とす。

## 3. 実行と出力の扱い
### 3.1 固定引数と隔離
`scan --config /rules/opengrep-interfile-v1.yml --json --quiet --disable-nosem --enable-interfile --interfile-dedup-by=source-sink
--interfile-depth=3 --x-ignore-semgrepignore-files --max-target-bytes=1000000 --max-memory=1536 --jobs=2 /input`

| 引数 | 理由（実測） |
|---|---|
| `--config`（固定ルールのみ、読み取り専用マウント） | 対象内の `.semgrep.yml` / `.semgrep/` は読まない（`--config` 明示時は自動探索しない。赤チーム試験で確認） |
| `--disable-nosem` | 既定では `# nosemgrep` / `# noopengrep` で指摘が消える（実測: 消えた）。外すと赤チーム試験 4 件が失敗 |
| `--enable-interfile` | ルールの `options.interfile` と組で、ファイル間を追う。外すとファイル間の流れが 0 件（試験 6 件が失敗） |
| `--interfile-dedup-by=source-sink` | 既定（sink）では同じシンクへの別の入口が 1 件にまとめられ、呼び出し元が 1 か所しか分からない |
| `--x-ignore-semgrepignore-files` | 対象の `.semgrepignore` と、**ファイルが無いときの既定の除外（tests/ build/ dist/ vendor/ node_modules/ .venv/）**を使わない。外すと赤チーム試験 2 件が失敗。内部オプション（API 外）だが版を固定しているため使う。版を上げるときは試験で再確認する |
| `--max-memory=1536`（MiB） | コンテナの上限 2 GiB より小さい解析の上限。指定しないと大きな対象（実 CVE の litellm）でコンテナごと OOM で終了した（終了コード 137 → error）。指定すると Opengrep が `Out of memory` を `errors` に出して続行し、partial になる |
| `--metrics` / バージョン確認 | Opengrep には `--metrics` が無い（`unknown option`）。ネットワークは `--network none` で無い |

隔離は他の検査器と同じ: `--pull never --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=256m --cap-drop ALL
--security-opt no-new-privileges --user 65534:65534 --env HOME=/tmp --pids-limit 256 --memory 2g --cpus 2`、
スナップショットと固定ルールは読み取り専用マウント。スナップショットの書き出し（`snapshot.py`）でも `.semgrepignore` 等は除かれる。

### 3.2 報告位置
1 件の流れについて、Opengrep の `start` は**シンク**（例: 別ファイルの `helpers.py` の `os.popen(cmd)`）で、入口側は
`extra.dataflow_trace`（2.1.0 では `[{kind, location, content, children}]` の配列）の `source` と `sink_in_call` にある。

- **指摘の行 = 最上位の `sink_in_call`**（入口の関数の中で、利用者の値を危険な関数へ渡している呼び出し）。無ければシンク
  （関数内で完結する流れ）。
- 理由: (1) シンクの行は Semgrep 固定ルールが関数内で既に指摘している（`os.popen(非リテラル)` 等）。新しい情報は「どの入口から届くか」。
  (2) `source`（`request.args` を読む行）は値の取得で、修正判断の場所ではない。入口の関数の中で危険な関数へ渡す呼び出しが、
  検証を足す・呼び出し先を直す判断をする場所。(3) 2 段以上の中継でも最上位の `sink_in_call` は入口の関数の中にある（試験で確認）。
- 1 つの流れにつき 1 件（シンク側の別指摘は作らない）。シンクとソースの位置は根拠ダイジェスト（sha256）にだけ入れ、要約は固定の英文。
  トレースの `content`・`extra.lines`・`message`・`metavars`（コード片）は読まない。
- 同じ（ルール, パス, 行）に複数の流れ（例: 同じ呼び出しに 4 つの入力）があれば 1 件に畳み、件数を notes に残す。

### 3.3 Semgrep との重複除去
同じパス・同じ行に、同じ種類の Semgrep 固定ルール（対応表 `SEMGREP_EQUIVALENTS`。例: command ↔ `subprocess-shell-true` /
`wrapped-sink.command`）の指摘があれば、Opengrep 側を落とす（`drop_semgrep_duplicates`）。`scan_worker._scan_all` とベンチマークで適用し、
落とした件数は notes に残す（状態は変えない）。再検証（verify-run）では適用しない（元と候補を同じ構成で比べるため）。

### 3.4 検査不能を合格にしない
- error: 実行できない、終了コード 0 以外（イメージ欠落 125 等）、JSON 不正・想定外の形、`version` が 2.1.0 でない、
  パスが `/input/` の外・`..`、行が正の整数でない、トレースが配列でない・64 段超、結果 20,000 件超。
- partial: `errors` がある（例: `interfile search stopped at depth 3` の警告）、`skipped_rules` がある、スナップショット内の `.py`
  のうち `paths.scanned` に無いものがある（実測: 1 MB 超のファイルは黙って飛ばされる）、`.py` があるのに
  `interfile_languages_used` に Python が無い、固定ルール以外の結果がある。
- 構文エラーのあるファイルは、2.1.0 ではエラーにならず部分的に解析される（実測）。この場合は検出できない（§残リスク）。

## 4. ルール設計（`aegis_adapters/opengrep_rules.py` → `rules/opengrep-interfile-v1.yml`）
- Opengrep 2.1.0 は YAML のアンカー・エイリアスを解決しない（実測: `Expected a list for pattern-sources`）。共通の入口定義を 1 か所に
  保つため、ルールは Python のデータとして定義し、生成した YAML を固定する（一致は単体試験で検証）。
- 入口（全ルール共通）: Flask `flask.request.*`、名前が `request` / `req` / `self.request` の要求オブジェクトの `GET/POST/COOKIES/FILES/META/
  body/data/query_params/query/rel_url/match_info/path_params/headers/cookies` と `await request.post()/json()/text()/read()/form()/body()`
  （Django・DRF・aiohttp・Starlette）、`BaseHTTPRequestHandler.do_*` の `self.path/headers/rfile.read()`、
  ルートデコレーター（`@x.route/get/post/put/patch/delete/api_route/websocket`）の関数の引数（Flask の URL 変数、FastAPI の引数）、
  GraphQL リゾルバーの引数（graphene の `resolve_*`/`mutate`/`mutate_and_get_payload` で `info` の後、ariadne の `@x.field`、strawberry の
  `@strawberry.*`）。`self`/`info`/`root` 等の慣用名は除く。
- 無害化: 全ルールで `int()`/`float()`/`bool()`/`len()` と数値・真偽値（`taint_assume_safe_numbers/booleans`）。
  command は `shlex.quote`、path は `os.path.basename`/`secure_filename`/`safe_join`、redirect は `url_for`/`reverse`（自サイト内の URL を
  組み立てる）と `url_has_allowed_host_and_scheme` / `is_safe_url` の分岐の内側。SQL は第 1 引数（SQL 文）だけをシンクにし、パラメーターで渡す値は対象外。
- シンク: シェル（`os.system`/`os.popen`/`subprocess.getoutput`/`shell=True`）、`eval`/`exec`、SQL 実行、`open`/`send_file`、
  `requests`/`httpx`/`urllib`、`redirect`/`HttpResponseRedirect`、`render_template_string`/`jinja2.Template`/`from_string`、pickle 系、
  安全でない `yaml.load`。シェルを通さない `subprocess`（argv の配列）は対象外。
- ベンチマーク対象のコードを見て書いていない。初版からの修正は 3 つの明白な不具合だけ: 合成フィクスチャで見つけた 2 つ
  （Flask の入口が `$REQ` の `metavariable-regex` と同じ組に入っていて効いていなかった点、`int()` を通した値が残った点）と、
  **実 CVE セットの出力を見て見つけた 1 つ**（`redirect(url_for(..., x=利用者の値))` を指摘していた。`url_for`/`reverse` は自サイト内の
  URL を作るため無害化に加えた。合成フィクスチャに陰性例を追加）。最後の 1 つは評価データの出力に由来するため、実 CVE セットの
  Opengrep 分の数値はこの点で独立ではない（証跡に修正前後を併記）。

## 5. 設定と既定値
- `config.toml` の `enable_opengrep = true` で `python-static-v1` の検査と、修正の再検証（verify-run の既定検査器）の両方に加わる
  （Bandit と同じ理由: Opengrep の指摘を対象にした修正を確かめるため）。イメージが無ければ Opengrep は error、run は partial。
- **既定は無効**（`ENABLE_OPENGREP_DEFAULT = False`）。理由（実測、[証跡](../evidence/opengrep-adapter.md)）:
  - 開発・保留・実 CVE の各セットで、**正解（ほとんどがシンクの行に付いている）に対する再現率の改善がほぼ無い**。ADR-018 の
    ラッパー推定が DVGA の入口 3 件を既に取っており、それと同じ行の Opengrep 指摘は重複除去で落ちる。
  - 増えた指摘の多くは「既に Semgrep がシンクで指摘している問題の、入口側の呼び出し」で、正解に無いため採点上 FP になる。
  - 既定で有効にすると、管理工程でイメージを作っていない環境ではすべての run が partial になる。
  - 有効にする価値があるのは、別ファイルの補助関数を経由する入口を一覧したい場合（合成フィクスチャで陽性 18 箇所をすべて指摘し、無害化・定数・入口でない呼び出しの陰性はいずれも指摘しない）。

## 6. 結果（要約。各 1 回の実測。詳細は証跡 §5）
| セット | before（Semgrep+Gitleaks） | after（+Opengrep、重複除去後） |
|---|---|---|
| dev | P 0.853 / R 0.622 / R(検出可能) 0.786、26.6 秒 | P 0.827 / R 0.622 / 0.786（TP ±0、FP +4）、30.7 秒 |
| heldout | P 0.864 / R 0.593 / 0.725、34.7 秒 | P 0.853 / R 0.605 / 0.739（TP +1、FP +1）、30.7 秒 |
| cve | 勧告 11/27（検出可能 0.478）、箇所 14/73、未ラベル 910、530.7 秒 | 勧告 11/27、箇所 14/73、未ラベル 951（+41）、969.6 秒 |
| realcode | 指摘 76、未判定 10 | 指摘 78、未判定 12（+2、判定していない） |

合成フィクスチャ（`fixtures/interfile-cases`、Flask・Django/DRF・aiohttp・FastAPI・graphene・strawberry・ariadne、2 段の中継）では
陽性 18 箇所をすべて入口側で指摘し、無害化・定数・入口でない呼び出しは指摘しない。

## 残リスク・未確認事項
- 入口の定義は名前に依存する（`request` という名前の変数、`info` の後の引数、ルートデコレーター）。独自の HTTP ハンドラーや別名は取りこぼす。
  逆に、同名の別物（`request` という名前の非 Web オブジェクト）は誤検出しうる。Django の URL 変数（`def view(request, pk)`）は入口にしていない。
- 追跡の深さ 3（`--interfile-depth=3`）。深い呼び出しでは警告が出て partial になる（実測: dvpwa）。
- 構文エラーのファイルは黙って部分解析される。`.pyw` は Opengrep の検査対象外（期待ファイルにも数えていない）。
- 1 MB 超の `.py` は検査されない（partial として明示）。
- 署名検証はオンライン（Rekor・TUF）。オフラインの管理工程では sha256 照合しかできず、build.sh は中止する（cosign 必須）。
- cosign 自身の署名、ソースからの再現ビルド、静的バイナリ内の第三者ライセンス、arm64・macOS・Windows は未確認。法務確認は未実施。
- `--x-ignore-semgrepignore-files` は Opengrep の内部オプション。版を上げると消える・意味が変わる可能性がある（赤チーム試験で検出する）。
