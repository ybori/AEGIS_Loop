# Opengrep アダプター（関数・ファイル間 taint 追跡）の記録（2026-12-01）

- 設計: [ADR-019](../adr/ADR-019-opengrep-interfile.md)（提案・レビュー待ち）。前段の候補評価は [ADR-018](../adr/ADR-018-interprocedural-analysis.md) と
  [interprocedural.md](interprocedural.md)。
- 実装: `packages/adapters/src/aegis_adapters/opengrep.py`、`opengrep_rules.py`（ルール定義）→ `rules/opengrep-interfile-v1.yml`（生成・固定）、
  `infra/scanners/opengrep/`（Dockerfile・build.sh）、`config/explanations/opengrep-interfile-v1.json`（説明 9 件）、
  `config/scanners.lock.json`（`opengrep`）、`settings.py`（`enable_opengrep`、既定 false）、`scan_worker.scanners_for_profile` / `_scan_all`
  （重複除去）、`routes/repairs._default_verify_scanners`、`cli.py`、`scripts/benchmark_oss.py`（`--with-opengrep`）、
  合成フィクスチャ `fixtures/interfile-cases/`、記録済み出力 `fixtures/expected/opengrep-2.1.0-interfile-cases.json`。
- **結論: 既定は無効。** 4 つの評価セットで正解に対する再現率はほぼ変わらず（保留データで +1 件）、指摘は増えた（§5）。

ここには**この環境で実測・確認した事実だけ**を書く。

## 1. 環境
linux/amd64、Docker 29.9.3、buildx v0.39.0、containerd snapshotter、ホスト Python 3.13.18、uv。Docker は他の作業と共有しており、
実行時間は 1 回ずつの計測（同時に他のコンテナが動いていた可能性がある）。

## 2. 取得と検証（管理工程）
| 項目 | 値 |
|---|---|
| 版 | Opengrep 2.1.0（`git ls-remote` で `refs/tags/v2.1.0` = `68a00d2db5c33efc871c59524053887280f2cd7c`、2026-11-30 時点で最新のタグ） |
| 資産 | `releases/download/v2.1.0/opengrep_linux_x86`（161,695,104 バイト、静的リンク ELF） |
| sha256 | `d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974`（ADR-018 の取得時と一致） |
| リリースの checksum ファイル | 無い（`SHA256SUMS`・`checksums.txt`・`opengrep_linux_x86.sha256`・`.sigstore.json`・`.intoto.jsonl` はいずれも 404） |
| 署名 | `opengrep_linux_x86.sig`（96 バイト、sha256 `762eb748…acda`）と `.cert`（base64 PEM、sha256 `79521096…1b56`）。上流の install.sh は cosign `verify-blob` で検証する作り |
| 署名検証 | cosign v2.4.1（`cosign-linux-amd64` sha256 `8b24b946dd5809c6bd93de08033bcf6bc0ed7d336b7785787c080f574b89249b`、同じリリースの `cosign_checksums.txt` と一致）で `verify-blob --certificate-identity https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com` → **`Verified OK`**（Rekor・TUF にオンラインで接続） |
| 証明書の内容（openssl） | 発行者 `sigstore-intermediate`、有効期間 2026-11-25 14:52:56〜15:02:56 UTC、SAN は上記 workflow、拡張: リポジトリ `opengrep/opengrep`、イベント `workflow_dispatch`、ref `refs/heads/main`、ソースコミット `68a00d2d…`（= タグ v2.1.0）、`github-hosted` ランナー、environment `release` |
| 検証していないこと | cosign バイナリ自身の署名（checksum だけ）、ソースからの再ビルド一致、静的バイナリ内の第三者ライブラリとライセンス、arm64 版 |

## 3. イメージ
| 項目 | 値 |
|---|---|
| Dockerfile | `FROM scratch`、`COPY --chmod=0555 opengrep /usr/local/bin/opengrep`、`ENV HOME=/tmp`、`USER 65534:65534`、`ENTRYPOINT` はバイナリ |
| ビルド | `infra/scanners/opengrep/build.sh`（取得 → sha256 照合 → cosign 検証 → `buildx --network none`、`SOURCE_DATE_EPOCH=0` + `rewrite-timestamp`） |
| ダイジェスト | `aegis-local/opengrep:2.1.0` = **`sha256:9a4208a201cb8e9ed1118000a7f0b48c2588593655ede8fbb397049f2e8e51f7`**（2 回ビルドして同一） |
| サイズ | 194,802,540 バイト（`docker image inspect`） |
| 隔離条件での動作 | `--pull never --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=256m --cap-drop ALL --security-opt no-new-privileges --user 65534:65534` で `--version` → `2.1.0` |

再現手順:
```
infra/scanners/opengrep/build.sh          # cosign 2.x が必要（COSIGN=/path/to/cosign で指定可）。最後にダイジェストを表示
# config.toml に enable_opengrep = true
uv run pytest tests/unit/test_opengrep_rules.py tests/unit/test_opengrep_wiring.py \
  tests/contract/test_opengrep_adapter.py tests/integration/test_opengrep_docker.py
uv run python -m aegis_adapters.opengrep_rules > packages/adapters/src/aegis_adapters/rules/opengrep-interfile-v1.yml  # ルール変更時
```

## 4. 実測で確かめた挙動
| 確認 | 結果 |
|---|---|
| YAML アンカー（`&web-sources` / `*web-sources`） | 2 本目以降のルールが `InvalidRuleSchemaError: Expected a list for pattern-sources`（終了コード 4）。→ ルールを Python で定義して展開 |
| JSON の形 | `results[].extra.dataflow_trace` は `[{kind, location{path,start,end}, content, children}]`。kind は `source` / `through` / `sink_in_call`（子に `parameter` / `sink`）。ほかに `paths.scanned`、`skipped_rules`、`interfile_languages_used`、`version` |
| `# nosemgrep` / `# noopengrep` | 既定で指摘が消える。`--disable-nosem` では `is_ignored: true` の印付きで出る（アダプターは印を見ない） |
| `.semgrepignore` が無いとき | 既定で `tests/`・`build/`・`dist/`・`vendor/`・`node_modules/`・`.venv/` を除外（`--x-ls-long` で `semgrepignore_patterns_match`）。`--x-ignore-semgrepignore-files` で対象の `.semgrepignore` も既定の除外も使わない。`--semgrepignore-filename=<無い名前>` では既定の除外が残った |
| `.gitignore` | スナップショット（`.git` なし）では使われない |
| 1 MB 超の `.py` | エラーなしで `paths.scanned` から抜ける（→ アダプターは partial） |
| 構文エラーのファイル | エラーにならず、エラー後の関数も解析された（2 例） |
| `.pyw` | 検査されない |
| 深い呼び出し | `interfile search stopped at depth 3` が `errors`（level warn）に出る（dvpwa など） |
| メモリ | 実 CVE の litellm（`.py` 327 本）で、2 GiB のコンテナが終了コード 137（OOM）で終了。`--max-memory=1536` を付けると `Out of memory`（warn）を `errors` に出して続行、終了コード 0 |
| 赤チーム試験の感度 | `--disable-nosem` を外すと docker 試験 4 件、`--x-ignore-semgrepignore-files` を外すと 2 件、`--enable-interfile` を外すと 6 件が失敗 |

## 5. ベンチマーク（`scripts/benchmark_oss.py`、正解は変更なし）
before = Semgrep（ラッパー推定は既定の有効）+ Gitleaks、after = それに Opengrep を加え、Semgrep と同じ行の同種の Opengrep 指摘を落としたもの。
`--workdir` に取得済みの同じ対象で、各 1 回。実行時間はスナップショットの書き出しを含む全対象の合計。

| セット | | TP | FP | FN | 重複 | 適合率 | 再現率 | 再現率（検出可能） | 実行時間 |
|---|---|---|---|---|---|---|---|---|---|
| dev（4 本） | before | 110 | 19 | 67 | 0 | 0.853 | 0.622 | 0.786 | 26.6 秒 |
| | after | 110 | 23 | 67 | 2 | 0.827 | 0.622 | 0.786 | 30.7 秒 |
| heldout（4 本） | before | 51 | 8 | 35 | 2 | 0.864 | 0.593 | 0.725 | 34.7 秒 |
| | after | **52** | 9 | 34 | 3 | 0.853 | 0.605 | 0.739 | 30.7 秒 |

| セット | | 勧告単位の再現率 | 勧告（検出可能 23） | 箇所単位 TP / 正解 | 未ラベルの指摘 | 実行時間 |
|---|---|---|---|---|---|---|
| cve（27 勧告、27 対象） | before | 11/27 = 0.407 | 0.478 | 14/73 | 910 | 530.7 秒 |
| | after | 11/27 = 0.407 | 0.478 | 14/73 | 951（+41） | 969.6 秒 |

| セット | | 指摘数 | 人手判定と一致 | 未判定（untriaged） | 実行時間 |
|---|---|---|---|---|---|
| realcode（4 本） | before | 76 | 66 | 10 | 49.0 秒 |
| | after | 78 | 66 | 12（+2、いずれも Opengrep） | 66.6 秒 |

realcode の before の未判定 10 件は Semgrep の指摘（この版の判定ファイルに無いもの）。Opengrep が加えた 2 件
（`pythondotorg apps/agreements/views/agreements.py:128 aegis.interfile.redirect`、`apps/sponsors/views_admin.py:390 aegis.interfile.sql`）は
**判定していない**（一覧のみ）。

### 5.1 Opengrep の指摘の内訳（重複除去の後）
- dev: 観測 6 件（4 対象）。正解の重複 2 件（pygoat の command・deserialization。Semgrep の正解と同じ正解に当たった）、
  採点上の FP 4 件: `dvga core/views.py:186`（path。GraphQL の mutate 引数 → 別ファイルの `helpers.save_file`）、
  `dvpwa sqli/views.py:57`（sql。`await request.post()` → `Student.create`）、pygoat の `redirect(request.referrer ...)` 2 件。
  最初の 2 件は、正解がシンク側（別ファイル）に付いている問題の入口側の呼び出しで、正解に無いため FP に数えられている。
  DVGA の `core/views.py:211/345/352`（ADR-018 で入口として追加したもの）は Opengrep も見つけたが、ラッパー推定の Semgrep 指摘と
  同じ行・同じ種類なので重複除去で落ちた（dvga の notes: 9 流れ / 5 箇所、4 件を重複として除去）。
- heldout: 観測 3 件。TP 1（`dsvw dsvw.py:29`、path）、重複 1、FP 1（`dsvw dsvw.py:48`、path）。
- cve: 観測 41 件（未ラベル。redirect 30、path 9、sql 1、ssrf 1）。正解に当たったものは 0。
  Opengrep の状態は success 13 / partial 14（`errors` あり。種類は litellm で `Out of memory` と深さ 3 の打ち切り、その他は数だけ確認）。
  Opengrep 自体の実行時間の合計 506.1 秒（全体の増加 439 秒）。
- realcode: 観測 2 件（上記）。Opengrep は aegis・pythondotorg で partial（`errors` あり）。

### 5.2 評価データを見て直したルール（独立性の注記）
cve セットの 1 回目の結果で、`redirect(url_for("x", name=利用者の値))` の形（自サイト内の URL を組み立てる）が redirect として
指摘されていた（例: `octoprint .../api/users.py:25`、`airflow .../www/views.py:1246`）。明白な不具合として `flask.url_for` /
`django.urls.reverse` を redirect の無害化に加え、合成フィクスチャに陰性例（`flask_views.py:64`）を足した。修正前後（cve、Opengrep のみ）:
redirect 65 → 30、path 9 → 9、sql 1 → 1、ssrf 1 → 1（観測 76 → 41）。勧告単位の再現率はどちらも 11/27。
この修正は cve の出力を見て行ったため、cve の Opengrep の指摘数はこの点で独立した値ではない。dev・heldout・realcode の結果は修正前後で同じだった。

（さらに前の版: `--max-memory` を付けていない版は cve の litellm で OOM 終了しベンチマークが中断した。§4。）

## 6. 試験
| 試験 | 種類 | 内容 |
|---|---|---|
| `tests/unit/test_opengrep_rules.py` | safety | 固定ルールと生成器の一致、アンカー不使用、id の固定、全ルールが interfile taint で入口を共有、クラス別の無害化、分類・要約・説明・重複除去表 |
| `tests/contract/test_opengrep_adapter.py` | safety | 記録済み出力 → 入口側の位置（18 箇所）、陰性、2 段の中継、コード片の不保存、固定ルール以外の破棄、`is_ignored` を見ない、パスの逸脱・不正なトレース・版の不一致・件数超過は error、`errors`/`skipped_rules`/未検査ファイル/ファイル間解析なしは partial、固定引数・マウント、隔離、決定性、Semgrep との重複除去、lock・build.sh の固定値 |
| `tests/unit/test_opengrep_wiring.py` | safety | 設定の既定値と型検査、検査・再検証への配線、`scan_worker._scan_all` での重複除去 |
| `tests/integration/test_opengrep_docker.py` | docker（safety なし） | 実イメージでフィクスチャ一致、`# nosemgrep`/`# noopengrep` 無視、対象の `.semgrepignore`/`.semgrep.yml`/`.semgrep/` 無視、既定除外の名前のディレクトリを検査、1 MB 超は partial、読めないディレクトリは success にしない、イメージ欠落は error、実 Semgrep との重複除去 |

`scripts/check-python.sh`（全試験、最終の版）: 1015 passed, 1 skipped（Trivy の DB 取得失敗。safety なし）、`safety tests: no skips`。
`ruff check`・`ruff format --check`・`mypy`（strict）も合格。

## 7. 制限（測定・確認した範囲）
- 正解の多くはシンクの行に付いており、Opengrep の価値（入口側の呼び出しの指摘）はこのベンチマークでは測りにくい。入口側の正解は作っていない。
- 入口の定義は名前に依存する。独自の HTTP ハンドラーや別名は取りこぼし、`request` という名前の非 Web オブジェクトは誤検出しうる。
- 実 CVE の大きな対象の半数で partial（深さ 3 の打ち切り・メモリ上限）。深さ・メモリを上げた測定はしていない。
- 実行時間は cve で約 1.8 倍（530.7 → 969.6 秒）。
- 構文エラーのファイルの部分解析、`.pyw` の非対象、1 MB 上限（partial）。
