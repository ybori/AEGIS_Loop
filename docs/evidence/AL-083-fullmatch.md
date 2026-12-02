# AL-083 `match` と `$` を組み合わせた入力検査の `fullmatch` への置き換えの記録

- 実施日: 2026-12-02 / ブランチ: `claude/al-083-fullmatch`（基点 `4ecf40a`）
- 要件: NFR01, NFR02 / 試験: T02, T03
- 起点: AL-080 の L4・L5 で見つかった、Python の `re` の `$` の扱い（`$` は MULTILINE なしでも末尾の改行の直前に一致する。
  したがって `re.match(r"^…$", v)` と `pattern.match(v)`（`pattern` が `$` で終わる）は `v + "\n"` を通す）。判断: 2026-12-02 利用者「推奨で進めて」
- 依存の追加: なし。使用した版: Python 3.13.18（uv の lock 固定）、pytest 9.2.0、pydantic 2.14.4（pydantic-core 2.50.5）、ruff 0.17.6、mypy 1.20.2
- 合成フィクスチャのみ（試験内の固定値、`config/scanners.lock.json` の写し、`tests/agent_cli_support.py` の偽 CLI）。外部への接続・実モデル・docker の実行なし。

## 変更の一覧
| ファイル | 内容 |
|---|---|
| `apps/api/src/aegis_api/gitsafe.py` | `_SHA` を錨なしにし、`resolve_commit` の 2 か所を `fullmatch` に |
| `packages/core/src/aegis_core/publishing.py` | `_SHA` を錨なしにし、`evaluate_publish` を `fullmatch` に |
| `packages/core/src/aegis_core/redaction.py` | `_HEX_ID`（`[0-9a-f]{40}\|[0-9a-f]{64}`）を `fullmatch` に |
| `packages/core/src/aegis_core/supply_chain.py` | `_DIGEST`・`_SEMVER` を `fullmatch` に |
| `packages/adapters/src/aegis_adapters/audit_review.py` | `_ALIAS_SUFFIX`・`_HEX64`・`_SLICE_ID` を `fullmatch` に |
| `packages/adapters/src/aegis_adapters/model_agent_cli.py` | `_CLI_MODEL`・`_IMAGE_REF` を `fullmatch` に |
| `packages/adapters/src/aegis_adapters/model_remote.py` | `_ENV_NAME`・`_MODEL_NAME` を `fullmatch` に |
| `scripts/ai_audit_bench.py`（追加） | `_PINNED_COMMIT`・`_TARGET_NAME` を `fullmatch` に（リポジトリ全体の検索で発見） |
| `apps/api/src/aegis_api/test_deps.py`（追加） | `_REQUIREMENT` を `fullmatch` に（到達しない。照合前に `strip` 済み。`$` に頼らない形に統一） |
| `scripts/blind_review_shards.py`（追加） | `_LINE` を `fullmatch` に（`re.S` のため結果は同じ。検査器の対象から外すため） |
| `tests/unit/test_trailing_newline_fullmatch.py`（新規, safety） | 箇所ごとの拒否（`\n`・`\r\n`）と、正当な値の受理 |
| `tests/unit/test_regex_anchor_scan.py`（新規, safety） | ソース全体の `ast` 検査（`match`/`search` + `$`）。理由付きの許可リスト。検査器自体の試験 |
| `docs/issues/AL-083.md` | 受入基準のチェック |

いずれも `^…$` から錨を外して `fullmatch` で照合する形にした（`fullmatch` では `^`・`$` は冗長で、残すと検査器の対象と紛らわしいため）。
`\Z` を使った箇所はない（すべて `fullmatch` が使えた）。既存の試験・固定テスト・禁止ファイルは変更していない。
`packages/core/src/aegis_core/patching.py`・`applier.py` は変更していない（下記）。

## 箇所ごとの到達経路・影響・実測
実測は作業用スクリプト（スクラッチ領域の `measure.py`。リポジトリには入れない）で、各箇所に末尾の改行付きの値を渡した結果。
修正前は基点 `4ecf40a` のコード、修正後は本ブランチのコード。`\r\n` は修正前から全箇所で拒否されていた（どの文字クラスも `\r` を含まないため、
`$` の手前の `\r` が一致しない）。新しい試験には `\r\n` も含め、修正前後とも拒否を確かめた。

| # | 箇所 | 値の出どころ | 製品の経路で到達するか | 修正前（`値 + "\n"`） | 修正後 |
|---|---|---|---|---|---|
| 1 | `gitsafe._SHA`（`resolve_commit` の rev） | API の入力（`commit_sha`・`base_sha`・`head_sha`）、DB の記録、スクリプトの引数（`benchmark_oss.py`・`codemap_*.py` の rev）、`"HEAD"` | API からは到達しない（pydantic の `Field(pattern=…)` が先に拒否。下記の実測）。スクリプトの運用者の引数からは到達する | 検査を通り、`git rev-parse --verify --end-of-options "<sha>\n^{commit}"` まで進んだ（git の呼び出し 1 回。実際の git（合成の空コミット 1 件の一時リポジトリ）では `GitError("git rev-parse failed (exit 128)")` で閉じた。シェルは介さず、`--end-of-options` で引数の注入もない） | git を呼ぶ前に `GitError("revision must be HEAD or a 40-hex commit sha")`（呼び出し 0 回） |
| 1' | `gitsafe._SHA`（`rev-parse` の出力） | git の出力（内部） | 到達しない（`strip()` 済み） | — | `fullmatch` |
| 2 | `publishing._SHA` | `base_sha` は DB の repair（作成時に API で検証済み）、`head_sha` は `resolve_commit("HEAD")`（内部） | 製品の経路では到達しない。`evaluate_publish` を直接呼ぶ側（コアの関数）からは到達する | `base_sha = head_sha = sha + "\n"` で `allowed=True, reasons=(OK,)`（公開の判定が不正な SHA で許可） | `allowed=False, reasons=(INVALID_SHA,)` |
| 3 | `redaction._HEX_ID` | `_HI_ENTROPY`（`[A-Za-z0-9+/=_-]{24,}`）が切り出した塊（AI への送信前・記録前のマスク） | 到達しない（切り出しの文字クラスに改行がない） | `_is_masked_blob(hex40 + "\n")`・`(hex64 + "\n")` が `False`（16 進識別子の例外として伏せずに残す側） | `True`（例外に当たらず、エントロピーで判定。伏せる側へ倒れる） |
| 4 | `supply_chain._DIGEST` | 設定（`config/scanners.lock.json`。リリース判定 T22 が読む） | 到達する（JSON に `\n` を書けば） | 検証を通り、`pinned_ref` が `semgrep/semgrep@sha256:<64 桁>\n`（改行入りのイメージ参照） | `ValidationError` |
| 5 | `supply_chain._SEMVER` | 同上 | 到達する | `version = "1.2.3\n"` が「正確な版」として通る | `ValidationError` |
| 6 | `audit_review._SLICE_ID` | 切り出しの JSON（`scripts/ai_audit_bench.py --slices`。コードマップの出力・代替切り出し） | 到達する（評価用スクリプトの入力ファイル） | `slice_from_mapping` が `id = "t/x\n"` を受理（送信時は仮名 `S001` に置き換わるため、モデルには送られない。手元の報告に残る） | `SliceRejected("slice_id_invalid")` |
| 7 | `audit_review._ALIAS_SUFFIX` | 切り出しのパスの拡張子（同上）。`check_rel_path` は `\n` を拒否しない（下記の既知の制限） | 到達する（同上。本文の読み取りには、その名前のファイルがスナップショットに要る） | `_alias_suffix("app/v.py\n") == ".py\n"`、`SendAliases` の仮名が `F001.py\n`（AI への送信本文に改行入りの仮名） | `""`、仮名は `F001` |
| 8 | `audit_review._HEX64` | 承認（`AuditApproval.input_digests`）。通常は `AuditApproval.for_plan` が sha256 の 16 進を入れる（内部） | 承認を手で組み立てる呼び出し側だけ | `AuditRun` が改行付きのダイジェストの承認を受理（どの本文のダイジェストとも一致しないため、切り出しは `input_not_approved` で送られない。下流で閉じる） | `AuditRefused("payload_not_approved")` |
| 9 | `model_agent_cli._CLI_MODEL` | 運用者の設定（`config.toml` の `[model] model`） | 到達する（TOML の `"\n"`） | `model = "sonnet\n"` を受理（`--model` の引数・送信プレビュー・承認ダイジェストに改行入りの値。引数は配列で渡すためシェルの注入はない） | `ModelConfigError`（CLI model alias） |
| 10 | `model_agent_cli._IMAGE_REF` | 運用者の設定（`container_image`） | 到達する | `sha256:<64 桁>\n` を受理（docker の引数に改行入りのイメージ参照。docker 側で拒否される想定、docker では未実測） | `ModelConfigError`（container_image） |
| 11 | `model_remote._MODEL_NAME` | 運用者の設定（`[model] model`） | 到達する | `model = "m-1\n"` を受理（「印字可能な ASCII 1〜100 文字」の検査を、改行入りで通過。要求本文・送信先・承認ダイジェストに入る） | `ModelConfigError`（printable ASCII） |
| 12 | `model_remote._ENV_NAME` | 運用者の設定（`api_key_env`） | 到達する | `api_key_env = "KEY\n"` を受理（環境変数の参照は見つからず鍵なしになる。下流で閉じる） | `ModelConfigError`（environment variable name） |
| 追加 | `ai_audit_bench._TARGET_NAME` | 固定のベンチマーク集合のファイル（`benchmark_oss.load_targets`）。評価専用の境界（AL-063 / G10） | 到達する（集合のファイルに書けば） | `benchmark_target_problem` が `None`（名前 `tgt\n` を許可。名前はスナップショットのディレクトリ名に使う） | `benchmark target name invalid or duplicated: 'tgt\n'` |
| 追加 | `ai_audit_bench._PINNED_COMMIT` | 同上 | 到達する | `None`（「40 桁に固定」の検査を通過。git の取得で失敗する想定） | `tgt: commit is not pinned (40 hex digits)` |
| 追加 | `test_deps._REQUIREMENT` | 対象リポジトリの `security_tests/requirements.txt`（未信頼） | 到達しない（照合の前に `_COMMENT.sub` と `strip()`。`\r\n` も同じ） | — | `fullmatch`（結果は同じ。試験で確認） |
| 追加 | `blind_review_shards._LINE` | 盲検パケットのコード行（`split("\n")` 済み） | 到達しない。`re.S` のため `(.*)$` と `(.*)` の `fullmatch` は同じ結果 | — | `fullmatch`（結果は同じ。試験で確認） |

修正前の値は、新しい試験を修正前のコードで実行したときの結果でも確かめた: `tests/unit/test_trailing_newline_fullmatch.py` は修正前に
36 件中 16 件が失敗（12 か所と追加 2 か所の `\n` の場合すべて。`\r\n` の場合と、正当な値の受理・到達しない 2 か所の確認は合格）、修正後は 36 件すべて合格。

**API の入力の pydantic の検査**: `routes/runs.py`・`routes/repairs.py`・`routes/imports.py` の `Field(pattern=r"^…$")` は Python の `re` ではなく
pydantic-core の Rust の正規表現で照合され、`$` は文字列の末尾だけに一致する。実測（pydantic 2.14.4）: `"0"*40 + "\n"`・`"0"*40 + "\r\n"`・
`source_name = "ok\n"` はいずれも拒否、`"0"*40` は受理。このため変更しない（`regex_engine` の設定はリポジトリにない）。

## リポジトリ全体の検索と機械検査
`apps/`・`packages/`・`scripts/`（試験・`fixtures/` は除く。132 ファイル）を対象に、`re.match`/`re.search`（インラインの式・名前の文字列定数・
`re.compile` の名前）と、`$` を含む `re.compile(…)` の `.match`/`.search`（同じモジュール・`self.X` 等の属性・`from m import X`・
`import m as a; a.X`・その場の `re.compile(…).match`）を `ast` で探す検査器を `tests/unit/test_regex_anchor_scan.py` に置いた（safety、skip しない）。

| 対象 | 検査器の結果 |
|---|---|
| 基点 `4ecf40a`（`git archive` で取り出したもの） | 19 件: 指定の 12 か所（呼び出し 14 件。`gitsafe._SHA` 2 件・`publishing._SHA` 2 件）と、追加の `ai_audit_bench` 2 件・`test_deps._REQUIREMENT`・`blind_review_shards._LINE`、許可リストの `patching._LOOSE_DIFF_GIT` |
| 本ブランチ | 1 件（許可リストの `patching._LOOSE_DIFF_GIT` だけ） |

**許可リスト**（`ALLOWED`。使われなくなった項目も失敗にする）:
- `packages/core/src/aegis_core/patching.py` `_LOOSE_DIFF_GIT.match`（`_diff_git_path`）: 受け付けの判定ではない。正規形でない `diff --git` 行を
  拒否する直前に、拒否の理由を `rename_not_allowed` と `malformed_header` のどちらにするかを分けるだけで、どちらの分岐も `PatchRejected` を送出する。
  行は差分を行ごとに分けた後の値。AL-079 で見直した行の解析器で独立レビュー中のため、変更しない（指示どおり）。誤りは見つからなかった。

**検査器の対象外（`$` を含むが `match`/`search` ではないもの。変更なし）**: `test_runner._RESULT`（`re.MULTILINE` で `findall`。実行器の
標準出力を行ごとに読む解析器で、`$` は行末の意味）、`test_deps._COMMENT`（1 行からコメントを `sub` で消す）、`fullmatch` で使う
`sarif.SOURCE_NAME`・`_RULE_ID_OK`・`_ID_PART`、`publishing._BRANCH_RE`、`codemap/model.py`・`codemap/analyzer.py`・`wrapper_sinks.py` の
`_IDENT`・`_PATH`（`fullmatch` なので `$` は冗長だが害はない。変更しない）。

**検査器そのものの試験**: 固定の合成ソースで、検出すべき 11 通り（同じモジュール・注釈付き代入・f 文字列・文字列定数・クラス属性・
`re.match(compiled)`・その場の `re.compile`・相対 import・モジュールの別名・`from re import match as m`・bytes のパターン）をすべて検出し、
検出してはいけないもの（`fullmatch`・錨なし・`\Z`・MULTILINE の `findall`・`\$`・`[$]`・解決できない受け手・試験ディレクトリ）を検出しないこと。
対象のファイル数が 100 以上で、主要なファイルを含み、試験を含まないこと（検査不能を合格にしない）。

## 試験の結果
- `scripts/check-python.sh -q -rs`: 3202 passed, 16 skipped（460.65 秒）、`safety tests: no skips`、終了コード 0。skip の内訳は
  bandit・opengrep の検査器イメージが未構築（15 件）と trivy の DB の取得失敗（1 件、ネットワーク）で、safety マーカー付きの試験ではない。
  新しい試験は `test_trailing_newline_fullmatch.py` 36 件・`test_regex_anchor_scan.py` 16 件（すべて safety、すべて合格）。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 525 files already formatted / `uv run mypy`: Success: no issues found in 120 source files

## 既知の制限
- **検査器が解決しない受け手**: タプル・辞書に入れた正規表現（例: `redaction._PATTERNS` の `for kind, pat in …: pat.match`）、引数で渡された
  正規表現、`"|".join(…)` 等で組み立てたパターン、`getattr` 等の動的な参照は見ない。`$` を含む正規表現の名前の衝突は、同じモジュールの
  名前・`self.X` 等の属性名を名前だけで突き合わせる（別のクラスの同名の属性は区別しない。誤検出の側に倒れる）。
- **pydantic の `pattern`**: Rust の正規表現なので対象外とした。`regex_engine="python-re"` を設定すると Python の `re` で照合されるため、
  将来その設定を入れる場合は同じ確認が要る（検査器は見ない）。
- **見つけたが直していないもの（範囲外。別 Issue の候補）**:
  - `audit_review.check_rel_path` の `_CTRL`（`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`）は `\t`・`\n`・`\r` を含まないため、`"app/v.py\n"` のような
    パスを受理する（上の #7 の実測の前提）。本修正で仮名に改行は入らなくなったが、パス自体は通る。本文の読み取りにはその名前の
    ファイルが要る。`_CTRL` は自由文（理由・再現テスト）にも使い、そちらは改行を許す必要があるため、パス専用の検査を分けるのが筋。
  - `supply_chain._SEMVER` の `\d` は Unicode の数字（全角の `１.２.３` 等）にも一致する（`re.ASCII` なし）。改行とは別の問題で、本修正では変えていない。
- `\r\n` は修正前から全箇所で拒否されていたため、`\r\n` の試験は修正前後とも合格する（回帰の防止として置いた）。
- #10 の docker の実際の振る舞い（改行入りのイメージ参照の拒否）と、追加の `_PINNED_COMMIT` の git の取得の失敗は実行して確かめていない
  （「想定」と書いた部分）。#1 の git の失敗は合成の一時リポジトリで実測した。
