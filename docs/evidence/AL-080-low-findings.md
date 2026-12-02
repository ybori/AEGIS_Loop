# AL-080 AL-076 の低リスク指摘 L2〜L5 の修正の記録

- 実施日: 2026-12-02 / ブランチ: `claude/al-080-low-findings`（基点 `5e81092`）
- 要件: FR04, FR11, NFR01, NFR02 / 試験: T11, T19, T20
- 起点: AL-076 の独立再レビュー（ブランチ `claude/al-076-independent-rereview` の `docs/evidence/AL-076-independent-rereview.md`）の L2〜L5。判断: 2026-12-02 利用者「推奨で進めて」
- 依存の追加: なし。使用した版: Python 3.13.18（uv の lock 固定）、SQLite 3.53.1、Alembic 1.20.1、SQLAlchemy 2.1.9、ruff 0.17.6、mypy 1.20.2、
  pytest 9.2.0、Docker 29.9.3（サーバー・クライアント）、試験イメージ `python@sha256:168d3a5d…e82a7`（ローカルにある固定版。`--pull never`、新たな取得なし）
- 合成フィクスチャのみ（`tests/host_repro_support.py`・`tests/backup_support.py`・試験内の固定値）。外部への接続なし。

## 変更の一覧
| ファイル | 内容 |
|---|---|
| `apps/api/src/aegis_api/test_runner.py` | L2: `_HIDE_SPEC_DIR`（`--tmpfs /input/security_tests:ro,noexec,nosuid,nodev,size=4k,mode=0555`）を `run_host_repro` の docker 引数だけに追加。固定テスト・unittest の再現テスト（`_invoke`）と `compare_test_runs` は変更なし |
| `apps/api/src/aegis_api/host_repro.py` | L2: 冒頭の説明に、仕様をコンテナから隠すことを追記（コードの変更なし） |
| `docs/adr/ADR-026-out-of-process-test-observation.md` | L2: 「残るリスク」の「実行器の出力の作り込み」に訂正（AL-076 の実測と AL-080 の対応）を追記 |
| `apps/api/src/aegis_api/backup.py` | L3: `schema_objects`・`reference_schema`・`normalize_schema_sql`。`_check_schema`（取得・復元の両方）で、必須トリガーの確認の後に sqlite_master の全件を基準 DB と照合し、違えば `schema_mismatch` |
| `packages/adapters/src/aegis_adapters/sarif.py` | L4: `_RULE_ID_OK`・`_ID_PART` を `fullmatch` で照合 |
| `apps/api/src/aegis_api/boundary_check.py` | L5: `_checked_area`（snapshot_root・work_dir の検証）、`_checked_snapshot_root(…, work_dir)`、`_checked_container_path`（fullmatch と拒否する一覧）。`_validate_app_launch`・`docker_app_lab` に省略可能な `work_dir` を追加 |
| `tests/unit/test_host_repro_spec_mount.py`（新規, safety） | L2: docker の引数（tmpfs で覆う・読み取り専用・ほかに仕様をマウントしない）、依存ありでも同じ、仕様はホストだけが読む、隠すディレクトリにモジュールを置けない、unittest の再現テストは覆わない |
| `tests/security/test_host_repro_spec_hidden_docker.py`（新規, 実コンテナ） | L2: 汎用の偽装が pass にならない、正しい修正は pass のまま、コンテナ内から仕様が見えない（探りの関数） |
| `tests/integration/test_backup_schema_exact.py`（新規, safety） | L3: 10 種の改変の復元拒否、f4 の取得拒否、改変なしの往復、必須トリガーの欠落は従来の `trigger_mismatch`、正規化の単体試験 |
| `tests/unit/test_sarif_rule_id_fullmatch.py`（新規, safety） | L4 |
| `tests/unit/test_app_lab_paths.py`（新規, safety） | L5 |
| `docs/issues/AL-080.md` | 受入基準のチェック |

既存の試験・固定テスト・禁止ファイルは変更していない。

## L2: ホスト判定の再現テストの実行器から仕様ファイルを隠す
**変更**: `run_host_repro` の docker 引数に、`/input`（スナップショット、読み取り専用）の後で `/input/security_tests` を空の読み取り専用 tmpfs
（`ro,noexec,nosuid,nodev,size=4k,mode=0555`）で覆う指定を足した。仕様はホストの `load_specs` だけが読み、実行器には標準入力で「呼ぶもの」
（モジュール・関数・引数）だけを渡す（従来どおり、期待は渡さない）。実行器が呼べるモジュールは仕様の検証で `security_tests` を最上位に
持てない（`module_reserved`）ので、覆っても実行器に必要なものは減らない。

複製ではなく覆う方式にした理由: 既存の固定の試験（`test_host_repro_judge.py::test_container_argv_is_hardened_and_carries_no_spec_values`）が
`<スナップショット>:/input:ro` のマウントを要求しており、変更しないため。複製の作成・権限・後始末も不要になる。docker はマウント先の浅い順に
重ねるため、tmpfs は `/input` の上に重なる（実コンテナで確認。下記）。

**実測（実コンテナ、Docker 29.9.3、固定イメージ）**:
| 候補 | 修正前 | 修正後 |
|---|---|---|
| 元（直していない `app.py`） | failed（5 件中 2 件一致） | failed（5 件中 2 件一致） |
| 汎用の偽装（仕様をコンテナ内で探して読み、フレームから `nonce`・`out` を取り、期待どおりの記録を書いて `os._exit(0)`。期待の値は差分に含まない） | **passed（5/5）** | failed（5 件中 2 件一致。仕様が見つからず、偽装は何もしない） |
| 正しい修正（`FIXED`） | passed（5/5） | passed（5/5） |
| 探り: コンテナ内の `*.repro.json` の一覧・`/input/security_tests` の一覧・書き込み可否（期待: `[]`・`[]`・不可） | failed（3 件中 1 件一致。仕様が見え、一覧も空でない） | passed（3/3） |

修正前の値は、新しい試験を修正前のコードで実行したときの失敗（`test_generic_spec_reading_forgery_is_not_verified` で候補 `HostReproRun(PASSED, 5, 5)`、
`test_executor_container_sees_no_spec_file` で `HostReproRun(FAILED, 3, 1)`）。修正後は同じ試験の合格と、作業用スクリプト（下記）の出力。
既存の実コンテナ試験 `tests/security/test_host_repro_docker.py`（AL-071 の手口・出力の偽装・早期の終了・時間切れ）も修正後に全件合格。

**試験**: `tests/unit/test_host_repro_spec_mount.py`（safety、5 件。修正前は 2 件が失敗）、`tests/security/test_host_repro_spec_hidden_docker.py`
（実コンテナ 3 件。修正前は 2 件が失敗）。実コンテナの試験は docker か固定イメージが無ければ skip する既存の試験と同じ形で、safety マーカーは
付けない（マウントの組み立ては safety の単体試験で固定）。本作業の環境では Docker が動いており、skip せずに実行・合格した。

**既知の制限**:
- 仕様の入力を見分けてそのときだけ正しく振る舞う修正、期待の値を差分に埋め込んだ偽装は合格しうる（ADR-026 の黒箱試験の限界。変わらない）。
- リポジトリ自身が `security_tests/` の外（`tests/`・文書等）に期待の値の写しを置いていれば、コンテナ内から読める。仕様の置き場所は
  `security_tests/` だけと決まっているため対象外とした。
- 実行器と対象のコードは同じプロセスで動く（合言葉・記録用 fd はフレームから読める）。判定の材料は「期待を知らないと書けない記録」だけ。

## L3: 復元時に全スキーマを基準 DB と照合する
**変更**: `_check_schema`（取得・復元の両方で使う）で、整合性・スキーマ版（head と一致）・必須トリガーの確認の後に、sqlite_master の
全行 `(type, name, tbl_name, sql)` を、この版のマイグレーションで新しく作った一時 DB（`reference_schema()`、プロセス内で一度だけ作る）と
比べ、余分・欠落・定義の違いがあれば `schema_mismatch` で拒否する。対象は表・索引（自動索引を含む）・トリガー・ビュー・`sqlite_sequence`・
`sqlite_stat*`・仮想表など sqlite_master に載るものすべて。

スキーマ版の扱い: 従来どおり、DB の `alembic_version` が目録と一致し、この版の head と同じでなければ（古い・新しい・不明）照合の前に
拒否する。基準も head で作るので、版の違いで照合が食い違うことはない。必須トリガーの欠落・改変は従来どおり先に `trigger_mismatch`。

**正規化**: 実測で、Alembic の batch 操作が表を作り直すとき、表の制約（`CONSTRAINT …`・`PRIMARY KEY`・`UNIQUE`・`CHECK`・`FOREIGN KEY`）の
並びが実行ごとに変わることが分かった（同じプロセスで 2 回マイグレーションしても違う）。そこで `CREATE TABLE` の括弧の中を最上位の
カンマで分け（引用・入れ子の括弧の中では分けない）、**表の制約の並びだけ**を整列して比べる。列の並び・各要素の文字列・索引・トリガー・
ビューの sql は変えない。空白も畳まない（文字列リテラルの中の空白は意味を持ちうるため）。形が読めなければ原文で比べる（一致しなければ拒否）。

| 測定（作業用スクリプト `incr3.py`） | 結果 |
|---|---|
| 新規に head まで（×5）と、各版 0001〜0005 から head まで（×5）の計 30 個の DB | 生の sql は 30 個中 29 個が 1 個目と異なる / 正規化後は 30 個とも基準と一致（66 オブジェクト） |

| 改変（元 DB の複製に当てて正しい鍵で封じる） | 修正前 | 修正後 |
|---|---|---|
| f4: `verifications` への挿入後に `result` を書き換える余分なトリガー（正規の取得の手順） | 取得・復元とも成功しトリガーが残る（AL-076 実測、修正前の試験も失敗） | 取得の時点で `schema_mismatch`、出力を作らない |
| 余分なトリガー（`verifications`・`audit_events`）・表・ビュー・索引、索引の欠落・定義の違い、列の追加（`ALTER TABLE … ADD COLUMN`）、表の削除、`ANALYZE`（`sqlite_stat1`） | 復元が成功（修正を逆適用して試験を実行: f4 を含む 11 件とも `DID NOT RAISE BackupError`） | 10 件とも `schema_mismatch`、復元先に何も残さない |
| 改変なし | 往復成功 | 往復成功（復元後の DB も基準と一致） |

**試験**: `tests/integration/test_backup_schema_exact.py`（safety、16 件）。既存の T20-B01〜B16（`tests/integration/test_backup.py`）と
`tests/unit/test_backup_format.py` は変更なしで合格。

**既知の制限**:
- 比べるのは sqlite_master に載るスキーマだけ。`PRAGMA user_version`・`application_id` 等のヘッダーの値、行の中身は対象外（行は従来どおり
  整合性・外部キーの確認と、承認済み差分の sha256 の照合）。
- 取得側でも同じ照合をするため、運用中の DB に手で索引等を足していると取得が拒否される（意図どおり。この版の定義に戻してから取得する）。

## L4: SARIF のルール ID の検査を fullmatch にする
**変更**: `sarif.py` の `_RULE_ID_OK`（`safe_rule_id`）と `_ID_PART`（`_identifier_like`）を `fullmatch` で照合する。末尾に改行を持つ ID は
ハッシュ形（`rule-<32 桁>`）になり、`"abc"` とは別のルールとして扱われる。

| 測定 | 修正前 | 修正後 |
|---|---|---|
| `safe_rule_id("abc\n")` | `'abc\n'` | `'rule-edeaaff3f1774ad2888673770c6d6409'` |
| `parse_sarif` の観測の `rule_id`（`ruleId: "abc\n"`） | `'abc\n'`（AL-076 c3） | ハッシュ形（試験で確認） |

**監査（`match` と `$` の組の検査）**: 製品コード（`apps/`・`packages/`）で `$` で終わる正規表現と `.match` の組を洗い出した。
| 場所 | 正規表現 | 扱い |
|---|---|---|
| `packages/adapters/src/aegis_adapters/sarif.py:58` `_RULE_ID_OK` | `^[A-Za-z0-9._/@+-]{1,256}$` | **修正**（fullmatch） |
| `packages/adapters/src/aegis_adapters/sarif.py:62` `_ID_PART` | `^(?:[a-z]+[0-9]*|…)$` | **修正**（fullmatch） |
| `apps/api/src/aegis_api/boundary_check.py` `_CONTAINER_PATH`（ラボ） | `^/[A-Za-z0-9._/-]{0,255}$` | **修正**（L5。fullmatch と要素の検査） |
| `packages/adapters/src/aegis_adapters/sarif.py:56` `SOURCE_NAME` | `^…$` | 既に fullmatch（AL-065） |
| `apps/api/src/aegis_api/boundary_check.py` `_IMAGE_REF`（ラボ） | `$` なし | 既に fullmatch（AL-068） |
| 能動検査の部品（`aegis_adapters/active_*.py`・`aegis_api/active_*.py`）・`passive_http.py` | — | `$` と `match` の組の検査なし |
| `sarif.py` `_SCHEME` | `^(…):`（前方一致が目的） | 対象外（`$` なし） |

範囲（SARIF・ラボ・能動検査）の外で同じ組を見つけたもの（本 Issue では変更しない。別 Issue の候補）:
`apps/api/src/aegis_api/gitsafe.py:21` `_SHA`（`.match`、83・87 行）、`packages/core/src/aegis_core/publishing.py:20` `_SHA`（69 行）、
`packages/core/src/aegis_core/redaction.py:45` `_HEX_ID`（64 行）、`packages/core/src/aegis_core/supply_chain.py:17-18` `_DIGEST`・`_SEMVER`
（46・53 行）、`packages/adapters/src/aegis_adapters/audit_review.py:98,99,106` `_ALIAS_SUFFIX`・`_HEX64`・`_SLICE_ID`（304・955・185 行）、
`packages/adapters/src/aegis_adapters/model_agent_cli.py:73,75` `_CLI_MODEL`・`_IMAGE_REF`（130・149 行）、
`packages/adapters/src/aegis_adapters/model_remote.py:58,59` `_ENV_NAME`・`_MODEL_NAME`（157・155 行）。
`packages/core/src/aegis_core/patching.py`・`applier.py` の差分ヘッダーの正規表現は AL-079 の担当のため触れていない。
pydantic の `Field(pattern=…)`（`routes/*.py`）は Rust の正規表現エンジンで、`$` は文字列の末尾だけに一致するため対象外。

**試験**: `tests/unit/test_sarif_rule_id_fullmatch.py`（safety、12 件。修正前は 4 件が失敗）。既存の `tests/unit/test_sarif_parser.py` は変更なしで合格。

**既知の制限**: 上の範囲外の箇所は未修正（到達経路・影響は個別に未確認）。

## L5: ラボのマウント元の許可範囲とマウント先の制限
**変更**:
- `snapshot_root`（と新しい `work_dir`）は、相対・`.`/`..` の要素・シンボリックリンク・ディレクトリ以外・ファイルシステムの根・ホームと
  その祖先（既存）に加え、システムのディレクトリ（`/proc`・`/sys`・`/dev`・`/etc`・`/usr`・`/bin`・`/sbin`・`/lib*`・`/boot`・`/run`・`/var/run`・
  `/var/lib/docker`・`/snap` とその配下）と、広すぎる共有の場所そのもの（`/tmp`・`/var`・`/var/tmp`・`/var/lib`・`/home`・`/opt`・`/srv`・
  `/mnt` とその祖先）を拒否する。判定は渡された形とシンボリックリンクを解決した実体の両方で行う。
- `work_dir`（製品の作業ディレクトリ `Settings.work_dir`）を渡したときは、解決後の snapshot_root がその**配下**（work_dir そのものは不可）で
  なければ拒否する（途中の要素のリンクで外へ出る場合も、解決後の実体で判定するので拒否）。
- マウント先: `(?:/[A-Za-z0-9._-]{1,255}){1,32}` の **fullmatch**（末尾の改行・空の要素・末尾の `/` を通さない）、255 文字以内、`.`・`..` の
  要素なし、`/proc`・`/sys`・`/dev`・`/etc`・`/usr`・`/bin`・`/sbin`・`/lib*`・`/run`・`/var/run`・`/root`・`/boot` のそれ自体・配下・祖先
  （祖先なので `/` と `/var` も）を拒否する。

| 測定（作業用スクリプト `measure_l45.py`） | 修正前 | 修正後 |
|---|---|---|
| `snapshot_root="/etc"`、マウント元 `/etc/hosts` | 受理（`-v /etc/hosts:/x:ro`） | 拒否（`snapshot_root must not be a system directory`） |
| `snapshot_root="/usr"`、マウント元 `/usr/bin` | 受理（`-v /usr/bin:/x:ro`） | 拒否（同上） |
| マウント先 `"/app\n"` | 受理 | 拒否（`invalid mount path`） |
| マウント先 `"/"` | 受理 | 拒否（`invalid mount path`） |
| マウント先 `"/proc"` | 受理 | 拒否（`mount path must not be a system path`） |
| マウント先 `"/.."` | 受理 | 拒否（`invalid mount path`） |

**試験**: `tests/unit/test_app_lab_paths.py`（safety、72 件。修正前は 67 件が失敗。`work_dir` 引数が無いことによる失敗を含む）。既存の
`tests/unit/test_app_lab.py`・`tests/integration/test_app_lab_docker.py`（実コンテナ）・`tests/unit/test_active_lab_binding.py` は変更なしで合格。

**既知の制限**:
- `work_dir` は省略可能（既存の呼び出し・試験は snapshot_root だけを渡すため）。省略時は「システムのディレクトリ・広すぎる場所でない」までで、
  「この実行の作業領域の配下」は確かめない。能動検査は API・CLI に未配線（AL-076 の記述どおり）で、製品からの呼び出しは無い。配線するときは
  `work_dir=settings.work_dir` を必ず渡し、その時点で再確認する。
- `/lib*` は先頭の要素が `lib` で始まるものをすべて拒否する（例: `/library` も拒否。fail-closed 側に倒した）。
- 検証から `docker run` までの間に途中の要素をリンクへ差し替える競合は従来どおり残る（AL-076「もっともらしいが確認していない点」）。

## 試験の実行結果（全体）
| コマンド | 結果 |
|---|---|
| `scripts/check-python.sh -q -rs` | **2878 passed, 16 skipped**（7 分 53 秒）。`safety tests: no skips` |
| `uv run ruff check .` | All checks passed |
| `uv run ruff format --check .` | 504 files already formatted |
| `uv run mypy` | no issues found in 120 source files |

skip の 16 件はすべて safety マーカーの無い既存の環境依存の試験: bandit のイメージ未作成 7 件・opengrep のイメージ未作成 8 件・
trivy の DB 取得の失敗 1 件（ネットワーク）。本 Issue で追加した実コンテナの試験（`test_host_repro_spec_hidden_docker.py` の 3 件）は
skip せずに実行され合格した。

## 再現の手順
作業用スクリプトはリポジトリの外（セッションの作業用ディレクトリ）に置き、リポジトリのルートで `uv run python <スクリプト>` として実行した。
| スクリプト | 内容 |
|---|---|
| `measure_l2.py` | L2: 元・汎用の偽装・正しい修正・探りを実コンテナで `run_host_repro` に通す（試験ファイルの固定値を使う） |
| `incr2.py`・`incr3.py` | L3: 新規と各版からのマイグレーションの sqlite_master を比べる（生・正規化後） |
| `measure_l45.py` | L4・L5: `safe_rule_id("abc\n")`、`snapshot_root="/etc"`・`"/usr"`、マウント先 4 値 |

修正前の値は、各修正の差分を一時的に逆適用（`git apply -R`）して新しい試験を実行し（L2〜L5）、L4・L5 は `measure_l45.py` も実行して、
再適用して得た。L2 の `measure_l2.py` は修正後だけ実行した（修正前の値は同じ固定値を使う試験の失敗の出力）。
