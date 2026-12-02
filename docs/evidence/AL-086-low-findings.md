# AL-086 低リスク指摘の修正の記録（AL-082 F4・I2・I4、AL-083 の別件 `check_rel_path`）

- 実施日: 2026-12-02 / ブランチ: `claude/al-086-low-findings`（基点 `72d2379`）
- 要件: FR04 FR10 NFR01 NFR02 / 試験: T10 T19 T20。判断: 2026-12-02 利用者「推奨で進めて」
- 依存の追加: なし。使用した版: Python 3.13.18（uv の lock 固定）、SQLite 3.53.1（Python 同梱）、pytest 9.2.0、
  ruff 0.17.6、mypy 1.20.2
- 合成フィクスチャのみ（試験内の固定値、`tests/backup_support.make_env` の合成のデータディレクトリ）。外部への接続・
  実モデル・docker の実行なし。
- 同時に作業している AL-084（`patching.py` のハンク・行の解析、`applier.py`）・AL-085（Semgrep・スキャナーのアダプター）の
  範囲には触れていない。`patching.py` の変更は `_is_forbidden` の中だけ。

## 変更の一覧
| ファイル | 内容 |
|---|---|
| `apps/api/src/aegis_api/backup.py` | F4: 表の SQL の正規化で落とす空白を SQLite の空白（`" \t\n\v\f\r"`）だけにした（`str.strip()`・`str.split()` をやめた）。制約かどうかの判定も ASCII の空白で区切り、ASCII のキーワードだけを見る。あわせて各表の構造（`pragma_table_xinfo`・`pragma_index_list`/`pragma_index_xinfo`・`pragma_foreign_key_list`）を基準と比べる `schema_structure`・`reference_structure` を追加し、`_check_schema` で文字列の照合に加えて比べる |
| `packages/adapters/src/aegis_adapters/audit_review.py` | `check_rel_path` をパス専用の `_PATH_CTRL`（C0 全部・DEL・C1・Bidi_Control の 12 文字・U+2028/U+2029）で検査する。自由記述用の `_CTRL` は変えていない |
| `packages/core/src/aegis_core/patching.py` | I2: `_is_forbidden` の FORBIDDEN_PREFIXES・FORBIDDEN_SUFFIXES の判定を、小文字にした値で行う（一覧は小文字で登録済み。試験で確認） |
| `apps/api/src/aegis_api/boundary_check.py` | I4: `_SYSTEM_TREES` にコンテナ実行環境の状態（`/var/lib/containerd`・`/var/lib/containers`・`/var/lib/crio`・`/var/lib/cri-o`・`/var/lib/kubelet`・`/var/lib/rancher`・`/var/lib/lxc`・`/var/lib/lxd`・`/var/lib/buildkit`・`/var/lib/nerdctl`）を追加。`work_dir` を渡さない snapshot_root では `/root` とその配下も拒否する（`_NO_WORK_DIR_TREES`、判定は `_system_tree_hit`） |
| `tests/integration/test_backup_schema_unicode_ws.py`（新規, safety） | F4 の正規化・構造の照合・取得と復元の拒否・ASCII の空白の違いの受理 |
| `tests/unit/test_audit_rel_path_controls.py`（新規） | `check_rel_path` の制御文字・双方向制御文字の拒否、普通のパスの受理、自由記述の検査が変わらないこと |
| `tests/unit/test_patching_forbidden_case.py`（新規, safety） | I2 の再現値・全接頭辞・全接尾辞の大文字小文字の変形の拒否、普通の大文字入りパスの受理 |
| `tests/unit/test_app_lab_paths_runtime_state.py`（新規, safety） | I4 の判定（純粋な関数と、実在のディレクトリでの `_validate_app_launch`） |
| `tests/unit/test_trailing_newline_fullmatch.py`（既存・1 か所変更） | 下記「既存の試験の変更」 |
| `docs/issues/AL-086.md` | 受入基準のチェック |

## 既存の試験の変更（1 件。レビューで確認してほしい点）
`tests/unit/test_trailing_newline_fullmatch.py::test_send_alias_of_path_with_trailing_newline_has_no_newline`（AL-083）は、
`check_rel_path` が改行入りのパスを通す「既知の制限」を前提に、`Slice(...).validate()` が `"app/views.py\n"` を受理することを
使って仮名（`SendAliases`）に改行が入らないことを確かめていた。本 Issue はその制限を塞ぐため、修正後は `.validate()` が
`path_invalid` で拒否し、この試験は失敗する（実測）。安全境界を緩める変更ではなく、仕様（AL-086.md「パスでは制御文字を
すべて拒否する」）と既存の試験の前提が矛盾した。

対応: 試験から `.validate()` の呼び出しだけを外し（検証を経ない `Slice` を `SendAliases.for_slice` に渡す）、仮名に改行が
入らないことの確認（多層防御）はそのまま残した。コメントを更新した。拒否そのものは新しい試験
（`test_audit_rel_path_controls.py::test_slice_with_newline_path_is_rejected_by_validate`）で確かめる。試験の主張は
弱めていない（`assert` は変えていない）。固定テスト（検査対象の `tests/` 等）・禁止ファイルは変更していない。

## 修正前後の実測
修正前は基点 `72d2379` のコード、修正後は本ブランチのコード。新しい試験を先に書き、修正前に実行した結果（458 件中 310 件失敗）
を下に分けて示す。

### F4（スキーマ照合の空白）
- AL-082 の最小の再現（`docs/evidence/AL-082-independent-rereview.md` の手順そのまま。`projects` の `display_path` の前に
  U+00A0）: 修正前は `create_backup` が成功する（新しい試験 `test_f4_create_backup_refuses_unicode_space_renamed_column` の
  6 件（U+00A0・U+3000・U+2028 × `display_path`・`created_at`）がすべて「例外が出ない」で失敗）。修正後は
  `create_backup` が `schema_mismatch` で拒否し、出力を作らない（作業用スクリプトで実行して `refused: schema_mismatch`）。
- 鍵を持つ者が改変した DB を直接封入した場合（取得の検査を経ない）: 修正前は `restore_backup` が成功（3 件失敗）、修正後は
  `schema_mismatch` で拒否し、復元先に何も残さない。
- SQLite の字句の規則（実測、SQLite 3.53.1、`CREATE TABLE t (id INT, <文字>a INT)` の列名）: U+0009・U+000A・U+000B・U+000C・
  U+000D・U+0020 は空白（列名 `a`）。U+00A0・U+0085・U+2028・U+3000 は識別子の文字（列名 `"\xa0a"` 等）。U+001C は
  `unrecognized token`。正規化で落とす文字はこの実測の 6 文字にした。
- 構造の照合は文字列の照合とは独立に、名前を変えた列を検出する（`test_structure_detects_renamed_column`、6 件）。
- 名前を変えない ASCII の空白の違い（`\n\t display_path`）は修正前後とも受理（往復の試験）。改変していない DB の往復も受理。
- AL-080 の表の制約の並べ替え（Alembic が順不同で書く）は維持した。構造の照合では、制約の並びで番号が変わる自動索引
  （`sqlite_autoindex_<表>_<n>`）は名前を除いて中身で比べ、外部キーは `id` を除いて並びを揃える。既存の
  `tests/integration/test_backup_schema_exact.py` は変更なしで全件合格。

### `check_rel_path`（AI への入力のパスの制御文字）
- 修正前に受理されていた文字（`test_every_control_or_bidi_char_in_path_is_rejected`、4 つの位置 × 文字）: `\t`・`\n`・`\r`・
  C1（U+0080〜U+009F）・Bidi_Control 12 文字・U+2028・U+2029 の 49 文字 × 4 = 196 件が受理（失敗）。ほかの C0 と DEL は
  修正前から拒否。修正後は 79 文字（C0 32・DEL・C1 32・Bidi_Control 12・U+2028/U+2029）× 4 = 316 件すべて
  `path_invalid`。
- `Slice.validate()`・`read_snapshot_text` も改行入りのパスを `path_invalid` で拒否する（修正前は受理）。
- 普通のパス（空白・日本語・アクセント付き文字・隠しディレクトリを含む 8 件）は修正前後とも受理。自由記述の `_CTRL` は改行・
  タブ・CR を許したまま（エンドポイントのラベルのタブも受理）。

### I2（禁止パスの大文字小文字）
- AL-082 I2 の再現値と各規則の大文字・混在の形 26 件: 修正前はすべて検証を通った（失敗）。修正後は `forbidden_path`。
  全接頭辞 16 件・全接尾辞 9 件の 3 通りの変形（大文字・先頭大文字・反転）も修正後はすべて拒否（修正前は、以前から
  区別しない `security_tests/` を除く接頭辞 15 件と接尾辞 9 件が失敗）。
- **誤拒否の件数（固定フィクスチャ・ベンチマークの対象パスで計測）: 0 件**。作業用スクリプト（スクラッチ領域の
  `measure_i2.py`。リポジトリには入れない）で、修正前の規則（そのまま写した関数）と修正後の `_is_forbidden` を同じパスに
  当て、「修正前は許可・修正後は拒否」になる件数を数えた。正規の形でない（`canonical_patch_path` が拒否する）値は数えない。

  | 集合 | 正規の形のパス | うち大文字を含む | 修正後に禁止 | 新たに拒否 |
  |---|---|---|---|---|
  | `fixtures/` の全ファイル（各階層を根とした相対パス） | 186 | 2 | 2（修正前から禁止） | 0 |
  | `config/benchmark/*.json` の中のパスの形の文字列（ベンチマークの対象・正解ラベル） | 584 | 146 | 3（修正前から禁止） | 0 |
  | `tests/`・`fixtures/` の差分の見出しのパス | 19 | 0 | 7（修正前から禁止） | 0 |
  | このリポジトリの追跡ファイル全部（`git ls-files`） | 674 | 208 | 277（修正前から禁止） | 0 |

  修正後に禁止になる値は修正前から禁止されていたものだけで、修正で許可に変わった値もない（スクリプトで確認）。
  既存の試験は全件合格（大文字小文字で新たに拒否されて失敗した既存の試験はない）。
- 普通の大文字入りのパス（`App/Views.py`・`src/Config.py`・`Testing/helpers.py`・`lib/Keyboard.py` 等 11 件）は修正後も受理。

### I4（ラボの snapshot_root）
- 判定の関数 `_system_tree_hit`: `/var/lib/containerd`・`/var/lib/containers`・`/var/lib/kubelet` 等とその配下 15 件、
  work_dir なしの `/root` とその配下 4 件を拒否。work_dir ありの `/root/.local/share/aegis-loop/work`（root で動かすときの
  既定のデータディレクトリ）は従来どおり拒否しない。`/rootfs/x`・`/var/lib/dockerx`・`/var/lib/aegis/work` 等は拒否しない。
- 実在のディレクトリでの `_validate_app_launch`（work_dir なし）: この環境（root で実行）では `/root` の直下の実在する
  ディレクトリ、および一時ディレクトリから `/root` へのシンボリックリンク経由のパスが、修正前は受理された（試験 2 件が失敗）。
  修正後は `snapshot_root must not be a system directory` で拒否。`/var/lib/containerd` 等はこの環境に実在しないため、
  実在のディレクトリでの確認はしていない（存在しないパスは修正前から `must exist` で拒否される）。

## 試験の結果
- 新しい試験 4 ファイル（458 件）: 修正前 310 件失敗・148 件合格 → 修正後 458 件合格。
- 全体（`scripts/check-python.sh -q -rs`）: 3660 passed, 16 skipped（536 秒）、`safety tests: no skips`、終了コード 0。
  SKIP 16 件はすべて safety でない docker の試験（Bandit・Opengrep のイメージ未構築 15 件、Trivy の DB の取得失敗 1 件）。
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 535 files already formatted /
  `uv run mypy`: Success: no issues found in 120 source files

## 既知の制限
- F4: 照合はスキーマ（`sqlite_master` と各表の構造）に限る。`PRAGMA user_version`・`application_id`・ページサイズ等の
  DB の設定は従来どおり比べない（AL-080 の既知の制限と同じ）。構造の値は実行中の SQLite の解釈に依存するため、基準も同じ
  SQLite で作る（従来どおり、実行時にマイグレーションで作る）。正規化で落とす空白は SQLite 3.53.1 での実測に合わせた
  （U+000B を空白として扱う）。古い SQLite で U+000B の扱いが違っても、構造の照合で列名の違いは検出される。
- `check_rel_path`: 書式文字（Cf）のうち Bidi_Control 以外（ゼロ幅接合子 U+200D 等）・私用領域・未割り当ての文字は
  許したまま（差分のパスの `canonical_patch_path` より緩い）。範囲は Issue の「制御文字」と双方向制御文字・行と段落の区切りに
  留めた。ファイル名にタブ・改行を含む実在のファイルは、AI 監査の切り出しの対象にできなくなる（安全側）。
- I2: 大文字小文字の同一視は `str.lower()`（Unicode の単純な小文字化）。ケルビン記号（U+212A）等が ASCII に写る場合は
  拒否側に倒れる。入れ子の `src/tests/`・`a/b/.git/config` など先頭以外の位置は、AL-082 I2 の指摘のとおり対象外のまま
  （本 Issue の範囲は前方一致・後方一致の大文字小文字）。NFKC の同一視（全角の `ｔｅｓｔｓ/` 等）はしない。
- I4: 能動検査のラボは API・CLI に未配線（ライブラリのみ）のまま。`/root` の拒否は work_dir を渡さない呼び出しだけ
  （渡す呼び出しは snapshot_root が work_dir の配下に限られる）。root 以外の利用者のホームの配下は、従来どおりホーム
  そのものとその祖先だけを拒否する。コンテナ実行環境の一覧は既知の既定の場所だけで、設定で変えた格納先（`data-root` 等）は
  検出しない。`/var/lib/containerd` 等の実在のディレクトリでは実行していない（この環境に無い）。
- 計測（I2）は、ベンチマークの対象リポジトリそのもの（取得していない）ではなく、リポジトリにある対象・正解ラベルの
  パスの文字列で行った。
