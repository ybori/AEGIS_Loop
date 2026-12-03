# AL-070 管理 DB の暗号化バックアップと復元の実装記録

- 実施日: 2026-12-02 / 決定: [ADR-025](../adr/ADR-025-encrypted-backup-restore.md)（2026-12-02 利用者「推奨で進めて」により推奨案と Q1〜Q10 の推奨回答を採用）
- 要件: NFR03, NFR11 / 試験: T20（T20-B01〜B16）
- 基準コミット: `426fd31`
- 実装:
  - `apps/api/src/aegis_api/backup.py`（新規: 鍵ファイル、形式 `AEGISBK1`、取得、復元）
  - `apps/api/src/aegis_api/cli.py`（`aegis backup keygen / create / restore`）
  - `apps/api/src/aegis_api/settings.py`（`backup_key_path` 設定、`inside_any`）
  - `apps/api/pyproject.toml` / `uv.lock`（`cryptography==50.0.*`）、`docs/licenses-python.md`（再生成）
  - 試験: `tests/integration/test_backup.py`（T20-B01〜B16）、`tests/unit/test_backup_format.py`（形式・鍵）、
    `tests/backup_support.py`（合成データの作成）

## 使い方
```sh
# 1. 鍵を作る（データディレクトリ・許可ルートの外。0600。既存ファイルは上書きしない）
aegis backup keygen --out ~/aegis-keys/backup.key
#   → 鍵 ID だけを表示（鍵の値は表示しない）。鍵を失うと復元できない旨を表示

# 2. 取得（手動のみ。実行中の run があれば拒否）
aegis backup create --out /media/usb/aegis-2026-12-02.aegisbk --key ~/aegis-keys/backup.key
#   --key を省略すると config.toml の backup_key_path を使う。どちらも無ければ拒否

# 3. 復元（空または未作成のディレクトリへのみ）
aegis backup restore --from /media/usb/aegis-2026-12-02.aegisbk \
  --data-dir ~/.local/share/aegis-loop-restored --key ~/aegis-keys/backup.key
aegis --data-dir ~/.local/share/aegis-loop-restored reset-login   # ログイン秘密の再発行（Q9）
#   config.toml（allowed_roots 等）は含まれない（Q3）。復元先で設定し直す
```

終了コードは成功 0、拒否 1。拒否の理由は `（コード）: 平易な文` で標準エラーに出す（パス・鍵は出さない）。

## 形式 `AEGISBK1`
| 部分 | 内容 |
|---|---|
| ヘッダー（62 バイト、平文） | マジック `AEGISBK1`（8）、形式版 u16 BE（2、現在 1）、鍵 ID（8）、HKDF の salt（32、毎回乱数）、ノンス（12、毎回乱数） |
| 本体 | tar を AES-256-GCM で暗号化（暗号文 + 16 バイトのタグ）。**ヘッダー全体を AAD** にする |
| 鍵 | 鍵ファイル = 256 ビット乱数を 64 桁の小文字 16 進 + 改行で保存（0600）。鍵 ID = HKDF-SHA256(鍵, info=`AEGISBK1 key-id`) の 8 バイト。データ鍵 = HKDF-SHA256(鍵, salt=ヘッダーの salt, info=`AEGISBK1 data-key aes-256-gcm`) |
| tar（USTAR、非圧縮） | `manifest.json`、`aegis.sqlite`、`artifacts/patches/<64桁16進>.diff` のみ。mtime 0・uid/gid 0・所有者名なし・0600 |
| `manifest.json` | `format`、`format_version`、`created_at`（UTC）、`alembic_revision`、`aegis_version`、各ファイルの `path`・`bytes`・`sha256`、`orphan_artifact_files`（件数のみ） |

## 取得の手順（`create_backup`）
1. 鍵ファイルの確認（データディレクトリ・許可ルートの外、通常ファイル（リンク不可）、本人所有、`0o077` が 0、形式）。
2. 出力先の確認（データディレクトリ・許可ルートの外（リンク解決後も）、親ディレクトリが存在、鍵と同じディレクトリでない、既存ファイルなし）。
3. データディレクトリ内に 0700 の作業領域 `.backup-work-*` を作る（成否にかかわらず削除）。
4. ロック用の接続で `BEGIN IMMEDIATE` → `policy_check`/`running`/`normalizing` の run があれば拒否 → 元 DB の
   `integrity_check`・`foreign_key_check` → 別の接続から `sqlite3.Connection.backup` で作業領域へ複製 → ロック解放。
   （同じ接続で複製すると終わらないため。ADR-025「実装での差分」1）
5. 複製を `journal_mode=DELETE` にし、`integrity_check`・`foreign_key_check`、Alembic 版がこの版の head と一致、
   トリガー 3 件がこの版のマイグレーションの定義と一致、を確認。
6. `artifacts` 表の各行が `patches/<sha256>.diff` を指し、ファイルが通常ファイルで sha256・バイト数が一致することを確認
   （不一致・欠落はバックアップ全体を中止）。表に無いファイルは含めず件数だけ記録。
7. 大きさの上限（平文 512 MiB）を確認 → 目録・tar を作り暗号化 → 出力先を `O_CREAT|O_EXCL|O_NOFOLLOW`・0600 で作って書き、fsync。
8. 元 DB の監査に `backup.create` を記録（成功: 出力の sha256・バイト数・形式版・Alembic 版・鍵 ID・差分の件数・孤立ファイル数。
   拒否: 理由コード）。出力先パスは記録しない（Q6）。

含めないもの（許可リスト方式。B10 で確認）: 鍵ファイル、環境変数（AI の API キー等）、AI エージェント CLI の認証ファイル、
Git の資格情報、`work/`、`trivy-db/`、`config.toml`、`-wal`/`-shm`、表に行の無い `artifacts/` 内のファイル。

## 復元の手順（`restore_backup`）
1. 復元先が空のディレクトリか未作成であること（それ以外は拒否。上書き・統合・`--force` なし）。未作成なら 0700 で作る。
2. 鍵ファイルの確認（取得と同じ条件。復元先の外）。バックアップファイルは通常ファイル（リンク不可）で上限以下。
3. ヘッダーのマジック・形式版 → 鍵 ID の一致 → AES-256-GCM の復号（タグ検証）。
4. tar を展開せずに読む: 通常ファイルのみ、名前は許可リストのみ、重複・`..`・絶対パス・リンク・特殊ファイルは拒否。
   目録とファイル一覧・sha256・バイト数が一致すること。
5. 復元先内の 0700 の作業領域に DB を `O_EXCL`・0600 で書き、`trusted_schema=OFF` で開いて整合性・同一スキーマ版
   （新しい版・古い版とも拒否）・トリガー定義を確認。`artifacts` 表と tar 内の差分が過不足なく一致し sha256 が合うこと。
6. 作業領域の DB で全ログインセッションを失効し、監査に `backup.restore`（バックアップの sha256・形式版・Alembic 版・鍵 ID・
   差分の件数・失効数 `revoked_logins`）を追記。再度整合性を確認し、`journal_mode=DELETE` で単体ファイルにする。
7. `artifacts/` と `aegis.sqlite` を本来の位置へ改名し、`work/`（0700）を作る。
8. どこで失敗しても復元先の中身をすべて消す（自分で作った復元先はディレクトリごと消す）。

## 試験結果（T20-B01〜B16、すべて `@pytest.mark.safety`、合成データのみ）
`uv run pytest tests/integration/test_backup.py tests/unit/test_backup_format.py -q` → **55 passed**（統合 24・単体 31）。

| ID | 試験 | 結果 |
|---|---|---|
| T20-B01 | `test_b01_roundtrip_restores_same_content`: 合成のプロジェクト・ポリシー・run・指摘・修正・承認・監査・セッション・差分成果物を取得→新しいディレクトリへ復元。監査・セッション以外の全表の内容ハッシュが一致、監査は元の行 + `backup.restore` 1 行、差分の sha256 一致、`integrity_ok` 真、`load_patch_text`（sha256 と承認時ダイジェストの照合）で差分が読める、復元先 0700・DB 0600、作業領域が残らない | PASS |
| T20-B02 | `test_b02_corrupt_source_is_not_backed_up`: 元 DB の `findings` のルートページを合成的に上書き | PASS（`integrity_failed`、出力なし、作業領域なし） |
| T20-B03 | `test_b03_tampered_or_truncated_backup_is_refused`: マジック・形式版・鍵 ID・salt・ノンス・本体・タグの各 1 ビット反転、末尾 1 バイト切り詰め、ヘッダー途中までの切り詰め、末尾追記、既存の空ディレクトリへの復元 | PASS（すべて拒否、復元先は作られない／空のまま） |
| T20-B04 | `test_b04_missing_wrong_or_unsafe_key_is_refused`: 鍵ファイルなし・別の鍵・0644・シンボリックリンク（取得側の 0644 も） | PASS（`key_missing`/`wrong_key`/`key_permissions`/`key_not_regular`） |
| T20-B05 | `test_b05_newer_or_older_schema_is_refused`: スキーマ版 `9999`・`0005`、目録と DB の版の食い違いを正しい鍵で暗号化 | PASS（`schema_newer`/`schema_older`/拒否） |
| T20-B06 | `test_b06_missing_or_altered_triggers_are_refused`（3 種のトリガー削除・定義変更）、`test_b06_garbage_db_in_archive_is_refused`（SQLite でない内容） | PASS（`trigger_mismatch`/`integrity_failed`） |
| T20-B07 | `test_b07_non_empty_target_is_refused_and_untouched`（`aegis.sqlite`・`aegis.sqlite-wal`・空でない `artifacts/` の 3 通り） | PASS（`target_not_empty`、既存ファイルのハッシュ不変） |
| T20-B08 | `test_b08_artifact_missing_or_altered_at_create_is_refused`、`test_b08_manifest_or_artifact_mismatch_at_restore_is_refused`（目録と中身の不一致、DB が参照する差分の欠落、DB に無い差分、DB の記録と中身の不一致） | PASS |
| T20-B09 | `test_b09_malicious_tar_entries_are_refused`: `../`、絶対パス、途中の `..`、シンボリックリンク、ハードリンク、FIFO、許可外の名前、重複、DB 欠落 | PASS（`bad_archive`、復元先の外に何も書かれない） |
| T20-B10 | `test_b10_secrets_and_excluded_dirs_are_not_in_backup`: `work/`・`trivy-db/`・`config.toml`・`.git-credentials`・CLI 認証ファイル風の `auth.json`・孤立した差分・環境変数 2 件に合成のカナリア | PASS（tar は許可リストの 3 件のみ、カナリアと鍵は平文・暗号文のどちらにも無い、孤立 1 件を件数のみ記録） |
| T20-B11 | `test_b11_key_never_appears_in_output_logs_or_audit`: CLI で keygen・create・restore・失敗（鍵違い・切り詰め・出力先既存）を実行し、標準出力・標準エラー・ログ（DEBUG）・両 DB の監査メタデータを確認 | PASS（鍵の 16 進（大小）・base64（標準・URL 安全・パディング有無）が現れない。鍵 ID は出る。監査に出力先・鍵のパスなし） |
| T20-B12 | `test_b12_backup_refused_while_runs_active`（`policy_check`/`running`/`normalizing`）、`test_b12_queued_run_does_not_block` | PASS（拒否し監査に `denied`、queued は取得可） |
| T20-B13 | `test_b13_output_location_constraints`: データディレクトリ内・その下位・許可ルート内・データディレクトリへのリンク経由・鍵と同じディレクトリ・既存ファイル・親なし、鍵の置き場所（データディレクトリ・許可ルート）、`backup_key_path` の設定、鍵の上書き | PASS |
| T20-B14 | `test_b14_sessions_revoked_audit_immutable_and_restore_recorded`: 復元前のセッションで `/api/v1/me`、監査の UPDATE/DELETE | PASS（401、トリガーで拒否、`backup.restore` 記録、元 DB に `backup.create` 成功） |
| T20-B15 | `test_b15_output_mode_and_fresh_salt_nonce`、`test_b15_size_cap_refuses_backup` | PASS（0600、2 回の暗号文・salt・ノンスが異なる、上限超過は出力なしで拒否） |
| T20-B16 | `test_b16_restore_in_separate_process_then_serve`: 別プロセス（`python -I -m aegis_api.cli backup restore`、最小の環境変数）で別の新しいディレクトリへ復元 → 別プロセスで `reset-login` → `create_app`（マイグレーション版の確認・孤児 run 清掃）を通して起動 → 新しい秘密でログインし、合成のプロジェクトと指摘を API で閲覧 | PASS（旧秘密は 401、queued のまま復元された run は起動時に `run.reap` で清掃）（注 2026-12-03、AL-117 で変更: 孤児清掃は queued の run を倒さなくなった。試験は queued の run が残り `run.reap` が無いことを確かめる形に改めた。この行は AL-070 時点の結果。AL-101 再レビュー R2-N5） |

単体（`tests/unit/test_backup_format.py`、31 件）: 往復とレイアウト（62 バイトのヘッダー + 平文 + 16）、鍵 ID の安定性と repr/str に鍵が出ないこと、
ヘッダー各部・本体・タグのビット反転（8 通り）、別の鍵（鍵 ID を偽装しても復号で拒否）、切り詰め（8 通り）、末尾追記、
2 つのバックアップ間のヘッダー差し替え、上限、鍵ファイルの生成（0600・65 バイト・毎回異なる）、不正な鍵ファイル（6 通り）、
権限（0640/0604/0660）・リンク・ディレクトリ・欠落・禁止ルート内（リンク経由を含む）、`backup_key_path` の設定値の検査。

全体の結果は下記「全体の確認」。

## 大きさの上限と実測（Q4）
上限は平文（tar）**512 MiB**（`backup.MAX_PLAINTEXT_BYTES`）。取得・復元とも超えたら拒否する。一括 API のため平文と暗号文を
同時にメモリに載せる。合成の大きな DB（`audit_events` に約 1 KB の合成行を詰めたもの。scratchpad の測定スクリプト、
各フェーズ別プロセス、`resource.getrusage` の最大 RSS）で 1 回ずつ測った観測値:

| DB の大きさ | 取得 | 復元 |
|---|---|---|
| 232,964,096 バイト（約 222 MiB） | 3.13 秒、最大 RSS 741.2 MiB、出力 232,970,318 バイト | 2.19 秒、最大 RSS 727.4 MiB |
| 524,050,432 バイト（約 500 MiB、上限の直下） | 6.93 秒、最大 RSS 1,573.9 MiB、出力 524,062,798 バイト | 5.10 秒、最大 RSS 1,560.5 MiB |
| 582,156,288 バイト（約 555 MiB） | `too_large` で拒否。出力ファイル・作業領域は残らない | — |

環境: 4 CPU、メモリ 16 GiB、Python 3.13.18、SQLite 3.53.1。最大 RSS は DB の大きさのおよそ 3 倍強で、上限近くでは約 1.6 GiB を使う。
`cryptography` の一括 API 自体の上限（2^31 バイト付近）は実測していない（512 MiB の上限で届かない）。

## 依存（Q1）
`uv add --package aegis-api 'cryptography==50.0.*'`（既存の `==X.Y.*` の固定方針に合わせ、厳密な版とハッシュは uv.lock で固定）。

| パッケージ | 版 | ライセンス（`importlib.metadata`） | 由来 | uv.lock の sha256（例） |
|---|---|---|---|---|
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | 直接依存（aegis-api） | sdist `7b46165b…e00d5`、本環境の wheel `cp311-abi3-manylinux_2_34_x86_64` `9dab55f5…d0c5079` |
| cffi | 2.1.1 | MIT-0 | cryptography の依存（CPython のみ） | sdist `dd31f52e…0712be`、wheel `cp313-manylinux2014_x86_64` `a9310795…70e2` |
| pycparser | 3.12 | BSD-3-Clause | cffi の依存 | sdist `f0338787…cf1db6`、wheel `py3-none-any` `a076f3f4…c85e` |

- cryptography の wheel は OpenSSL **4.0.3** を同梱（wheel 内 `sboms/sbom.json`、実行時 `backend.openssl_version_text()` = `OpenSSL 4.0.3 29 Sep 2026`）。
  AL-055 の調査時（システム Python の 50.0.1、OpenSSL 4.0.2）から版が上がっている。Rust 部品 39 件（`cryptography-rust.cyclonedx.json`）。
  Python 標準の `ssl` は引き続き OpenSSL 3.5.9（別物）。
- 3 件ともプロジェクト（Apache-2.0）と両立する。`docs/licenses-python.md` を再生成: 31 → 34 パッケージ、**UNKNOWN 0**。
- 更新追随: 同梱 OpenSSL の脆弱性修正は cryptography の版更新で取り込む（`==50.0.*` の範囲内なら `uv lock --upgrade-package cryptography`）。

## 全体の確認
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 452 files already formatted /
  `uv run mypy`（strict）: no issues found in 117 source files。
- `scripts/check-python.sh -q -rs`: **2038 passed, 16 skipped**（282 秒）、`safety tests: no skips`。SKIP の内訳は既知のもののみ:
  Bandit イメージ未作成 7、Opengrep イメージ未作成 8、Trivy DB の取得失敗 1。警告 3 件は既存（`TestOutcome` の収集警告）。

## 既知制限
- **一括暗号化のため平文 512 MiB が上限**。上限近くで約 1.6 GiB のメモリを使う。超える場合はチャンク化した形式が必要（将来の ADR）。
- 共通鍵方式のため、鍵を持つ者は正当に見えるバックアップを作れる（TH14 の範囲）。`integrity_check` は構造の整合性のみで、
  内容の真正性（承認記録が本物か）は保証しない。
- `config.toml` は含めない（Q3）。復元後に `allowed_roots` 等の設定と `aegis reset-login` が必要。
- 鍵の別保管・バックアップの世代管理・置き場所の物理的な安全・定期実行（OS のスケジューラーから呼ぶ場合は鍵ファイルが
  常時読める状態になる）は運用者の責任で、アプリは確認できない。鍵を失うと復元できない（回復手段なし）。
- 異常終了した run（`running` のまま残ったもの）があると取得は拒否される。`aegis serve` の起動時清掃の後に再実行する。
  （注 2026-12-03、AL-117 以降: 清掃は serve・ワーカーの起動時とワーカーの巡回で行い、生存の印が 120 秒より古い・無い run だけを倒す。
  印が切れる前に再起動した場合は、120 秒待ってから再起動するか、ワーカーの巡回の後に再実行する）
- 復元は同一スキーマ版（現行 `0006`）のみ。古い版のバックアップはその版の AEGIS Loop で復元してから更新する（Q8）。
- 復元先と作業領域は同じファイルシステム上（改名で移す）。取得時の平文の一時ファイルはデータディレクトリ内に置く
  （ADR-025 §2。メモリだけで完結させる案は AL-055 の実測で不可）。
- 取得の監査は元 DB に書く。元 DB が壊れていて書けない場合も拒否の結果は変わらない（監査は残らない）。
- 実行時間・メモリは上表の 1 回ずつの観測値で、性能の保証値ではない。

## 安全境界
新しい外部通信・AI 送信・自動実行は追加していない。バックアップ・復元は AI 機能と一切つながず、鍵・鍵のパス・バックアップの内容は
AI に送らない。serve・worker・API からは起動しない（手動の CLI のみ）。既存の T20（`tests/integration/test_retention.py`）は変更していない。
