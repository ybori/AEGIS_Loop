# AL-055 暗号化バックアップと復元の方式調査の記録

- 実施日: 2026-12-01 / 成果: [ADR-025（提案）](../adr/ADR-025-encrypted-backup-restore.md)
- 要件: NFR03, NFR11 / テスト: T20（拡張案のみ）
- 本 Issue は ADR 案と受入テスト案まで。**コード・依存（pyproject.toml / uv.lock）は変更していない。**

## 調べたこと
- 02-design §10「DB バックアップは停止時に整合性を確認し暗号化された場所へ保存。復元テストはリリース前に実施」、
  AL-027（`retention.integrity_ok`）、P0 レビューの手引き §3、release-checklist の未達項目。
- 現在のデータディレクトリ構成と保護: `aegis init` の 0700/0600、`cli.main` の `umask(0o077)`、ログイン秘密は scrypt ハッシュのみ、
  AI の API キーは環境変数名のみ、`artifacts/patches/<sha256>.diff` が承認済み修正の再検証に必須（`load_patch_text`）。
- 監査の追記専用トリガー 3 件と Alembic 版（head `0006`）。

## 実測した事実（本調査環境）
| 項目 | 値 | 取得元 |
|---|---|---|
| Python（プロジェクトの uv 環境） | 3.13.18、SQLite 3.53.1、OpenSSL 3.5.9 | `uv run --offline python`（`sqlite3.sqlite_version`, `ssl.OPENSSL_VERSION`） |
| 標準ライブラリ | `sqlite3.Connection.backup` / `serialize` / `deserialize`、`hashlib.scrypt` あり。AEAD 暗号は無し | 同上 |
| uv.lock | `cryptography`・`cffi`・`pycparser`・`pyrage`・`argon2-cffi`・`pynacl` は**いずれも未登録** | `uv.lock` の `name = ` 行 |
| `cryptography`（システム Python に導入済み、プロジェクト外） | 50.0.1、`License-Expression: Apache-2.0 OR BSD-3-Clause`、Requires-Python `>=3.9, !=3.9.0, !=3.9.1`、依存 `cffi>=2.0.0` | `importlib.metadata`（`/usr/local/lib/python3.13/site-packages`） |
| 同 wheel の同梱物 | OpenSSL 4.0.2（wheel 内 `sboms/sbom.json`）、Rust 部品 39 件（`cryptography-rust.cyclonedx.json`）。`AESGCM`・`Fernet`・`Scrypt`・`Argon2id` を import 可 | wheel の dist-info |
| `cffi` / `pycparser`（同上） | 2.1.1 MIT-0 / 3.0 BSD-3-Clause | `importlib.metadata` |
| `age` CLI | 1.1.1（Ubuntu `1.1.1-1ubuntu0.24.04.3`）、BSD-3-Clause（`/usr/share/doc/age/copyright`） | `age --version`、`dpkg -s age` |
| `pyrage` / `argon2-cffi` | 本環境に無く、版・ライセンスは**未確認** | — |

## 合成データでの試作（scratchpad のみ。リポジトリには入れていない）
空の合成 DB（`aegis_api.db.migrate.upgrade` で作成、WAL モード、299,008 バイト）で次を確認した。
- `backup()` で写した複製の `integrity_check` = ok、`foreign_key_check` = 空、Alembic 版 `0006`、トリガー 3 件あり。
- `cryptography` 50.0.1 の AES-256-GCM: 往復一致、暗号文は平文 + 16 バイト。1 バイト反転・別の鍵・関連データ（ヘッダー相当）の変更は
  すべて `InvalidTag` で拒否。
- 復号したバイト列はヘッダーが WAL のまま（オフセット 18・19 が 2）で、`deserialize()` で開くと `unable to open database file`。
  `O_EXCL`・0600 でファイルに書いてから開くと `integrity_check` = ok、`journal_mode` = wal、監査の UPDATE/DELETE はトリガーで拒否された。
  同じパスへの 2 回目の `O_EXCL` は `FileExistsError`。→ ADR では平文の一時ファイルをデータディレクトリ内に置く方式とした。
- `age` 1.1.1: 受信者方式で往復一致（出力 299,272 バイト）。別の鍵は `no identity matched any of the recipients`、
  1 バイト改ざんは `failed to decrypt and authenticate payload chunk` でいずれも終了コード 1。`age -p` は端末が無いと
  `could not read passphrase` で失敗（非対話で使えない）。

上の数値は 1 回の手動実行の観測値で、性能や大きな DB での挙動は測っていない。`cryptography` の一括 API の上限も未実測。

## 実装を見送る理由
- 暗号方式・鍵管理・依存の追加（`cryptography` ほか 2 件、同梱 OpenSSL の追随）とライセンスの受け入れは人の決定事項（AGENTS.md）。
- ADR-025 の Q1〜Q10 の回答によって CLI・設定項目・テストの形が変わる。
- 採用後に、ADR-025 §6 の T20-B01〜B16 を先にテストとして書き、実装する。

## 既知制限
- AL-027 の受入基準「復元と削除テスト合格」と release-checklist の「停止・復旧手順」は本 Issue では未達のまま。
- 依存の版は本調査環境のシステム Python の観測で、採用時点の最新版とは異なりうる。採用時に `uv add` で固定し
  `docs/licenses-python.md` を再生成して記録する。
