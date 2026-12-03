"""管理 DB の暗号化バックアップと復元（AL-070 / ADR-025、NFR03, NFR11, T20）。

形式 `AEGISBK1`（ADR-025 §3）:
- 平文ヘッダー 62 バイト: マジック `AEGISBK1`、形式版（u16 BE）、鍵 ID（8 バイト）、
  HKDF の salt（32 バイト乱数）、ノンス（12 バイト乱数）。
- 本体: tar（`manifest.json`・`aegis.sqlite`・`artifacts/patches/<64桁16進>.diff`）を
  AES-256-GCM で暗号化したもの。ヘッダー全体を関連データ（AAD）にする。
- 暗号鍵は鍵ファイル（256 ビット乱数）から HKDF-SHA256 でバックアップごとに導出する。

方針:
- 取得は手動の CLI のみ。実行中の run があれば拒否し、元 DB と複製の両方で整合性を確認する。
- 鍵・環境変数・AI の API キー・CLI の認証ファイル・Git の資格情報・`work/`・`trivy-db/`・
  `config.toml` は含めない（許可リストにあるものだけを tar に入れる）。
- 復元は空のデータディレクトリにのみ行い、どの確認に失敗しても何も残さない。
- 鍵の値は文字列化しない（画面・ログ・監査には鍵 ID だけを出す）。AI 機能とは一切つながない。
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import struct
import tarfile
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime
from functools import cache
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from aegis_core.states import AuditOutcome, RunStatus

from .settings import Settings, inside_any

FORMAT_MAGIC = b"AEGISBK1"
FORMAT_VERSION = 1
KEY_BYTES = 32
KEY_ID_BYTES = 8
SALT_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
_HEADER = struct.Struct(">8sH8s32s12s")
HEADER_BYTES = _HEADER.size  # 62
# Q4: 一括暗号化のため平文（tar）の大きさに上限を設け、超えたら取得・復元を拒否する。
# 取得時はおよそこの 2 倍強のメモリを使う（平文 + 暗号文）。チャンク化は将来の ADR。
MAX_PLAINTEXT_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 100_000

MANIFEST_NAME = "manifest.json"
DB_NAME = "aegis.sqlite"
FORMAT_NAME = "aegis-backup"
_PATCH_MEMBER = re.compile(r"artifacts/patches/([0-9a-f]{64})\.diff")
_PATCH_SAFE_PATH = re.compile(r"patches/([0-9a-f]{64})\.diff")
_REVISION_TEXT = re.compile(r"[0-9A-Za-z_]{1,32}")
_KEY_TEXT = re.compile(rb"([0-9a-f]{64})\n?")
_HKDF_INFO_KEY_ID = b"AEGISBK1 key-id"
_HKDF_INFO_DATA = b"AEGISBK1 data-key aes-256-gcm"

# 「停止時」の担保（ADR-025 §2）。queued は実行前のため可
BUSY_RUN_STATUSES = (RunStatus.POLICY_CHECK, RunStatus.RUNNING, RunStatus.NORMALIZING)
# 追記専用・終端不変のトリガー（0001 / 0006 / 0007）。定義がマイグレーションと一致することを確認する
REQUIRED_TRIGGERS = (
    "trg_audit_events_no_update",
    "trg_audit_events_no_delete",
    "trg_runs_terminal_immutable",
    "trg_audit_events_no_replace",
    "trg_runs_no_replace_insert",
    "trg_runs_no_replace_update",
    "trg_runs_terminal_no_delete",
)
AUDIT_ACTOR = "cli"


class BackupError(Exception):
    """取得・復元の拒否。message は利用者向けの平易な文（ADR-011）。パス・鍵は含めない。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


# -- 鍵 ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class BackupKey:
    """鍵ファイルの中身。repr/str に鍵の値を出さない。"""

    material: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.material) != KEY_BYTES:
            raise BackupError("bad_key", "鍵ファイルの形式が正しくありません。")

    @property
    def key_id_bytes(self) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=KEY_ID_BYTES, salt=None, info=_HKDF_INFO_KEY_ID
        ).derive(self.material)

    @property
    def key_id(self) -> str:
        return self.key_id_bytes.hex()

    def data_key(self, salt: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=KEY_BYTES, salt=salt, info=_HKDF_INFO_DATA
        ).derive(self.material)

    def __str__(self) -> str:
        return f"BackupKey(key_id={self.key_id})"


def generate_key_file(out: Path, *, forbidden_roots: Sequence[Path]) -> str:
    """256 ビット乱数の鍵ファイルを 0600・上書きなしで作り、鍵 ID を返す（値は返さない）。"""

    target = _absolute(out)
    if inside_any(target, forbidden_roots):
        raise BackupError(
            "key_location",
            "鍵ファイルはデータディレクトリと検査対象（許可ルート）の外に置いてください。",
        )
    if not target.parent.is_dir():
        raise BackupError("key_location", "鍵ファイルを置くディレクトリがありません。")
    key = BackupKey(secrets.token_bytes(KEY_BYTES))
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise BackupError(
            "key_exists", "同じ名前のファイルがあるため鍵を作りませんでした。"
        ) from None
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, key.material.hex().encode("ascii") + b"\n")
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        target.unlink(missing_ok=True)
        raise
    os.close(fd)
    return key.key_id


def load_key_file(path: Path, *, forbidden_roots: Sequence[Path]) -> BackupKey:
    """鍵ファイルを読む。通常ファイル・本人所有・グループ/他者の権限なし・許可された場所のみ。"""

    target = _absolute(path)
    if inside_any(target, forbidden_roots):
        raise BackupError(
            "key_location",
            "鍵ファイルがデータディレクトリまたは検査対象（許可ルート）の中にあります。外に移してください。",
        )
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        raise BackupError("key_missing", "鍵ファイルが見つかりません。") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise BackupError(
            "key_not_regular", "鍵ファイルは通常のファイルにしてください（リンク不可）。"
        )
    if st.st_uid != os.geteuid():
        raise BackupError("key_owner", "鍵ファイルの所有者が実行ユーザーと異なります。")
    if st.st_mode & 0o077:
        raise BackupError(
            "key_permissions",
            "鍵ファイルを本人以外も読めます。`chmod 600` で本人だけが読めるようにしてください。",
        )
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fst = os.fstat(fd)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise BackupError("key_not_regular", "鍵ファイルが確認中に置き換えられました。")
        raw = os.read(fd, 256)
    finally:
        os.close(fd)
    m = _KEY_TEXT.fullmatch(raw)
    if m is None:
        raise BackupError("bad_key", "鍵ファイルの形式が正しくありません。")
    return BackupKey(bytes.fromhex(m.group(1).decode("ascii")))


# -- 暗号化形式 ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Header:
    version: int
    key_id: bytes
    salt: bytes
    nonce: bytes

    def pack(self) -> bytes:
        return _HEADER.pack(FORMAT_MAGIC, self.version, self.key_id, self.salt, self.nonce)


def encrypt_archive(key: BackupKey, plaintext: bytes) -> bytes:
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise BackupError("too_large", _too_large_message())
    # salt・ノンスは毎回乱数（同じ鍵ファイルでもバックアップごとに別の暗号鍵・ノンスになる）
    salt, nonce = os.urandom(SALT_BYTES), os.urandom(NONCE_BYTES)
    header = Header(FORMAT_VERSION, key.key_id_bytes, salt, nonce).pack()
    return header + AESGCM(key.data_key(salt)).encrypt(nonce, plaintext, header)


def parse_header(blob: bytes) -> Header:
    if len(blob) < HEADER_BYTES + TAG_BYTES:
        raise BackupError(
            "bad_format", "バックアップファイルが短すぎます（途中で切れている可能性）。"
        )
    magic, version, key_id, salt, nonce = _HEADER.unpack(blob[:HEADER_BYTES])
    if magic != FORMAT_MAGIC:
        raise BackupError("bad_format", "AEGIS Loop のバックアップファイルではありません。")
    if version != FORMAT_VERSION:
        raise BackupError("unknown_version", "対応していない形式版のバックアップです。")
    return Header(version, key_id, salt, nonce)


def decrypt_archive(key: BackupKey, blob: bytes) -> bytes:
    header = parse_header(blob)
    if not hmac.compare_digest(header.key_id, key.key_id_bytes):
        raise BackupError("wrong_key", "別の鍵で作られたバックアップです（鍵 ID が一致しません）。")
    try:
        plaintext = AESGCM(key.data_key(header.salt)).decrypt(
            header.nonce, blob[HEADER_BYTES:], blob[:HEADER_BYTES]
        )
    except InvalidTag:
        raise BackupError(
            "decrypt_failed", "復号できません。ファイルの改ざん・破損、または鍵の違いです。"
        ) from None
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise BackupError("too_large", _too_large_message())
    return plaintext


def _too_large_message() -> str:
    mib = MAX_PLAINTEXT_BYTES // (1024 * 1024)
    return f"バックアップの大きさが上限（{mib} MiB）を超えます。"


# -- SQLite の確認 -----------------------------------------------------------------------


def sqlite_integrity_ok(conn: sqlite3.Connection) -> bool:
    """retention.integrity_ok と同じ確認を DB-API 接続で行う。

    integrity_check と foreign_key_check。
    """

    try:
        ok = conn.execute("PRAGMA integrity_check").fetchone()
        fk = conn.execute("PRAGMA foreign_key_check").fetchall()
    except sqlite3.DatabaseError:
        return False
    return ok is not None and ok[0] == "ok" and not fk


def head_revision() -> str:
    from alembic.script import ScriptDirectory

    from .db.migrate import alembic_config

    head = ScriptDirectory.from_config(alembic_config(Path("unused"))).get_current_head()
    if head is None:
        raise RuntimeError("no migration head")
    return head


def _known_revision(rev: str) -> bool:
    from alembic.script import ScriptDirectory
    from alembic.util import CommandError

    from .db.migrate import alembic_config

    script = ScriptDirectory.from_config(alembic_config(Path("unused")))
    try:
        return script.get_revision(rev) is not None
    except CommandError:
        return False


@cache
def reference_triggers() -> dict[str, str]:
    """この版のマイグレーションで作った空の DB のトリガー定義（比較の基準）。"""

    from .db.migrate import upgrade

    with tempfile.TemporaryDirectory(prefix="aegis-ref-") as d:
        ref = Path(d) / "ref.sqlite"
        upgrade(ref)
        with closing(_open_sqlite(ref)) as conn:
            return _triggers(conn)


# AL-080 L3（AL-076）: スキーマの全オブジェクト（表・索引・トリガー・ビュー）の照合。
# 1 件 = (type, name, tbl_name, 正規化した sql)。sql が無いもの（自動索引）は None。
SchemaObject = tuple[str, str, str, str | None]
_TABLE_CONSTRAINT_HEADS = frozenset({"CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"})
# AL-086（AL-082 F4）: SQLite の字句解析で語を区切る空白は ASCII のこの 6 文字だけ
# （実測: SQLite 3.53 で U+000B も空白、U+00A0・U+0085・U+2028・U+3000 等は識別子の文字）。
# `str.strip()`・`str.split()` は Unicode の空白も落とすため、名前の先頭・末尾の U+00A0 等が
# 消えて、別名の列が基準と一致した。
_SQL_SPACE = " \t\n\v\f\r"
_SQL_SPACE_RUN = re.compile(r"[ \t\n\v\f\r]+")


def _sql_strip(text: str) -> str:
    return text.strip(_SQL_SPACE)


def _is_table_constraint(item: str) -> bool:
    # SQLite のキーワードは ASCII の大文字小文字だけを同一視する
    # （`"ı".upper() == "I"` 等の Unicode の変換は使わない）
    word = _SQL_SPACE_RUN.split(item, maxsplit=1)[0]
    return word.isascii() and word.upper() in _TABLE_CONSTRAINT_HEADS


def _split_table_body(sql: str) -> tuple[str, list[str], str] | None:
    """`CREATE TABLE x (...) tail` を (先頭, 括弧内の最上位の要素, 末尾) に分ける。

    文字列・識別子の引用（'…' "…" `…` […]）と入れ子の括弧の中のカンマでは分けない。
    形が読めなければ None（呼び出し側は正規化せず原文で比べる = 一致しなければ拒否）。
    """

    start = sql.find("(")
    if start < 0:
        return None
    items: list[str] = []
    depth = 0
    quote: str | None = None
    closing_quote = {"'": "'", '"': '"', "`": "`", "[": "]"}
    begin = start + 1
    i = start
    while i < len(sql):
        ch = sql[i]
        if quote is not None:
            if ch == quote:
                # 引用符の二重化（'it''s'）は次の文字も同じ引用符
                if quote != "]" and i + 1 < len(sql) and sql[i + 1] == quote:
                    i += 2
                    continue
                quote = None
        elif ch in closing_quote:
            quote = closing_quote[ch]
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                items.append(_sql_strip(sql[begin:i]))
                return _sql_strip(sql[:start]), items, _sql_strip(sql[i + 1 :])
        elif ch == "," and depth == 1:
            items.append(_sql_strip(sql[begin:i]))
            begin = i + 1
        i += 1
    return None


def normalize_schema_sql(kind: str, sql: str | None) -> str | None:
    """比較用の sql。表の制約（CONSTRAINT / PRIMARY KEY / UNIQUE / CHECK / FOREIGN KEY）の並びだけを
    揃える。列の並び・各要素の文字列・索引・トリガー・ビューの sql は変えない。

    Alembic の batch 操作は表を作り直すときに表の制約を順不同で書く（同じマイグレーションを
    2 回実行しても並びが変わる）。並びは SQLite の意味に影響しない。

    AL-086: 要素の前後で落とす空白・語の区切りは SQLite の空白（ASCII の " \\t\\n\\v\\f\\r"）だけ。
    名前・引用の中の文字（Unicode の空白を含む）は変えない。
    """

    if sql is None or kind != "table":
        return sql
    parts = _split_table_body(sql)
    if parts is None:
        return sql
    head, items, tail = parts
    if not all(items):
        return sql  # 空の要素がある等、形が想定外（原文で比べる）
    columns: list[str] = []
    constraints: list[str] = []
    for it in items:
        (constraints if _is_table_constraint(it) else columns).append(it)
    return f"{head} ({', '.join(columns + sorted(constraints))}) {tail}".rstrip(_SQL_SPACE)


def schema_objects(conn: sqlite3.Connection) -> list[SchemaObject]:
    """sqlite_master の全行（並べ替え済み・比較用に正規化済み）。"""

    rows = conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master").fetchall()
    out: list[SchemaObject] = []
    for kind, name, tbl, sql in rows:
        if not all(isinstance(v, str) for v in (kind, name, tbl)) or not (
            sql is None or isinstance(sql, str)
        ):
            raise BackupError("schema_mismatch", "DB のスキーマが読めない形です。")
        out.append((kind, name, tbl, normalize_schema_sql(kind, sql)))
    return sorted(out, key=lambda o: (o[0], o[1], o[2], o[3] or ""))


# AL-086（AL-082 F4）: SQLite が実際に解釈した各表の構造。文字列の照合（schema_objects）に
# 加えて比べる。1 件 = (表名, 列, 索引, 外部キー)。
# - 列: `table_xinfo` の (cid, 名前, 型, NOT NULL, 既定値, 主キーの順, hidden)。列の並びも比べる。
# - 索引: `index_list` の (名前, unique, origin, partial) と `index_xinfo` の各行。
#   自動索引（`sqlite_autoindex_<表>_<n>`）の番号は表の制約の並び（Alembic が順不同で書く。
#   AL-080）で変わるため、自動索引だけは名前を除いて中身で比べる。並びは揃える。
# - 外部キー: `foreign_key_list` の id（制約の並びで変わる）を除き、制約ごとにまとめて並びを揃える。
SqlRow = tuple[object, ...]
TableStructure = tuple[str, tuple[SqlRow, ...], tuple[SqlRow, ...], tuple[tuple[SqlRow, ...], ...]]
_AUTOINDEX_PREFIX = "sqlite_autoindex_"


def _rows(conn: sqlite3.Connection, sql: str, arg: str) -> list[SqlRow]:
    return [tuple(r) for r in conn.execute(sql, (arg,)).fetchall()]


def _table_structure(conn: sqlite3.Connection, table: str) -> TableStructure:
    columns = _rows(
        conn,
        'SELECT cid, name, type, "notnull", dflt_value, pk, hidden '
        "FROM pragma_table_xinfo(?) ORDER BY cid",
        table,
    )
    indexes: list[SqlRow] = []
    for name, unique, origin, partial in _rows(
        conn, 'SELECT name, "unique", origin, partial FROM pragma_index_list(?)', table
    ):
        if not isinstance(name, str):
            raise BackupError("schema_mismatch", "DB のスキーマが読めない形です。")
        keys = tuple(
            _rows(
                conn,
                'SELECT seqno, cid, name, "desc", coll, "key" '
                "FROM pragma_index_xinfo(?) ORDER BY seqno",
                name,
            )
        )
        label = "" if name.startswith(_AUTOINDEX_PREFIX) else name
        indexes.append((label, unique, origin, partial, keys))
    by_id: dict[object, list[SqlRow]] = {}
    for fk_id, *rest in _rows(
        conn,
        'SELECT id, seq, "table", "from", "to", on_update, on_delete, "match" '
        "FROM pragma_foreign_key_list(?)",
        table,
    ):
        by_id.setdefault(fk_id, []).append(tuple(rest))
    foreign = sorted((tuple(sorted(v, key=repr)) for v in by_id.values()), key=repr)
    return (table, tuple(columns), tuple(sorted(indexes, key=repr)), tuple(foreign))


def schema_structure(conn: sqlite3.Connection) -> list[TableStructure]:
    """全表の構造（表名の順）。読めなければ schema_mismatch。"""

    try:
        names = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
        ).fetchall()
        if not all(isinstance(n, str) for (n,) in names):
            raise BackupError("schema_mismatch", "DB のスキーマが読めない形です。")
        return [_table_structure(conn, n) for (n,) in names]
    except sqlite3.DatabaseError:
        raise BackupError("schema_mismatch", "DB のスキーマが読めない形です。") from None


@cache
def _reference_facts() -> tuple[tuple[SchemaObject, ...], tuple[TableStructure, ...]]:
    from .db.migrate import upgrade

    with tempfile.TemporaryDirectory(prefix="aegis-ref-") as d:
        ref = Path(d) / "ref.sqlite"
        upgrade(ref)
        with closing(_open_sqlite(ref)) as conn:
            return tuple(schema_objects(conn)), tuple(schema_structure(conn))


def reference_schema() -> tuple[SchemaObject, ...]:
    """この版のマイグレーションで作った空の DB の全スキーマオブジェクト（比較の基準）。"""

    return _reference_facts()[0]


def reference_structure() -> tuple[TableStructure, ...]:
    """この版のマイグレーションで作った空の DB の全表の構造（比較の基準。AL-086）。"""

    return _reference_facts()[1]


def _triggers(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name"
    ).fetchall()
    return {str(n): str(s) for n, s in rows}


def _db_revision(conn: sqlite3.Connection) -> str | None:
    try:
        rows = conn.execute("SELECT version_num FROM alembic_version").fetchall()
    except sqlite3.DatabaseError:
        return None
    if len(rows) != 1 or not isinstance(rows[0][0], str):
        return None
    return rows[0][0]


def _open_sqlite(path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=timeout, isolation_level=None)
    # 復元時は未信頼の DB を開く。スキーマ内の関数・仮想表を信用しない
    conn.execute("PRAGMA trusted_schema=OFF")
    return conn


def _check_schema(conn: sqlite3.Connection, *, expect_revision: str | None = None) -> str:
    """整合性・スキーマ版（この版の head と同一）・トリガー定義を確認し、スキーマ版を返す。"""

    if not sqlite_integrity_ok(conn):
        raise BackupError(
            "integrity_failed",
            "DB の整合性確認（integrity_check / foreign_key_check）に失敗しました。",
        )
    rev = _db_revision(conn)
    head = head_revision()
    if rev is None:
        raise BackupError("schema_unknown", "DB のスキーマ版を確認できません。")
    if expect_revision is not None and rev != expect_revision:
        raise BackupError("manifest_mismatch", "目録と DB のスキーマ版が一致しません。")
    if rev != head:
        if not _REVISION_TEXT.fullmatch(rev):
            raise BackupError("schema_unknown", "DB のスキーマ版を確認できません。")
        if _known_revision(rev):
            raise BackupError(
                "schema_older",
                f"古いスキーマ版（{rev}）のバックアップです。作成時と同じ版の AEGIS Loop で"
                "復元してから更新してください。",
            )
        raise BackupError(
            "schema_newer",
            f"この版の AEGIS Loop より新しいスキーマ版（{rev}）のバックアップは復元できません。",
        )
    found = _triggers(conn)
    ref = reference_triggers()
    for name in REQUIRED_TRIGGERS:
        if name not in found or found[name] != ref.get(name):
            raise BackupError(
                "trigger_mismatch",
                "監査の追記専用・終端不変のトリガーが欠落または変更されています。",
            )
    # AL-080 L3: 表・索引・トリガー・ビューの全件が、この版のマイグレーションで作った基準と
    # 一致すること（余分・欠落・定義の違いを拒否する。例: 検証結果を書き換える余分なトリガー）。
    # スキーマ版は上で head と一致を確認済み（基準も head で作る）。
    # AL-086（AL-082 F4）: 文字列に加えて、SQLite が解釈した各表の列・索引・外部キーも基準と比べる
    # （名前の中の Unicode の空白等、文字列の正規化で見落とす違いを、解釈後の値で拒否する）。
    if (
        tuple(schema_objects(conn)) != reference_schema()
        or tuple(schema_structure(conn)) != reference_structure()
    ):
        raise BackupError(
            "schema_mismatch",
            "DB のスキーマ（表・索引・トリガー・ビュー）がこの版の定義と一致しません。",
        )
    return rev


@dataclass(frozen=True)
class _ArtifactRow:
    sha256: str
    safe_path: str
    size: int


def _artifact_rows(conn: sqlite3.Connection) -> list[_ArtifactRow]:
    rows = conn.execute("SELECT sha256, safe_path, bytes FROM artifacts ORDER BY sha256").fetchall()
    out: list[_ArtifactRow] = []
    for sha, safe_path, size in rows:
        m = _PATCH_SAFE_PATH.fullmatch(str(safe_path))
        if m is None or m.group(1) != sha:
            # 由来・内容を確認できない種類の成果物は固定しない（検査不能を合格にしない）
            raise BackupError(
                "unsupported_artifact",
                "バックアップの対象外の形式の成果物が DB に登録されています。",
            )
        out.append(_ArtifactRow(str(sha), str(safe_path), int(size)))
    return out


# -- 取得 ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class BackupResult:
    sha256: str
    size: int
    key_id: str
    alembic_revision: str
    artifact_files: int
    orphan_artifact_files: int


def create_backup(
    settings: Settings, *, key_path: Path, out_path: Path, now: datetime
) -> BackupResult:
    """DB と承認済み差分を暗号化して out_path に書く。失敗時は出力ファイルを作らない。"""

    try:
        try:
            result = _create(settings, key_path=key_path, out_path=out_path, now=now)
        except sqlite3.DatabaseError:
            raise BackupError(
                "integrity_failed", "DB の複製を確認できませんでした（破損の可能性）。"
            ) from None
    except BackupError as e:
        _audit_create(settings, now, AuditOutcome.DENIED, {"reason": e.code})
        raise
    _audit_create(
        settings,
        now,
        AuditOutcome.SUCCESS,
        {
            "sha256": result.sha256,
            "bytes": result.size,
            "format_version": FORMAT_VERSION,
            "alembic_revision": result.alembic_revision,
            "key_id": result.key_id,
            "artifact_files": result.artifact_files,
            "orphan_artifact_files": result.orphan_artifact_files,
        },
    )
    return result


def _create(settings: Settings, *, key_path: Path, out_path: Path, now: datetime) -> BackupResult:
    if not settings.db_path.is_file():
        raise BackupError("not_initialized", "DB がありません（`aegis init` が未実行です）。")
    forbidden = (settings.data_dir, *settings.allowed_roots)
    key = load_key_file(key_path, forbidden_roots=forbidden)
    target = _check_output_path(out_path, forbidden=forbidden, key_path=key_path)

    with _work_dir(settings.data_dir, ".backup-work-") as work:
        snap = work / DB_NAME
        _snapshot(settings.db_path, snap)
        with closing(_open_sqlite(snap)) as conn:
            # 単体で完結するファイルにする（-wal に依存しない）
            conn.execute("PRAGMA journal_mode=DELETE")
            revision = _check_schema(conn)
            rows = _artifact_rows(conn)
        if snap.stat().st_size > MAX_PLAINTEXT_BYTES:
            raise BackupError("too_large", _too_large_message())
        db_bytes = snap.read_bytes()
        files: list[tuple[str, bytes]] = [(DB_NAME, db_bytes)]
        referenced: set[Path] = set()
        for row in rows:
            data, real = _read_artifact(settings.artifacts_dir, row)
            referenced.add(real)
            files.append((f"artifacts/{row.safe_path}", data))
        orphans = _count_orphans(settings.artifacts_dir, referenced)
        if sum(len(d) for _, d in files) > MAX_PLAINTEXT_BYTES:
            raise BackupError("too_large", _too_large_message())
        manifest = _manifest(files, revision=revision, now=now, orphans=orphans)
        plaintext = _build_tar([(MANIFEST_NAME, manifest), *files])
        del files, db_bytes
        blob = encrypt_archive(key, plaintext)
        del plaintext
    _write_exclusive(target, blob)
    return BackupResult(
        sha256=hashlib.sha256(blob).hexdigest(),
        size=len(blob),
        key_id=key.key_id,
        alembic_revision=revision,
        artifact_files=len(rows),
        orphan_artifact_files=orphans,
    )


def _snapshot(src: Path, dst: Path) -> None:
    """実行中の run が無いことを書き込みロックの下で確認し、オンラインバックアップ API で複製する。

    SQLite は書き込みトランザクション中の接続を複製元にできないため、ロックは別の接続で持つ
    （WAL のため、ロック中も別接続から読める。ロック中は他の書き込みが確定しない）。
    """

    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    lock = sqlite3.connect(src, timeout=5.0, isolation_level=None)
    with closing(lock):
        try:
            lock.execute("PRAGMA trusted_schema=OFF")
            lock.execute("BEGIN IMMEDIATE")
            marks = ",".join("?" for _ in BUSY_RUN_STATUSES)
            busy = lock.execute(
                f"SELECT count(*) FROM runs WHERE status IN ({marks})",  # noqa: S608 - 固定の ? のみ
                [s.value for s in BUSY_RUN_STATUSES],
            ).fetchone()[0]
            if busy:
                raise BackupError(
                    "runs_active",
                    "実行中の検査（policy_check / running / normalizing）があります。完了を待つか、"
                    "異常終了した検査は `aegis serve` の再起動で片付けてから再実行してください。",
                )
            if not sqlite_integrity_ok(lock):
                raise BackupError(
                    "integrity_failed",
                    "元の DB の整合性確認に失敗しました。壊れた DB はバックアップしません。",
                )
            with closing(_open_sqlite(src)) as reader, closing(sqlite3.connect(dst)) as out:
                reader.backup(out)
        except sqlite3.OperationalError as e:
            if "locked" in str(e) or "busy" in str(e):
                raise BackupError(
                    "db_busy",
                    "DB が書き込み中のため取得できませんでした。少し待って再実行してください。",
                ) from None
            raise BackupError(
                "integrity_failed", "元の DB を読めません（破損の可能性）。"
            ) from None
        except sqlite3.DatabaseError:
            raise BackupError(
                "integrity_failed", "元の DB を読めません（破損の可能性）。"
            ) from None
        finally:
            with suppress(sqlite3.Error):
                lock.execute("ROLLBACK")


def _read_artifact(artifacts_dir: Path, row: _ArtifactRow) -> tuple[bytes, Path]:
    path = artifacts_dir / row.safe_path
    real = Path(os.path.realpath(path))
    if not inside_any(real, (artifacts_dir,)):
        raise BackupError(
            "artifact_mismatch", "承認済み差分のファイルが成果物ディレクトリの外を指しています。"
        )
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise BackupError("artifact_missing", "承認済み差分のファイルが見つかりません。") from None
    except OSError:
        raise BackupError("artifact_mismatch", "承認済み差分のファイルを読めません。") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BackupError("artifact_mismatch", "承認済み差分が通常のファイルではありません。")
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(MAX_PLAINTEXT_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) != row.size or hashlib.sha256(data).hexdigest() != row.sha256:
        raise BackupError(
            "artifact_mismatch",
            "承認済み差分のファイルが記録（sha256）と一致しません。改ざんの可能性があります。",
        )
    return data, real


def _count_orphans(artifacts_dir: Path, referenced: set[Path]) -> int:
    if not artifacts_dir.is_dir():
        return 0
    count = 0
    for p in artifacts_dir.rglob("*"):
        if p.is_symlink() or (p.is_file() and Path(os.path.realpath(p)) not in referenced):
            count += 1
    return count


def _manifest(
    files: Iterable[tuple[str, bytes]], *, revision: str, now: datetime, orphans: int
) -> bytes:
    from importlib.metadata import PackageNotFoundError, version

    try:
        app_version = version("aegis-api")
    except PackageNotFoundError:
        app_version = "unknown"
    doc = {
        "format": FORMAT_NAME,
        "format_version": FORMAT_VERSION,
        "created_at": now.isoformat(),
        "alembic_revision": revision,
        "aegis_version": app_version,
        "files": [
            {"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in files
        ],
        "orphan_artifact_files": orphans,
    }
    return json.dumps(doc, ensure_ascii=True, sort_keys=True, indent=1).encode("utf-8")


def _build_tar(entries: Iterable[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o600
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _check_output_path(out: Path, *, forbidden: Sequence[Path], key_path: Path) -> Path:
    target = _absolute(out)
    if not target.parent.is_dir():
        raise BackupError("output_location", "出力先のディレクトリがありません。")
    if inside_any(target, forbidden):
        raise BackupError(
            "output_location",
            "出力先はデータディレクトリと検査対象（許可ルート）の外にしてください。",
        )
    key_dirs = {_absolute(key_path).parent, Path(os.path.realpath(key_path)).parent}
    out_dirs = {target.parent, Path(os.path.realpath(target.parent))}
    if key_dirs & out_dirs:
        raise BackupError(
            "output_location",
            "鍵ファイルと同じディレクトリにはバックアップを書きません（鍵と分けて保管）。",
        )
    if os.path.lexists(target):
        raise BackupError(
            "output_exists", "出力先に同じ名前のファイルがあります（上書きしません）。"
        )
    return target


def _write_exclusive(target: Path, blob: bytes) -> None:
    """既存ファイルを上書きしない（O_EXCL）。途中で失敗したら書きかけを消す。"""

    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise BackupError(
            "output_exists", "出力先に同じ名前のファイルがあります（上書きしません）。"
        ) from None
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(blob)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        target.unlink(missing_ok=True)
        raise
    os.close(fd)
    _fsync_dir(target.parent)


def _audit_create(
    settings: Settings, now: datetime, outcome: AuditOutcome, metadata: dict[str, str | int]
) -> None:
    """取得の成否を元 DB の監査に記録する。出力先パスは記録しない（Q6）。

    DB 自体が壊れている等で記録できない場合も、取得の結果（拒否）は変えない。
    """

    from sqlalchemy.exc import SQLAlchemyError

    from .db.audit import record_audit
    from .db.engine import make_engine, make_session_factory

    if not settings.db_path.is_file():
        return
    engine = make_engine(settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            record_audit(
                db,
                actor=AUDIT_ACTOR,
                action="backup.create",
                entity_type="backup",
                entity_id=None,
                outcome=outcome,
                at=now,
                metadata=metadata,
            )
            db.commit()
    except (SQLAlchemyError, sqlite3.Error):
        pass
    finally:
        engine.dispose()


# -- 復元 ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class RestoreResult:
    backup_sha256: str
    key_id: str
    alembic_revision: str
    artifact_files: int
    sessions_revoked: int


def restore_backup(
    *, key_path: Path, in_path: Path, target_dir: Path, now: datetime
) -> RestoreResult:
    """空のデータディレクトリへ復元する。どの確認に失敗しても復元先に何も残さない。"""

    target = _absolute(target_dir)
    created = _prepare_restore_target(target)
    try:
        try:
            return _restore(key_path=key_path, in_path=in_path, target=target, now=now)
        except sqlite3.DatabaseError:
            raise BackupError(
                "integrity_failed", "バックアップ内の DB を確認できませんでした（破損の可能性）。"
            ) from None
    except BaseException:
        _wipe_restore_target(target, created=created)
        raise


def _prepare_restore_target(target: Path) -> bool:
    if os.path.lexists(target):
        if target.is_symlink() or not target.is_dir():
            raise BackupError("target_not_empty", "復元先がディレクトリではありません。")
        if any(target.iterdir()):
            raise BackupError(
                "target_not_empty",
                "復元先が空ではありません。既存のデータは上書き・統合しません。空のディレクトリを指定してください。",
            )
        os.chmod(target, 0o700)
        return False
    if not target.parent.is_dir():
        raise BackupError("target_location", "復元先の親ディレクトリがありません。")
    target.mkdir(mode=0o700)
    return True


def _wipe_restore_target(target: Path, *, created: bool) -> None:
    # 開始時に空（または未作成）であることを確認済み。中身はすべてこの処理で作ったもの
    if created:
        shutil.rmtree(target, ignore_errors=True)
        return
    for child in list(target.iterdir()) if target.is_dir() else []:
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
        else:
            child.unlink(missing_ok=True)


def _restore(*, key_path: Path, in_path: Path, target: Path, now: datetime) -> RestoreResult:
    key = load_key_file(key_path, forbidden_roots=(target,))
    blob = _read_backup_file(in_path)
    plaintext = decrypt_archive(key, blob)
    members = _parse_tar(plaintext)
    del plaintext
    manifest = _parse_manifest(members)
    revision = manifest["alembic_revision"]

    with _work_dir(target, ".restore-work-") as work:
        db_path = work / DB_NAME
        _write_new(db_path, members[DB_NAME])
        with closing(_open_sqlite(db_path)) as conn:
            _check_schema(conn, expect_revision=revision)
            rows = _artifact_rows(conn)
        patch_names = {n for n in members if n not in (MANIFEST_NAME, DB_NAME)}
        expected = {f"artifacts/{r.safe_path}" for r in rows}
        if patch_names != expected:
            raise BackupError(
                "artifact_mismatch",
                "DB に登録された承認済み差分とバックアップ内のファイルが一致しません。",
            )
        for r in rows:
            data = members[f"artifacts/{r.safe_path}"]
            if len(data) != r.size or hashlib.sha256(data).hexdigest() != r.sha256:
                raise BackupError(
                    "artifact_mismatch", "承認済み差分が DB の記録（sha256）と一致しません。"
                )
        art_dir = work / "artifacts"
        (art_dir / "patches").mkdir(mode=0o700, parents=True)
        os.chmod(art_dir, 0o700)
        for r in rows:
            _write_new(art_dir / r.safe_path, members[f"artifacts/{r.safe_path}"])

        backup_sha = hashlib.sha256(blob).hexdigest()
        revoked = _finalize_restored_db(
            db_path,
            now=now,
            metadata={
                "backup_sha256": backup_sha,
                "format_version": FORMAT_VERSION,
                "alembic_revision": revision,
                "key_id": key.key_id,
                "artifact_files": len(rows),
            },
        )
        # すべて通ったので本来の位置へ移す（同一ファイルシステム内の改名）
        os.rename(art_dir, target / "artifacts")
        os.rename(db_path, target / DB_NAME)
    (target / "work").mkdir(mode=0o700)
    _fsync_dir(target)
    return RestoreResult(
        backup_sha256=backup_sha,
        key_id=key.key_id,
        alembic_revision=revision,
        artifact_files=len(rows),
        sessions_revoked=revoked,
    )


def _finalize_restored_db(db_path: Path, *, now: datetime, metadata: dict[str, str | int]) -> int:
    """全ログインセッションを失効させ、監査に backup.restore を追記する（作業領域内で行う）。"""

    from sqlalchemy import select

    from .db.audit import record_audit
    from .db.engine import make_engine, make_session_factory
    from .db.models import AuthSession

    engine = make_engine(db_path)
    try:
        with make_session_factory(engine)() as db:
            active = list(db.scalars(select(AuthSession).where(AuthSession.revoked_at.is_(None))))
            for s in active:
                s.revoked_at = now
            record_audit(
                db,
                actor=AUDIT_ACTOR,
                action="backup.restore",
                entity_type="backup",
                entity_id=None,
                outcome=AuditOutcome.SUCCESS,
                at=now,
                metadata={**metadata, "revoked_logins": len(active)},
            )
            db.commit()
    finally:
        engine.dispose()
    with closing(_open_sqlite(db_path)) as conn:
        if not sqlite_integrity_ok(conn):
            raise BackupError("integrity_failed", "復元後の DB の整合性確認に失敗しました。")
        # -wal / -shm を残さず、DB ファイル単体にしてから移す（serve が WAL に戻す）
        conn.execute("PRAGMA journal_mode=DELETE")
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.lexists(f"{db_path}{suffix}"):
            raise BackupError(
                "integrity_failed", "復元中の DB の一時ファイルを片付けられませんでした。"
            )
    os.chmod(db_path, 0o600)
    return len(active)


def _read_backup_file(path: Path) -> bytes:
    try:
        fd = os.open(_absolute(path), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise BackupError("input_missing", "バックアップファイルが見つかりません。") from None
    except OSError:
        raise BackupError(
            "input_invalid", "バックアップファイルを読めません（リンク不可）。"
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BackupError(
                "input_invalid", "バックアップファイルが通常のファイルではありません。"
            )
        limit = HEADER_BYTES + MAX_PLAINTEXT_BYTES + TAG_BYTES
        if st.st_size > limit:
            raise BackupError("too_large", _too_large_message())
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise BackupError("too_large", _too_large_message())
    return data


def _bad_archive(detail: str) -> BackupError:
    return BackupError("bad_archive", f"バックアップの中身が想定と異なります（{detail}）。")


def _parse_tar(plaintext: bytes) -> dict[str, bytes]:
    """許可リストの通常ファイルだけを読み出す（展開はしない。パスはディスクに使わない）。"""

    out: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:") as tf:
            for count, m in enumerate(tf, start=1):
                if count > MAX_ENTRIES:
                    raise _bad_archive("項目が多すぎます")
                name = m.name
                if not m.isreg():
                    raise _bad_archive("通常のファイル以外の項目")
                if name not in (MANIFEST_NAME, DB_NAME) and not _PATCH_MEMBER.fullmatch(name):
                    raise _bad_archive("許可されていない名前")
                if name in out:
                    raise _bad_archive("名前の重複")
                f = tf.extractfile(m)
                if f is None:
                    raise _bad_archive("読めない項目")
                out[name] = f.read()
    except (tarfile.TarError, EOFError, OSError, UnicodeError):
        raise _bad_archive("tar として読めません") from None
    if MANIFEST_NAME not in out or DB_NAME not in out:
        raise _bad_archive("目録または DB がありません")
    return out


def _parse_manifest(members: dict[str, bytes]) -> dict[str, str]:
    try:
        doc = json.loads(members[MANIFEST_NAME].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _bad_archive("目録が読めません") from None
    if not isinstance(doc, dict):
        raise _bad_archive("目録の形式")
    if doc.get("format") != FORMAT_NAME or doc.get("format_version") != FORMAT_VERSION:
        raise BackupError("unknown_version", "対応していない形式版のバックアップです。")
    revision = doc.get("alembic_revision")
    files = doc.get("files")
    if not isinstance(revision, str) or not isinstance(files, list):
        raise _bad_archive("目録の形式")
    listed: dict[str, dict[str, object]] = {}
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise _bad_archive("目録の形式")
        path = entry["path"]
        if path in listed or path == MANIFEST_NAME:
            raise _bad_archive("目録の重複")
        listed[path] = entry
    actual = {n for n in members if n != MANIFEST_NAME}
    if set(listed) != actual:
        raise BackupError("manifest_mismatch", "目録とバックアップ内のファイル一覧が一致しません。")
    for name, entry in listed.items():
        data = members[name]
        if (
            entry.get("bytes") != len(data)
            or entry.get("sha256") != hashlib.sha256(data).hexdigest()
        ):
            raise BackupError(
                "manifest_mismatch", "目録の sha256・バイト数とファイルが一致しません。"
            )
    return {"alembic_revision": revision}


# -- 共通 ----------------------------------------------------------------------------------


def _absolute(p: Path) -> Path:
    return Path(os.path.abspath(p.expanduser()))


@contextmanager
def _work_dir(parent: Path, prefix: str) -> Iterator[Path]:
    """平文を置く 0700 の作業領域（DB 本体と同じ保護水準の場所）。成否にかかわらず削除する。"""

    d = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    try:
        os.chmod(d, 0o700)
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        with suppress(OSError):
            os.fsync(fd)
    finally:
        os.close(fd)
