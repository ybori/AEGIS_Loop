"""AL-086（AL-082 F4）: スキーマ照合が名前の中の Unicode の空白を落とさない。

AL-082 F4: 表の SQL の正規化が `str.strip()` で Unicode の空白（U+00A0・U+3000・U+2028 等）も
落としていた。SQLite はそれらを識別子の文字として扱うため、`projects.display_path` の前に U+00A0 を
入れた DB は、照合用の文字列が基準と一致したまま、実際の列名が `"\\xa0display_path"` になり、
取得も復元も通った（復元後は `no such column`）。

ここでは、(1) 正規化が SQLite の字句の規則（ASCII の空白 " \\t\\n\\v\\f\\r" だけ）に従うこと、
(2) 各表の構造（`table_xinfo`・`index_list`/`index_xinfo`・`foreign_key_list`）も基準と比べること、
(3) 改変した DB の取得・復元がどちらも `schema_mismatch` で拒否されること、
(4) 名前を変えない ASCII の空白の違いと、改変していない DB の往復はこれまでどおり通ることを
確かめる。
合成データのみ（tests/backup_support.py）。
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from aegis_api import backup
from tests.backup_support import NOW, SYNTH_DIFF, Env, make_env, patch_member, sealed

pytestmark = pytest.mark.safety

# SQLite が識別子の文字として扱う（名前が変わる）Unicode の空白。U+0085 は NEL。
UNICODE_SPACES = ["\xa0", "\u3000", "\u2028", "\u2029", "\x85", "\u2003", "\ufeff"]
COLUMNS = ["display_path", "created_at"]


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return make_env(tmp_path)


def _rewrite_projects_sql(db_path: Path, old: str, new: str) -> None:
    """`writable_schema` で `projects` の CREATE TABLE の文字列だけを書き換える（F4 の再現）。"""

    with closing(sqlite3.connect(db_path)) as c:
        sql = c.execute("SELECT sql FROM sqlite_master WHERE name='projects'").fetchone()[0]
        assert old in sql
        c.execute("PRAGMA writable_schema=ON")
        new_sql = sql.replace(old, new, 1)
        c.execute("UPDATE sqlite_master SET sql=? WHERE name='projects'", (new_sql,))
        c.commit()


def _columns(db_path: Path) -> list[str]:
    with closing(sqlite3.connect(db_path)) as c:
        return [r[1] for r in c.execute("SELECT * FROM pragma_table_xinfo('projects')")]


def _key(env: Env) -> backup.BackupKey:
    return backup.load_key_file(env.key_path, forbidden_roots=())


# -- 正規化（文字列） -------------------------------------------------------------------------


@pytest.mark.parametrize("ws", UNICODE_SPACES)
def test_normalisation_keeps_unicode_space_in_identifier(ws: str) -> None:
    a = "CREATE TABLE t (id INT, display_path TEXT, CONSTRAINT pk PRIMARY KEY (id))"
    b = a.replace(" display_path", f" {ws}display_path")
    c = a.replace("display_path TEXT", f"display_path{ws} TEXT")
    norm = backup.normalize_schema_sql
    assert norm("table", a) != norm("table", b)
    assert norm("table", a) != norm("table", c)


@pytest.mark.parametrize("ws", UNICODE_SPACES)
def test_normalisation_keeps_unicode_space_in_head_and_tail(ws: str) -> None:
    a = 'CREATE TABLE "t" (id INT, CONSTRAINT pk PRIMARY KEY (id))'
    norm = backup.normalize_schema_sql
    assert norm("table", a) != norm("table", a.replace('"t"', f'"t"{ws}'))
    assert norm("table", a) != norm("table", a + ws)


def test_normalisation_still_ignores_ascii_space_around_items() -> None:
    """SQLite の空白（" \\t\\n\\v\\f\\r"）は名前を変えないので、要素の前後では従来どおり
    無視する。"""
    a = "CREATE TABLE t (id INT, v TEXT, CONSTRAINT pk PRIMARY KEY (id))"
    b = "CREATE TABLE t (\n\t id INT,\x0b\r\n v TEXT\x0c, \tCONSTRAINT pk PRIMARY KEY (id)\n)"
    assert backup.normalize_schema_sql("table", a) == backup.normalize_schema_sql("table", b)


def test_constraint_detection_splits_on_ascii_space_only() -> None:
    """`CHECK\\xa0x` は SQLite では 1 つの識別子（列名）。制約として並べ替えない。"""
    a = "CREATE TABLE t (b INT, CHECK\xa0x INT, CONSTRAINT pk PRIMARY KEY (b))"
    b = "CREATE TABLE t (CHECK\xa0x INT, b INT, CONSTRAINT pk PRIMARY KEY (b))"
    assert backup.normalize_schema_sql("table", a) != backup.normalize_schema_sql("table", b)


# -- 構造の照合 ----------------------------------------------------------------------------------


def test_reference_structure_covers_every_table() -> None:
    ref = backup.reference_structure()
    tables = {o[1] for o in backup.reference_schema() if o[0] == "table"}
    assert {t[0] for t in ref} == tables
    projects = next(t for t in ref if t[0] == "projects")
    assert "display_path" in [col[1] for col in projects[1]]


@pytest.mark.parametrize("ws", ["\xa0", "\u3000", "\u2028"])
@pytest.mark.parametrize("column", COLUMNS)
def test_structure_detects_renamed_column(env: Env, ws: str, column: str) -> None:
    _rewrite_projects_sql(env.settings.db_path, f"\n\t{column} ", f"\n\t{ws}{column} ")
    assert f"{ws}{column}" in _columns(env.settings.db_path)
    with closing(backup._open_sqlite(env.settings.db_path)) as conn:
        assert tuple(backup.schema_structure(conn)) != backup.reference_structure()


def test_untampered_db_matches_reference_structure(env: Env) -> None:
    with closing(backup._open_sqlite(env.settings.db_path)) as conn:
        assert tuple(backup.schema_structure(conn)) == backup.reference_structure()


# -- 取得・復元（AL-082 F4 の再現） ----------------------------------------------------------------


@pytest.mark.parametrize("ws", ["\xa0", "\u3000", "\u2028"])
@pytest.mark.parametrize("column", COLUMNS)
def test_f4_create_backup_refuses_unicode_space_renamed_column(
    env: Env, ws: str, column: str
) -> None:
    _rewrite_projects_sql(env.settings.db_path, f"\n\t{column} ", f"\n\t{ws}{column} ")
    out = env.out("f4.aegisbk")
    with pytest.raises(backup.BackupError) as e:
        backup.create_backup(env.settings, key_path=env.key_path, out_path=out, now=NOW)
    assert e.value.code == "schema_mismatch"
    assert not out.exists()


@pytest.mark.parametrize("ws", ["\xa0", "\u3000", "\u2028"])
def test_f4_restore_refuses_unicode_space_renamed_column(env: Env, tmp_path: Path, ws: str) -> None:
    """鍵を持つ者が改変した DB を封入した場合（取得の検査を経ない）も、復元で拒否する。"""
    work = tmp_path / "tamper"
    work.mkdir()
    db = work / "aegis.sqlite"
    with closing(sqlite3.connect(env.settings.db_path)) as src, closing(sqlite3.connect(db)) as dst:
        src.backup(dst)
    _rewrite_projects_sql(db, "\n\tdisplay_path ", f"\n\t{ws}display_path ")
    with closing(sqlite3.connect(db, isolation_level=None)) as c:
        c.execute("PRAGMA journal_mode=DELETE")
    blob = sealed(_key(env), [("aegis.sqlite", db.read_bytes()), patch_member(SYNTH_DIFF.encode())])
    src_path = env.out("f4-sealed.aegisbk")
    src_path.write_bytes(blob)
    target = env.restore_dir()
    with pytest.raises(backup.BackupError) as e:
        backup.restore_backup(key_path=env.key_path, in_path=src_path, target_dir=target, now=NOW)
    assert e.value.code == "schema_mismatch"
    assert not target.exists()


def test_ascii_space_variation_still_round_trips(env: Env) -> None:
    """名前を変えない ASCII の空白の違い（`\\n\\t display_path`）はこれまでどおり受理する。"""
    _rewrite_projects_sql(env.settings.db_path, "\n\tdisplay_path ", "\n\t display_path ")
    assert "display_path" in _columns(env.settings.db_path)
    out = env.out("ascii.aegisbk")
    backup.create_backup(env.settings, key_path=env.key_path, out_path=out, now=NOW)
    target = env.restore_dir()
    backup.restore_backup(key_path=env.key_path, in_path=out, target_dir=target, now=NOW)
    assert "display_path" in _columns(target / "aegis.sqlite")
