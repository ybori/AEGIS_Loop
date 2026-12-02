"""AL-080 L3（AL-076）: 取得・復元時に、スキーマの全オブジェクトを
この版のマイグレーションと照合する。

AL-076 の f4: 元 DB に余分なトリガー（`verifications` への挿入後に結果を書き換える）を足して正規の
手順で取得すると、復元が成功してトリガーが残った（必須の 3 トリガーだけを見ていたため）。
ここでは sqlite_master の全行（表・索引・トリガー・ビュー）の (type, name, tbl_name, sql) が、新しく
マイグレーションした基準 DB と一致しなければ拒否することを確かめる。合成データのみ
（tests/backup_support.py）。既存の T20-B*（tests/integration/test_backup.py）は変更しない。
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from aegis_api import backup
from tests.backup_support import (
    NOW,
    SYNTH_DIFF,
    Env,
    make_env,
    patch_member,
    sealed,
    snapshot_bytes,
)

pytestmark = pytest.mark.safety

EVIL_TRIGGER = (
    "CREATE TRIGGER trg_evil AFTER INSERT ON verifications BEGIN "
    "UPDATE verifications SET result = 'pass' WHERE id = NEW.id; END"
)

# 余分・欠落・定義の違い（どれも必須の 3 トリガーには触れない）
TAMPERING: dict[str, tuple[str, ...]] = {
    "extra_trigger": (EVIL_TRIGGER,),
    "extra_trigger_on_audit": (
        "CREATE TRIGGER trg_zz AFTER INSERT ON audit_events BEGIN SELECT 1; END",
    ),
    "extra_table": ("CREATE TABLE extra_synthetic (id INTEGER PRIMARY KEY, v TEXT)",),
    "extra_view": ("CREATE VIEW v_synthetic AS SELECT id, result FROM verifications",),
    "extra_index": ("CREATE INDEX ix_synthetic ON verifications (result)",),
    "missing_index": ("DROP INDEX ix_verifications_repair_id",),
    "altered_index": (
        "DROP INDEX ix_verifications_repair_id",
        "CREATE INDEX ix_verifications_repair_id ON verifications (result)",
    ),
    "altered_table_column": ("ALTER TABLE verifications ADD COLUMN note TEXT",),
    "dropped_table": ("DROP TABLE schedules",),
    "stat_table": ("ANALYZE",),
}


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return make_env(tmp_path)


def _key(env: Env) -> backup.BackupKey:
    return backup.load_key_file(env.key_path, forbidden_roots=())


def _write(env: Env, name: str, blob: bytes) -> Path:
    p = env.out(name)
    p.write_bytes(blob)
    return p


def _restore_refused(env: Env, src: Path, code: str) -> None:
    target = env.restore_dir()
    with pytest.raises(backup.BackupError) as e:
        backup.restore_backup(key_path=env.key_path, in_path=src, target_dir=target, now=NOW)
    assert e.value.code == code, e.value
    assert not target.exists()  # 何も残さない


@pytest.mark.parametrize("name", sorted(TAMPERING))
def test_restore_refuses_any_schema_difference(env: Env, tmp_path: Path, name: str) -> None:
    db = snapshot_bytes(env.settings.db_path, tmp_path, *TAMPERING[name])
    src = _write(
        env, name, sealed(_key(env), [("aegis.sqlite", db), patch_member(SYNTH_DIFF.encode())])
    )
    _restore_refused(env, src, "schema_mismatch")


def test_f4_extra_trigger_via_regular_create_is_refused(env: Env) -> None:
    """AL-076 f4: 元 DB に余分なトリガーを足す → 取得の時点で拒否し、出力を作らない。"""
    with closing(sqlite3.connect(env.settings.db_path, isolation_level=None)) as conn:
        conn.execute(EVIL_TRIGGER)
    out = env.out("evil.aegisbk")
    with pytest.raises(backup.BackupError) as e:
        backup.create_backup(env.settings, key_path=env.key_path, out_path=out, now=NOW)
    assert e.value.code == "schema_mismatch"
    assert not out.exists()


def test_untampered_backup_still_round_trips(env: Env, tmp_path: Path) -> None:
    out = env.out("ok.aegisbk")
    backup.create_backup(env.settings, key_path=env.key_path, out_path=out, now=NOW)
    target = env.restore_dir()
    backup.restore_backup(key_path=env.key_path, in_path=out, target_dir=target, now=NOW)
    with closing(sqlite3.connect(target / "aegis.sqlite")) as conn:
        assert tuple(backup.schema_objects(conn)) == backup.reference_schema()
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
    assert "trg_evil" not in names
    assert set(backup.REQUIRED_TRIGGERS) <= names


def test_required_trigger_check_still_reported_first(env: Env, tmp_path: Path) -> None:
    """必須トリガーの欠落は従来どおり trigger_mismatch（全件照合より先に判定する）。"""
    db = snapshot_bytes(env.settings.db_path, tmp_path, "DROP TRIGGER trg_runs_terminal_immutable")
    src = _write(
        env, "drop", sealed(_key(env), [("aegis.sqlite", db), patch_member(SYNTH_DIFF.encode())])
    )
    _restore_refused(env, src, "trigger_mismatch")


# -- 正規化（表の制約の並びだけを揃える） ---------------------------------------------------


def test_reference_covers_every_object_kind() -> None:
    ref = backup.reference_schema()
    kinds = {o[0] for o in ref}
    assert {"table", "index", "trigger"} <= kinds
    assert {o[1] for o in ref if o[0] == "trigger"} == set(backup.REQUIRED_TRIGGERS)


def test_constraint_order_is_normalised_but_columns_are_not() -> None:
    check = "CONSTRAINT a CHECK (v IN ('x', 'y'))"
    pk = "CONSTRAINT pk PRIMARY KEY (id)"
    a = f'CREATE TABLE "t" (\n\tid INT, \n\tv TEXT, \n\t{check}, \n\t{pk}\n)'
    b = f'CREATE TABLE "t" (\n\tid INT, \n\tv TEXT, \n\t{pk}, \n\t{check}\n)'
    swapped_cols = f'CREATE TABLE "t" (\n\tv TEXT, \n\tid INT, \n\t{pk}, \n\t{check}\n)'
    norm = backup.normalize_schema_sql
    assert norm("table", a) == norm("table", b)
    assert norm("table", a) != norm("table", swapped_cols)
    # 制約の中身の違いは残る
    c = a.replace("'y'", "'z'")
    assert norm("table", a) != norm("table", c)
    # 引用の中のカンマ・括弧で分けない
    q = "CREATE TABLE t (a TEXT DEFAULT 'x, (y', CONSTRAINT k CHECK (a != ')'))"
    assert (
        norm("table", q) == "CREATE TABLE t (a TEXT DEFAULT 'x, (y', CONSTRAINT k CHECK (a != ')'))"
    )
    # 表以外・読めない形はそのまま
    assert norm("trigger", b) == b
    assert norm("table", "CREATE TABLE t (a") == "CREATE TABLE t (a"
    assert norm("index", None) is None


def test_whitespace_inside_definitions_is_not_normalised() -> None:
    """文字列の中の空白は意味を持ちうるため、正規化しない（定義の違いとして扱う）。"""
    a = "CREATE TABLE t (a TEXT, CONSTRAINT k CHECK (a IN ('x  y')))"
    b = "CREATE TABLE t (a TEXT, CONSTRAINT k CHECK (a IN ('x y')))"
    assert backup.normalize_schema_sql("table", a) != backup.normalize_schema_sql("table", b)
