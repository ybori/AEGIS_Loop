"""AL-070 / ADR-025 §6: 暗号化バックアップと復元の受入試験 T20-B01〜B16（合成データのみ）。

既存の T20（test_retention.py）は変更しない。
"""

from __future__ import annotations

import base64
import hashlib
import io
import logging
import os
import sqlite3
import subprocess
import sys
import tarfile
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from aegis_api import backup
from aegis_api.auth import SESSION_COOKIE
from aegis_api.cli import main as cli_main
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import AuditEvent, AuthSession, Repair
from aegis_api.main import create_app
from aegis_api.repairs import load_patch_text
from aegis_api.retention import integrity_ok
from aegis_api.settings import Settings, load_settings
from tests.api_support import BASE_URL, ORIGIN
from tests.backup_support import (
    NOW,
    SYNTH_DIFF,
    Env,
    audit_rows,
    copy_key,
    file_digests,
    make_env,
    patch_member,
    raw_tar,
    sealed,
    snapshot_bytes,
    table_digests,
    tree,
)

pytestmark = pytest.mark.safety


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return make_env(tmp_path)


def _create(env: Env, name: str = "b1.aegisbk") -> Path:
    out = env.out(name)
    backup.create_backup(env.settings, key_path=env.key_path, out_path=out, now=NOW)
    return out


def _restore(env: Env, src: Path, target: Path | None = None, key: Path | None = None) -> Path:
    t = target or env.restore_dir()
    backup.restore_backup(key_path=key or env.key_path, in_path=src, target_dir=t, now=NOW)
    return t


def _key(env: Env) -> backup.BackupKey:
    return backup.load_key_file(env.key_path, forbidden_roots=())


def _refused(env: Env, src: Path, code: str | set[str], target: Path | None = None) -> None:
    t = target or env.restore_dir()
    existed = t.exists()
    with pytest.raises(backup.BackupError) as e:
        _restore(env, src, t)
    codes = {code} if isinstance(code, str) else code
    assert e.value.code in codes, e.value
    # 何も残さない（作成した復元先は消え、既存の空ディレクトリは空のまま）
    if existed:
        assert list(t.iterdir()) == []
    else:
        assert not t.exists()


def _write(env: Env, name: str, blob: bytes) -> Path:
    p = env.out(name)
    p.write_bytes(blob)
    return p


def _decrypt_names(env: Env, src: Path) -> tuple[list[str], bytes]:
    plain = backup.decrypt_archive(_key(env), src.read_bytes())
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as tf:
        return [m.name for m in tf], plain


# -- T20-B01 往復 ---------------------------------------------------------------------------


def test_b01_roundtrip_restores_same_content(env: Env) -> None:
    before = table_digests(env.settings.db_path, exclude=("audit_events", "auth_sessions"))
    audit_before = audit_rows(env.settings.db_path)
    src_files = file_digests(env.settings.artifacts_dir)
    out = _create(env)
    target = _restore(env, out)

    restored_db = target / "aegis.sqlite"
    assert table_digests(restored_db, exclude=("audit_events", "auth_sessions")) == before
    after_audit = audit_rows(restored_db)
    assert [r for r in after_audit if r[2] != "backup.restore"] == audit_before
    assert file_digests(target / "artifacts") == src_files
    for rel, digest in src_files.items():
        assert rel == f"patches/{digest}.diff"
    # 平文の作業領域は残らない
    assert sorted(p.name for p in target.iterdir()) == ["aegis.sqlite", "artifacts", "work"]
    assert not any(p.name.startswith(".backup-work-") for p in env.data_dir.iterdir())
    assert (os.stat(target).st_mode & 0o777) == 0o700
    assert (os.stat(restored_db).st_mode & 0o777) == 0o600

    engine = make_engine(restored_db)
    try:
        with make_session_factory(engine)() as db:
            assert integrity_ok(db)
            repair = db.scalars(select(Repair)).one()
            # 承認済み修正の再検証に必要な差分が sha256 と承認時ダイジェストの両方で読める
            assert load_patch_text(db, target / "artifacts", repair) == SYNTH_DIFF
    finally:
        engine.dispose()


# -- T20-B02 取得前の整合性確認 ---------------------------------------------------------------


def test_b02_corrupt_source_is_not_backed_up(env: Env) -> None:
    db_path = env.settings.db_path
    with closing(sqlite3.connect(db_path)) as conn:
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        root = conn.execute(
            "SELECT rootpage FROM sqlite_master WHERE type='table' AND name='findings'"
        ).fetchone()[0]
    assert not os.path.exists(f"{db_path}-wal") or os.path.getsize(f"{db_path}-wal") == 0
    with open(db_path, "r+b") as f:  # 合成 DB の 1 ページを壊す
        f.seek((root - 1) * page_size)
        f.write(b"\xa5" * page_size)
    with pytest.raises(backup.BackupError) as e:
        _create(env)
    assert e.value.code == "integrity_failed"
    assert list(env.out_dir.iterdir()) == []
    assert not any(p.name.startswith(".backup-work-") for p in env.data_dir.iterdir())


# -- T20-B03 改ざん検出 ----------------------------------------------------------------------


def test_b03_tampered_or_truncated_backup_is_refused(env: Env) -> None:
    good = _create(env).read_bytes()
    h = backup.HEADER_BYTES

    def flip(blob: bytes, i: int) -> bytes:
        return blob[:i] + bytes([blob[i] ^ 0x01]) + blob[i + 1 :]

    cases = {
        "magic": (flip(good, 0), "bad_format"),
        "version": (flip(good, 9), "unknown_version"),
        "key_id": (flip(good, 12), "wrong_key"),
        "salt": (flip(good, 30), "decrypt_failed"),
        "nonce": (flip(good, h - 1), "decrypt_failed"),
        "body": (flip(good, h + 100), "decrypt_failed"),
        "tag": (flip(good, len(good) - 1), "decrypt_failed"),
        "truncated": (good[:-1], "decrypt_failed"),
        "truncated_header": (good[: h - 5], "bad_format"),
        "appended": (good + b"\x00", "decrypt_failed"),
    }
    for name, (blob, code) in cases.items():
        src = _write(env, f"t-{name}", blob)
        _refused(env, src, code)
    # 既存の空ディレクトリを復元先にした場合も空のまま
    empty = env.restore_dir("empty")
    empty.mkdir()
    _refused(env, _write(env, "t-body2", flip(good, h + 7)), "decrypt_failed", empty)


# -- T20-B04 鍵なし・鍵違い ------------------------------------------------------------------


def test_b04_missing_wrong_or_unsafe_key_is_refused(env: Env) -> None:
    out = _create(env)
    target = env.restore_dir()

    with pytest.raises(backup.BackupError) as e:
        _restore(env, out, target, key=env.key_path.parent / "nope.key")
    assert e.value.code == "key_missing"
    assert not target.exists()

    other = env.key_path.parent / "other.key"
    backup.generate_key_file(other, forbidden_roots=())
    with pytest.raises(backup.BackupError) as e:
        _restore(env, out, target, key=other)
    assert e.value.code == "wrong_key"
    assert not target.exists()

    loose = copy_key(env, "loose.key")
    os.chmod(loose, 0o644)
    with pytest.raises(backup.BackupError) as e:
        _restore(env, out, target, key=loose)
    assert e.value.code == "key_permissions"
    assert not target.exists()

    link = env.key_path.parent / "link.key"
    link.symlink_to(env.key_path)
    with pytest.raises(backup.BackupError) as e:
        _restore(env, out, target, key=link)
    assert e.value.code == "key_not_regular"
    assert not target.exists()

    # 取得側も同じ条件
    with pytest.raises(backup.BackupError) as e:
        backup.create_backup(env.settings, key_path=loose, out_path=env.out("x"), now=NOW)
    assert e.value.code == "key_permissions"
    assert not env.out("x").exists()


# -- T20-B05 新しいスキーマ版 ---------------------------------------------------------------


def test_b05_newer_or_older_schema_is_refused(env: Env, tmp_path: Path) -> None:
    key = _key(env)
    patch = patch_member(SYNTH_DIFF.encode())
    newer = snapshot_bytes(
        env.settings.db_path, tmp_path, "UPDATE alembic_version SET version_num='9999'"
    )
    src = _write(env, "newer", sealed(key, [("aegis.sqlite", newer), patch], revision="9999"))
    _refused(env, src, "schema_newer")

    older = snapshot_bytes(
        env.settings.db_path, tmp_path, "UPDATE alembic_version SET version_num='0005'"
    )
    src = _write(env, "older", sealed(key, [("aegis.sqlite", older), patch], revision="0005"))
    _refused(env, src, "schema_older")

    # 目録と DB の版が食い違う
    same = snapshot_bytes(env.settings.db_path, tmp_path)
    src = _write(env, "mixed", sealed(key, [("aegis.sqlite", same), patch], revision="0005"))
    _refused(env, src, {"manifest_mismatch", "schema_older"})


# -- T20-B06 トリガーの欠落・改変 ------------------------------------------------------------


def test_b06_missing_or_altered_triggers_are_refused(env: Env, tmp_path: Path) -> None:
    key = _key(env)
    patch = patch_member(SYNTH_DIFF.encode())
    dropped = snapshot_bytes(
        env.settings.db_path, tmp_path, "DROP TRIGGER trg_audit_events_no_delete"
    )
    _refused(
        env,
        _write(env, "drop", sealed(key, [("aegis.sqlite", dropped), patch])),
        "trigger_mismatch",
    )

    altered = snapshot_bytes(
        env.settings.db_path,
        tmp_path,
        "DROP TRIGGER trg_audit_events_no_update",
        "CREATE TRIGGER trg_audit_events_no_update BEFORE UPDATE ON audit_events "
        "WHEN 0 BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END",
    )
    _refused(
        env,
        _write(env, "alter", sealed(key, [("aegis.sqlite", altered), patch])),
        "trigger_mismatch",
    )

    runs = snapshot_bytes(
        env.settings.db_path, tmp_path, "DROP TRIGGER trg_runs_terminal_immutable"
    )
    _refused(
        env, _write(env, "runs", sealed(key, [("aegis.sqlite", runs), patch])), "trigger_mismatch"
    )


# -- T20-B07 既存 DB を上書きしない -----------------------------------------------------------


@pytest.mark.parametrize("existing", ["aegis.sqlite", "aegis.sqlite-wal", "artifacts/old.diff"])
def test_b07_non_empty_target_is_refused_and_untouched(env: Env, existing: str) -> None:
    out = _create(env)
    target = env.restore_dir()
    p = target / existing
    p.parent.mkdir(parents=True)
    p.write_bytes(b"existing synthetic data")
    before = file_digests(target)
    with pytest.raises(backup.BackupError) as e:
        _restore(env, out, target)
    assert e.value.code == "target_not_empty"
    assert file_digests(target) == before
    assert tree(target) == sorted({existing, *(["artifacts"] if "/" in existing else [])})


# -- T20-B08 成果物の照合 -------------------------------------------------------------------


def test_b08_artifact_missing_or_altered_at_create_is_refused(env: Env) -> None:
    (patch_file,) = (env.settings.artifacts_dir / "patches").iterdir()
    original = patch_file.read_bytes()
    patch_file.write_bytes(original + b"+tampered\n")
    with pytest.raises(backup.BackupError) as e:
        _create(env)
    assert e.value.code == "artifact_mismatch"
    patch_file.unlink()
    with pytest.raises(backup.BackupError) as e:
        _create(env)
    assert e.value.code == "artifact_missing"
    assert list(env.out_dir.iterdir()) == []


def test_b08_manifest_or_artifact_mismatch_at_restore_is_refused(env: Env, tmp_path: Path) -> None:
    key = _key(env)
    db = snapshot_bytes(env.settings.db_path, tmp_path)
    name, data = patch_member(SYNTH_DIFF.encode())
    # 目録と中身が食い違う（中身だけ差し替え）
    src = _write(
        env,
        "m1",
        sealed(
            key,
            [("aegis.sqlite", db), (name, data + b"x")],
            manifest_files=[("aegis.sqlite", db), (name, data)],
        ),
    )
    _refused(env, src, "manifest_mismatch")
    # 目録は整合しているが、DB が参照する差分が入っていない
    _refused(env, _write(env, "m2", sealed(key, [("aegis.sqlite", db)])), "artifact_mismatch")
    # DB に無い差分が入っている
    extra = patch_member(b"--- a/x\n+++ b/x\n")
    src = _write(env, "m3", sealed(key, [("aegis.sqlite", db), (name, data), extra]))
    _refused(env, src, "artifact_mismatch")
    # 名前（sha256）は合っているが DB の記録と中身が違う
    forged_db = snapshot_bytes(
        env.settings.db_path, tmp_path, "UPDATE artifacts SET bytes = bytes + 1"
    )
    src = _write(env, "m4", sealed(key, [("aegis.sqlite", forged_db), (name, data)]))
    _refused(env, src, "artifact_mismatch")


# -- T20-B09 不正な tar エントリー ----------------------------------------------------------


def test_b09_malicious_tar_entries_are_refused(env: Env, tmp_path: Path) -> None:
    key = _key(env)
    db = snapshot_bytes(env.settings.db_path, tmp_path)
    patch = patch_member(SYNTH_DIFF.encode())
    manifest = backup._manifest(
        [("aegis.sqlite", db), patch], revision=backup.head_revision(), now=NOW, orphans=0
    )
    base: list[tarfile.TarInfo | tuple[str, bytes]] = [
        ("manifest.json", manifest),
        ("aegis.sqlite", db),
        patch,
    ]
    sym = tarfile.TarInfo("artifacts/patches/" + "c" * 64 + ".diff")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "../../../escape"
    hard = tarfile.TarInfo("aegis.sqlite")
    hard.type = tarfile.LNKTYPE
    hard.linkname = "manifest.json"
    dev = tarfile.TarInfo("artifacts/patches/" + "d" * 64 + ".diff")
    dev.type = tarfile.FIFOTYPE
    cases: dict[str, list[tarfile.TarInfo | tuple[str, bytes]]] = {
        "dotdot": [*base, ("../escape", b"x")],
        "absolute": [*base, ("/aegis-backup-test-escape", b"x")],
        "nested_dotdot": [*base, ("artifacts/patches/../../escape", b"x")],
        "symlink": [*base, sym],
        "hardlink": [base[0], hard, base[2]],
        "fifo": [*base, dev],
        "not_allowed": [*base, ("config.toml", b"x")],
        "duplicate": [*base, ("manifest.json", manifest)],
        "no_db": [base[0], base[2]],
    }
    outside_before = tree(env.root)
    for name, entries in cases.items():
        blob = backup.encrypt_archive(key, raw_tar(entries))
        src = _write(env, f"tar-{name}", blob)
        outside_before.append(str(src.relative_to(env.root)))
        _refused(env, src, "bad_archive")
    assert tree(env.root) == sorted(outside_before)
    assert not (env.root / "escape").exists()
    assert not Path("/aegis-backup-test-escape").exists()


# -- T20-B10 除外の確認 ---------------------------------------------------------------------


def test_b10_secrets_and_excluded_dirs_are_not_in_backup(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    canary = "CANARY-7f3a9c-synthetic-not-a-secret"
    d = env.data_dir
    (d / "work" / "snap").mkdir(parents=True)
    (d / "work" / "snap" / "app.py").write_text(f"TOKEN = '{canary}-work'\n")
    (d / "trivy-db").mkdir()
    (d / "trivy-db" / "db.bin").write_text(f"{canary}-trivy")
    (d / "config.toml").write_text(f"allowed_roots = []\n# {canary}-config\n")
    (d / ".git-credentials").write_text(f"https://u:{canary}-git@example.invalid\n")
    (d / "auth.json").write_text(f'{{"token": "{canary}-cli-auth"}}')
    orphan = d / "artifacts" / "patches" / ("e" * 64 + ".diff")
    orphan.write_text(f"{canary}-orphan")
    monkeypatch.setenv("OPENAI_API_KEY", f"{canary}-env")
    monkeypatch.setenv("AEGIS_TEST_SECRET", f"{canary}-env2")

    out = env.out()
    r = backup.create_backup(env.settings, key_path=env.key_path, out_path=out, now=NOW)
    assert r.orphan_artifact_files == 1
    names, plain = _decrypt_names(env, out)
    assert names[0] == "manifest.json"
    assert set(names) == {
        "manifest.json",
        "aegis.sqlite",
        f"artifacts/patches/{hashlib.sha256(SYNTH_DIFF.encode()).hexdigest()}.diff",
    }
    assert canary.encode() not in plain
    assert canary.encode() not in out.read_bytes()
    key_hex = env.key_path.read_text().strip()
    assert key_hex.encode() not in plain
    assert bytes.fromhex(key_hex) not in plain


# -- T20-B11 鍵の非漏えい -------------------------------------------------------------------


def test_b11_key_never_appears_in_output_logs_or_audit(
    env: Env, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    (env.data_dir / "config.toml").write_text(
        f'allowed_roots = ["{env.settings.allowed_roots[0]}"]\n', encoding="utf-8"
    )
    new_key = env.key_path.parent / "cli.key"
    dd = ["--data-dir", str(env.data_dir)]
    assert cli_main([*dd, "backup", "keygen", "--out", str(new_key)]) == 0
    out = env.out("cli.aegisbk")
    assert cli_main([*dd, "backup", "create", "--out", str(out), "--key", str(new_key)]) == 0
    target = env.restore_dir()
    args = ["backup", "restore", "--from", str(out), "--data-dir", str(target)]
    assert cli_main([*args, "--key", str(new_key)]) == 0
    # 失敗時（鍵違い・改ざん）
    assert cli_main([*args[:-1], str(env.restore_dir("r2")), "--key", str(env.key_path)]) == 1
    bad = _write(env, "bad", out.read_bytes()[:-3])
    assert (
        cli_main(
            [
                "backup",
                "restore",
                "--in",
                str(bad),
                "--data-dir",
                str(env.restore_dir("r3")),
                "--key",
                str(new_key),
            ]
        )
        == 1
    )
    # 取得の失敗（出力先が既存）
    assert cli_main([*dd, "backup", "create", "--out", str(out), "--key", str(new_key)]) == 1

    captured = capsys.readouterr()
    material = bytes.fromhex(new_key.read_text().strip())
    key_id = backup.BackupKey(material).key_id
    texts = [captured.out, captured.err, caplog.text]
    for db_path in (env.settings.db_path, target / "aegis.sqlite"):
        with closing(sqlite3.connect(db_path)) as conn:
            texts += [r[0] for r in conn.execute("SELECT metadata_redacted FROM audit_events")]
    blob = "\n".join(texts)
    forms = {
        material.hex(),
        material.hex().upper(),
        base64.b64encode(material).decode(),
        base64.urlsafe_b64encode(material).decode().rstrip("="),
        base64.b64encode(material).decode().rstrip("="),
    }
    for form in forms:
        assert form not in blob
    assert key_id in captured.out
    assert '"key_id":"' + key_id in blob
    assert repr(backup.BackupKey(material)).find(material.hex()) == -1
    assert str(new_key) not in "".join(texts[3:])  # 監査に出力先・鍵のパスを記録しない
    assert str(out) not in "".join(texts[3:])


# -- T20-B12 停止時の担保 -------------------------------------------------------------------


@pytest.mark.parametrize("status", ["policy_check", "running", "normalizing"])
def test_b12_backup_refused_while_runs_active(tmp_path: Path, status: str) -> None:
    env = make_env(tmp_path, run_status=status)
    with pytest.raises(backup.BackupError) as e:
        _create(env)
    assert e.value.code == "runs_active"
    assert list(env.out_dir.iterdir()) == []
    rows = audit_rows(env.settings.db_path)
    assert any(r[2] == "backup.create" and r[5] == "denied" for r in rows)


def test_b12_queued_run_does_not_block(tmp_path: Path) -> None:
    env = make_env(tmp_path, run_status="queued")
    assert _create(env).is_file()


# -- T20-B13 出力先の制約 -------------------------------------------------------------------


def test_b13_output_location_constraints(env: Env) -> None:
    roots = env.settings.allowed_roots[0]
    existing = env.out("exists.aegisbk")
    existing.write_bytes(b"keep me")
    link_dir = env.root / "link-to-data"
    link_dir.symlink_to(env.data_dir)
    cases = {
        env.data_dir / "b.aegisbk": "output_location",
        env.data_dir / "artifacts" / "b.aegisbk": "output_location",
        roots / "b.aegisbk": "output_location",
        link_dir / "b.aegisbk": "output_location",
        env.key_path.parent / "b.aegisbk": "output_location",
        existing: "output_exists",
        env.root / "missing-dir" / "b.aegisbk": "output_location",
    }
    for path, code in cases.items():
        with pytest.raises(backup.BackupError) as e:
            backup.create_backup(env.settings, key_path=env.key_path, out_path=path, now=NOW)
        assert e.value.code == code, path
    assert existing.read_bytes() == b"keep me"
    assert not (env.data_dir / "b.aegisbk").exists()
    assert not (roots / "b.aegisbk").exists()
    assert not (env.key_path.parent / "b.aegisbk").exists()

    # 鍵がデータディレクトリ・許可ルートの中にある
    for where in (env.data_dir / "in.key", roots / "in.key"):
        with pytest.raises(backup.BackupError) as e:
            backup.generate_key_file(where, forbidden_roots=(env.data_dir, roots))
        assert e.value.code == "key_location"
        assert not where.exists()
    with pytest.raises(ValueError, match="backup_key_path"):
        Settings(data_dir=env.data_dir, backup_key_path=env.data_dir / "k")
    # 既存の鍵ファイルは上書きしない
    before = env.key_path.read_bytes()
    with pytest.raises(backup.BackupError) as e:
        backup.generate_key_file(env.key_path, forbidden_roots=())
    assert e.value.code == "key_exists"
    assert env.key_path.read_bytes() == before


# -- T20-B14 復元後の状態 -------------------------------------------------------------------


def test_b14_sessions_revoked_audit_immutable_and_restore_recorded(env: Env) -> None:
    out = _create(env)
    target = _restore(env, out)
    settings = Settings(data_dir=target)
    app = create_app(settings)
    try:
        with TestClient(app, base_url=BASE_URL, client=("127.0.0.1", 50000)) as client:
            client.cookies.set(SESSION_COOKIE, env.session_token)
            assert client.get("/api/v1/me").status_code == 401
    finally:
        app.state.engine.dispose()
    with closing(sqlite3.connect(target / "aegis.sqlite")) as conn:
        assert (
            conn.execute("SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL").fetchone()[
                0
            ]
            == 0
        )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_events SET actor = 'x'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_events")
    engine = make_engine(target / "aegis.sqlite")
    try:
        with make_session_factory(engine)() as db:
            ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "backup.restore")).one()
            assert ev.outcome == "success"
            meta = ev.metadata_redacted
            assert hashlib.sha256(out.read_bytes()).hexdigest() in meta
            assert backup.load_key_file(env.key_path, forbidden_roots=()).key_id in meta
            assert '"revoked_logins":1' in meta
            assert all(s.revoked_at is not None for s in db.scalars(select(AuthSession)))
    finally:
        engine.dispose()
    # 元 DB には backup.create の成功が記録される（出力先パスは記録しない）
    created = [r for r in audit_rows(env.settings.db_path) if r[2] == "backup.create"]
    assert len(created) == 1 and created[0][5] == "success"
    assert str(out) not in str(created[0][7])


# -- T20-B15 出力の性質 ---------------------------------------------------------------------


def test_b15_output_mode_and_fresh_salt_nonce(env: Env) -> None:
    a = _create(env, "a.aegisbk")
    b = _create(env, "b.aegisbk")
    assert (os.stat(a).st_mode & 0o777) == 0o600
    assert (os.stat(b).st_mode & 0o777) == 0o600
    ba, bb = a.read_bytes(), b.read_bytes()
    assert ba != bb
    ha, hb = backup.parse_header(ba), backup.parse_header(bb)
    assert ha.salt != hb.salt and ha.nonce != hb.nonce
    assert ha.key_id == hb.key_id
    # どちらも復元できる
    _restore(env, a, env.restore_dir("ra"))
    _restore(env, b, env.restore_dir("rb"))


def test_b15_size_cap_refuses_backup(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backup, "MAX_PLAINTEXT_BYTES", 4096)
    with pytest.raises(backup.BackupError) as e:
        _create(env)
    assert e.value.code == "too_large"
    assert list(env.out_dir.iterdir()) == []


# -- T20-B16 新規環境への復元（別プロセス）・serve 起動 ---------------------------------------


def test_b16_restore_in_separate_process_then_serve(tmp_path: Path) -> None:
    env = make_env(tmp_path, run_status="queued")
    out = _create(env)
    target = tmp_path / "fresh-host" / "aegis-data"
    target.parent.mkdir()
    proc_env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "LC_ALL")}
    cmd = [
        sys.executable,
        "-I",
        "-m",
        "aegis_api.cli",
        "backup",
        "restore",
        "--from",
        str(out),
        "--data-dir",
        str(target),
        "--key",
        str(env.key_path),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, env=proc_env, check=False, cwd=tmp_path)  # noqa: S603
    assert r.returncode == 0, r.stderr
    assert "復元しました" in r.stdout
    # 手順どおりログイン秘密を再発行（別プロセス）
    r2 = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-m", "aegis_api.cli", "--data-dir", str(target), "reset-login"],
        capture_output=True,
        text=True,
        env=proc_env,
        check=False,
        cwd=tmp_path,
    )
    assert r2.returncode == 0, r2.stderr
    new_secret = r2.stdout.strip().splitlines()[-1]

    settings = load_settings(target)
    app = create_app(settings)  # 起動時の検査（マイグレーション版・孤児 run 清掃）を通る
    try:
        with TestClient(app, base_url=BASE_URL, client=("127.0.0.1", 50000)) as client:
            bad = client.post(
                "/api/v1/session", json={"secret": env.secret}, headers={"Origin": ORIGIN}
            )
            assert bad.status_code == 401  # 旧秘密は再発行で無効
            ok = client.post(
                "/api/v1/session", json={"secret": new_secret}, headers={"Origin": ORIGIN}
            )
            assert ok.status_code == 200, ok.text
            projects = client.get("/api/v1/projects").json()
            assert [p["name"] for p in projects["items"]] == ["synthetic-app"]
            findings = client.get(f"/api/v1/projects/{env.project_id}/findings").json()
            assert len(findings["items"]) == 1
    finally:
        app.state.engine.dispose()
    rows = audit_rows(target / "aegis.sqlite")
    actions = [r[2] for r in rows]
    assert "backup.restore" in actions
    # AL-117（G2-F5）: 起動時の清掃は実行を始めて生存の印が切れた run だけを倒す。queued のまま
    # 復元された run は孤児ではない（以前は queued も倒していた）ので倒さず、実行時の再判定に任せる
    assert "run.reap" not in actions
    with closing(sqlite3.connect(target / "aegis.sqlite")) as conn:
        assert [r[0] for r in conn.execute("SELECT status FROM runs")] == ["queued"]


def test_b06_garbage_db_in_archive_is_refused(env: Env) -> None:
    key = _key(env)
    junk = b"not a sqlite database " * 200
    src = _write(env, "junk", sealed(key, [("aegis.sqlite", junk)], revision="0006"))
    _refused(env, src, "integrity_failed")
