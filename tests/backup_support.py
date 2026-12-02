"""暗号化バックアップ試験（AL-070 / ADR-025 T20-B*）の共通部品。合成データのみ。"""

from __future__ import annotations

import hashlib
import io
import shutil
import sqlite3
import tarfile
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aegis_api import backup
from aegis_api.auth import create_session, set_login_secret
from aegis_api.db.audit import record_audit
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.migrate import upgrade
from aegis_api.db.models import Approval, Finding, Policy, Project, Repair, Run
from aegis_api.repairs import store_patch_artifact
from aegis_api.settings import Settings
from aegis_core.patching import patch_digest
from aegis_core.states import AuditOutcome

NOW = datetime(2026, 12, 2, 9, 0, tzinfo=UTC)
SYNTH_DIFF = (
    "--- a/app/db.py\n+++ b/app/db.py\n@@ -1,2 +1,2 @@\n"
    '-cur.execute("SELECT * FROM t WHERE id = %s" % uid)\n'
    '+cur.execute("SELECT * FROM t WHERE id = ?", (uid,))\n'
)


@dataclass
class Env:
    root: Path
    settings: Settings
    secret: str
    session_token: str
    key_path: Path
    out_dir: Path
    project_id: str

    @property
    def data_dir(self) -> Path:
        return self.settings.data_dir

    def out(self, name: str = "b1.aegisbk") -> Path:
        return self.out_dir / name

    def restore_dir(self, name: str = "restored") -> Path:
        return self.root / name


def make_env(tmp_path: Path, *, run_status: str = "completed") -> Env:
    roots = tmp_path / "roots"
    roots.mkdir()
    settings = Settings(data_dir=tmp_path / "data", allowed_roots=(roots,))
    settings.data_dir.mkdir(mode=0o700)
    settings.artifacts_dir.mkdir(mode=0o700)
    upgrade(settings.db_path)
    engine = make_engine(settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            secret = set_login_secret(db, NOW)
            project = Project(name="synthetic-app", root_ref="synthetic-app", created_at=NOW)
            db.add(project)
            db.flush()
            policy = Policy(
                project_id=project.id,
                version=1,
                allowed_profile="python-static-v1",
                expires_at=NOW + timedelta(days=30),
                digest="1" * 64,
                created_at=NOW,
            )
            db.add(policy)
            db.flush()
            db.add(
                Run(
                    project_id=project.id,
                    policy_id=policy.id,
                    commit_sha="a" * 40,
                    trigger="manual",
                    status=run_status,
                    idempotency_key="synthetic-run-0001",
                    created_at=NOW,
                )
            )
            finding = Finding(
                project_id=project.id,
                fingerprint="2" * 64,
                category="sql-injection",
                first_seen=NOW,
                last_seen=NOW,
            )
            db.add(finding)
            db.flush()
            art = store_patch_artifact(db, settings.artifacts_dir, SYNTH_DIFF, NOW)
            repair = Repair(
                finding_id=finding.id,
                base_sha="b" * 40,
                patch_artifact_id=art.id,
                patch_digest=patch_digest(SYNTH_DIFF),
                status="approved",
                created_at=NOW,
            )
            db.add(repair)
            db.flush()
            db.add(
                Approval(
                    repair_id=repair.id,
                    kind="patch",
                    actor="local-user",
                    subject_digest="3" * 64,
                    policy_digest="1" * 64,
                    created_at=NOW,
                )
            )
            record_audit(
                db,
                actor="local-user",
                action="repair.approve",
                entity_type="repair",
                entity_id=str(repair.id),
                outcome=AuditOutcome.SUCCESS,
                at=NOW,
                metadata={"synthetic": True},
            )
            issued = create_session(db, NOW, NOW + timedelta(hours=12))
            db.commit()
            project_id = str(project.id)
    finally:
        engine.dispose()
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    key_path = keys / "backup.key"
    backup.generate_key_file(key_path, forbidden_roots=(settings.data_dir, roots))
    out_dir = tmp_path / "out"
    out_dir.mkdir(mode=0o700)
    return Env(tmp_path, settings, secret, issued.token, key_path, out_dir, project_id)


def table_digests(db_path: Path, *, exclude: Iterable[str] = ()) -> dict[str, str]:
    """各表の行の内容ハッシュ（全列・主キー順）。"""

    skip = set(exclude)
    out: dict[str, str] = {}
    with closing(sqlite3.connect(db_path)) as conn:
        names = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        for name in names:
            if name in skip:
                continue
            rows = conn.execute(f'SELECT * FROM "{name}"').fetchall()  # noqa: S608 - 固定の表名
            out[name] = hashlib.sha256(repr(sorted(map(repr, rows))).encode()).hexdigest()
    return out


def audit_rows(db_path: Path) -> list[tuple[object, ...]]:
    with closing(sqlite3.connect(db_path)) as conn:
        return sorted(
            conn.execute(
                "SELECT id, actor, action, entity_type, entity_id, outcome, timestamp, "
                "metadata_redacted FROM audit_events"
            ).fetchall(),
            key=repr,
        )


def snapshot_bytes(db_path: Path, workdir: Path, *statements: str) -> bytes:
    """元 DB の複製を作り、テスト用の SQL を当てたバイト列を返す（合成の改変 DB）。"""

    snap = workdir / f"snap-{len(list(workdir.iterdir()))}.sqlite"
    with closing(sqlite3.connect(db_path)) as src, closing(sqlite3.connect(snap)) as dst:
        src.backup(dst)
    with closing(sqlite3.connect(snap, isolation_level=None)) as conn:
        conn.execute("PRAGMA journal_mode=DELETE")
        for sql in statements:
            conn.execute(sql)
    data = snap.read_bytes()
    snap.unlink()
    return data


def raw_tar(entries: Iterable[tarfile.TarInfo | tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for e in entries:
            if isinstance(e, tarfile.TarInfo):
                tf.addfile(e)
                continue
            name, data = e
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def sealed(
    key: backup.BackupKey,
    files: list[tuple[str, bytes]],
    *,
    revision: str | None = None,
    manifest_files: list[tuple[str, bytes]] | None = None,
) -> bytes:
    """正しい鍵で暗号化した（中身はテストが作った）バックアップ。"""

    manifest = backup._manifest(
        manifest_files if manifest_files is not None else files,
        revision=revision or backup.head_revision(),
        now=NOW,
        orphans=0,
    )
    return backup.encrypt_archive(key, backup._build_tar([("manifest.json", manifest), *files]))


def patch_member(data: bytes) -> tuple[str, bytes]:
    return f"artifacts/patches/{hashlib.sha256(data).hexdigest()}.diff", data


def file_digests(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and not p.is_symlink()
    }


def tree(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def copy_key(env: Env, name: str) -> Path:
    dst = env.key_path.parent / name
    shutil.copyfile(env.key_path, dst)
    return dst
