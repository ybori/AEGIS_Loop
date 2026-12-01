"""AL-042: 依存導入つきランナーをワーカー経由で使う。

依存は元（base）スナップショットの requirements.txt から 1 回だけ導入し、元・候補で同じものを使う。
要件の拒否・導入失敗は unknown（verified にならない）で、理由を監査に残す。
ネットワーク・実コンテナは使わない（導入器と docker は代役）。
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_api.db.models import AuditEvent
from aegis_api.test_deps import DependencyError, Requirement
from aegis_api.test_runner import DependencyUnittestRunner
from aegis_api.test_runner import TestRunner as Runner
from aegis_core.verification import TestOutcome as Outcome
from tests.integration.test_verify_worker import FILES, FIX, Ctx, _approve, _db, _setup, _verify

pytestmark = pytest.mark.safety


@dataclass
class FakeInstaller:
    calls: list[tuple[str, ...]] = field(default_factory=list)
    fail: bool = False

    def install(self, requirements: Sequence[Requirement], target: Path, work: Path) -> None:
        self.calls.append(tuple(r.line() for r in requirements))
        if self.fail:
            raise DependencyError("install_failed")
        (target / "depmod").mkdir()
        (target / "depmod" / "__init__.py").write_text("VALUE = 42\n")


def _fake_docker(tmp_path: Path) -> str:
    d = tmp_path / "fake-docker"
    d.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" >> "{tmp_path / "docker.log"}"\nread nonce\n'
        'printf \'AEGIS-RESULT {"nonce": "%s", "ran": 1, "failures": 0, '
        '"errors": 0, "skipped": 0, "unexpected": 0}\\n\' "$nonce"\nexit 0\n'
    )
    d.chmod(0o755)
    return str(d)


@dataclass
class _Recorded:
    ran: list[Path]

    def run(self, snapshot_root: Path) -> Outcome:
        self.ran.append(snapshot_root)
        return Outcome.PASSED


@dataclass
class RecordingPreparable:
    prepared: list[tuple[Path, Path]] = field(default_factory=list)
    ran: list[Path] = field(default_factory=list)

    def run(self, snapshot_root: Path) -> Outcome:
        return Outcome.UNKNOWN  # 準備されずに呼ばれたら合格にしない

    def prepare(self, base_root: Path, deps_dir: Path) -> Runner:
        self.prepared.append((base_root, deps_dir))
        return _Recorded(self.ran)


def _audits(c: Ctx, action: str) -> list[tuple[str, str | None, dict[str, object]]]:
    engine, db = _db(c)
    with db:
        rows = [
            (e.outcome, e.entity_id, json.loads(e.metadata_redacted))
            for e in db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all()
        ]
    engine.dispose()
    return rows


def _use(c: Ctx, runner: object) -> None:
    c.h.client.app.state.verify_test_runner = runner  # type: ignore[attr-defined]


def test_prepare_is_called_once_with_base_snapshot(tmp_path: Path) -> None:
    for c in _setup(tmp_path):
        rec = RecordingPreparable()
        _use(c, rec)
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "pass", body
        assert len(rec.prepared) == 1
        base_root, deps_dir = rec.prepared[0]
        assert base_root.name == "base" and deps_dir.parent == base_root.parent
        assert [p.name for p in rec.ran] == ["base", "candidate"]
        assert not any(c.h.settings.work_dir.glob("verify-*"))


def test_dependencies_from_base_are_installed_once_and_audited(tmp_path: Path) -> None:
    files = {**FILES, "requirements.txt": "depmod==1.0  # fixture\n"}
    for c in _setup(tmp_path, files=files):
        fake = FakeInstaller()
        _use(c, DependencyUnittestRunner(installer=fake, binary=_fake_docker(tmp_path)))
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "pass" and body["status"] == "verified", body
        assert fake.calls == [("depmod==1.0",)]
        log = (tmp_path / "docker.log").read_text()
        assert log.count(":/deps:ro") == 2 and log.count("PYTHONPATH=/deps") == 2
        ((outcome, entity, meta),) = _audits(c, "repair.test_dependencies")
        assert outcome == "success" and entity == c.repair_id
        assert len(str(meta["deps_digest"])) == 64 and meta["distributions"] == []
        assert not any(c.h.settings.work_dir.glob("verify-*"))  # 依存ディレクトリも削除


@pytest.mark.parametrize(
    ("requirements", "fail", "reason"),
    [
        ("--extra-index-url https://evil.invalid/simple\nsix\n", False, "option_not_allowed"),
        ("git+https://evil.invalid/x.git\n", False, "direct_reference"),
        ("six\n", True, "install_failed"),
    ],
)
def test_dependency_failure_is_unknown_and_audited(
    tmp_path: Path, requirements: str, fail: bool, reason: str
) -> None:
    files = {**FILES, "requirements.txt": requirements}
    for c in _setup(tmp_path, files=files):
        fake = FakeInstaller(fail=fail)
        _use(c, DependencyUnittestRunner(installer=fake, binary=_fake_docker(tmp_path)))
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "unknown" and body["status"] != "verified", body
        assert not (tmp_path / "docker.log").exists()  # テストは実行しない
        ((outcome, entity, meta),) = _audits(c, "repair.test_dependencies")
        assert outcome == "error" and entity == c.repair_id
        assert meta == {"dependency_error": reason}
