"""AL-099: 実 Semgrep 1.187.0・実 Gitleaks 8.30.1・実 Trivy 0.76.2 で確かめる。

固定イメージを使い、取得しない（--pull never）。

Docker か固定イメージが無ければ skip する（safety 付き（AL-115、SKIP 不可）。判定の論理は
tests/integration/test_snapshot_collisions.py と tests/contract/test_al099_scanner_gaps.py が
Docker なし・safety で保証する）。

- F2: 製品の検査 run（実 Semgrep + 実 Gitleaks）で、名前の衝突の囮が本物を隠せず partial になる
  （以前は completed・指摘 0・未検査が空だった）。対照（囮なし）は completed で high の指摘 1 件。
- F3: 写した読み込みの区切り（gitleaks_skips.read_boundaries）をまたぐ秘密値を、実 Gitleaks が
  検出しないこと（区切りの前後に置いた値は検出する）。写しが実ツールと一致することの確認。
- I5: UTF-16・UTF-32 のテキストの秘密値を実 Gitleaks は検出せず、アダプターは wide_encoding の
  欠けにする。
- F4: 実 Trivy は requirements の -r・-c の先を読まず、アダプターは include_not_followed の
  欠けにする。
- I6: 実 Semgrep は .pyw・.py3・.PY・実行権限の無いシバン等を検査せず、アダプターは欠けにする。

秘密値は断片から合成した実在しない値（ADR-009）。
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters import gitleaks_skips, trivy
from aegis_adapters.base import ScanRequest
from aegis_adapters.containers import container_name, run_container
from aegis_adapters.gitleaks import GitleaksScanner
from aegis_adapters.semgrep import DockerRunner, SemgrepScanner
from aegis_adapters.trivy import TRIVY_IMAGE, DockerTrivyRunner, TrivyScanner
from aegis_api.db.models import AuditEvent
from aegis_core.states import RunStatus, ScannerRunStatus
from tests.contract.test_al099_scanner_gaps import (
    NOT_WIDE,
    SECRET_TEXT,
    WIDE,
    blank_lines,
    one_line,
    short_lines,
)
from tests.contract.test_gitleaks_trivy_gaps import TOKEN_LINE
from tests.integration.test_gitleaks_trivy_gaps_docker import (
    _found,
    _req,
    _write,
    needs_gitleaks,
    needs_trivy,
)
from tests.integration.test_scan_worker import Ctx, _setup
from tests.integration.test_semgrep_skips_docker import needs_image as needs_semgrep
from tests.repo_support import commit_raw_paths
from tests.trivy_fake_db import write_empty_db

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

REAL = b"import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"
DECOY = b"def run(cmd):\n    return cmd\n"
SECRET = TOKEN_LINE.split(b'"')[1]  # 合成の値（引用符の中）


# --- F2: 製品の検査 run -------------------------------------------------------------


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _final(c: Ctx, run_id: uuid.UUID) -> dict[str, object]:
    with c.db() as db:
        rows = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run_id)
            )
        ).all()
        return dict(json.loads(rows[-1].metadata_redacted))


def _scan_run(c: Ctx, files: dict[bytes, bytes], key: str):  # type: ignore[no-untyped-def]
    sha = commit_raw_paths(c.repo, files)
    run_id = c.start(key=key, sha=sha)
    run = c.execute(run_id, [SemgrepScanner(DockerRunner()), GitleaksScanner()])
    report = c.h.client.get(f"/api/v1/runs/{run_id}/report").json()
    return run, report, _final(c, run_id)


@needs_semgrep
@needs_gitleaks
@pytest.mark.parametrize("decoy", [b"app/x.py ", b"app\\x.py"])
def test_real_scan_run_with_name_collision_is_partial(ctx: Ctx, decoy: bytes) -> None:
    """AL-094 F2 の再現: 以前は completed・指摘 0・not_scanned が空（囮が本物を上書き）。"""

    run, report, final = _scan_run(ctx, {b"app/x.py": REAL, decoy: DECOY}, "idem-collision-1")
    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "snapshot_incomplete")
    assert final["coverage_gaps"] == ["path_collision:2"]
    assert report["findings"] == []  # 衝突したファイルはどちらも検査していない（欠けとして示す）
    (line,) = [n for n in report["not_scanned"] if "対象のコミット" in n]
    assert "同じ場所" in line and "2 件" in line


@needs_semgrep
@needs_gitleaks
def test_real_scan_run_control_without_decoy_completes(ctx: Ctx) -> None:
    """対照: 囮が無ければ completed、本物の high の指摘 1 件（AL-094 の対照と同じ）。"""

    run, report, final = _scan_run(ctx, {b"app/x.py": REAL}, "idem-control-1")
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)
    assert "coverage_gaps" not in final
    assert "scanner_coverage_gaps" not in final
    assert report["not_scanned"] == []
    assert [(f["severity"], f["category"]) for f in report["findings"]] == [("high", "input")]


@needs_semgrep
@needs_gitleaks
def test_real_scan_run_control_file_with_trailing_space_is_not_exported(ctx: Ctx) -> None:
    """AL-094 F2 の 3: `.gitleaksignore `・`.semgrepignore ` は書き出されない（以前は最上位に
    `.gitleaksignore`・`.semgrepignore` として書き出され、Gitleaks は control_file の欠けだった）。

    AL-121（G7-F7）: 書き出さなかったファイルの中身は秘密情報の検査を受けていないので、Gitleaks の
    withheld_control_file の欠けになり、run は completed にならない（以前は completed・欠けなし）。
    """

    run, report, final = _scan_run(
        ctx,
        {
            b"app/x.py": REAL,
            b".gitleaksignore ": b"/input/app/x.py:github-pat:1\n",
            b".semgrepignore ": b"app/\n",
        },
        "idem-control-file-1",
    )
    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "scan_incomplete")
    assert "coverage_gaps" not in final  # スナップショットの欠けではない（設計上の除外）
    assert final["scanner_coverage_gaps"] == ["gitleaks:withheld_control_file:2"]  # AL-121
    assert [(f["severity"], f["category"]) for f in report["findings"]] == [("high", "input")]


# --- F3: 読み込みの区切り（写しの確認） -------------------------------------------------


def _place(base: bytes, at: int) -> bytes:
    tok = b'"' + SECRET + b'"'
    return base[:at] + tok + base[at + len(tok) :]


@needs_gitleaks
def test_real_gitleaks_misses_secrets_straddling_the_copied_boundaries(tmp_path: Path) -> None:
    files: dict[str, bytes] = {}
    expect_found: set[str] = set()
    for kind, gen in (("one", one_line), ("short", short_lines), ("blank", blank_lines)):
        base = gen(400_000)
        for i, b in enumerate(gitleaks_skips.read_boundaries(base)[:4]):
            for label, at in (("straddle", b - 10), ("before", b - 200), ("after", b + 5)):
                data = _place(base, at)
                name = f"{kind}/b{i}_{label}.txt"
                files[name] = data
                straddles = any(
                    at < x < at + len(SECRET) + 2 for x in gitleaks_skips.read_boundaries(data)
                )
                if not straddles:
                    expect_found.add(name)
        assert gitleaks_skips.splits_a_line(base) is (kind != "blank")
    root = _write(tmp_path / "snap", files)
    r = GitleaksScanner().scan(_req(root))
    # 写しが「またぐ」とした位置だけ検出されない（one・short の各 4 件）
    assert _found(r) == expect_found
    assert len(files) - len(expect_found) == 8


# --- I5: UTF-16・UTF-32 ----------------------------------------------------------------


@needs_gitleaks
def test_real_gitleaks_misses_wide_text_and_adapter_records_gap(tmp_path: Path) -> None:
    files = {f"wide/{k}.cfg": v for k, v in WIDE.items()}
    scanned = {f"ok/{k}.cfg": v for k, v in NOT_WIDE.items() if SECRET in v}
    files.update(scanned)
    root = _write(tmp_path / "snap", files)
    r = GitleaksScanner().scan(_req(root))
    assert _found(r) == set(scanned)  # UTF-16・UTF-32 の秘密値は検出されない（実測）
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("wide_encoding", len(WIDE)),)
    assert SECRET_TEXT.encode() in files["ok/utf8.cfg"]


# --- F4: Trivy の -r・-c ---------------------------------------------------------------

INCLUDES = {
    "requirements.txt": b"-r base.txt\n-c constraints.txt\nrequests==2.19.0\n",
    "base.txt": b"flask==0.12\n",
    "constraints.txt": b"jinja2==2.10\n",
}


def _trivy_packages(tmp_path: Path, root: Path) -> dict[str, list[str]]:
    """同じ固定の引数に --list-all-pkgs だけを足して、Trivy が読んだパッケージを見る。"""

    cache = write_empty_db(tmp_path / "pkgs-cache")
    name = container_name("trivy")
    args = [*trivy._TRIVY_ARGS[:-1], "--list-all-pkgs", trivy._TRIVY_ARGS[-1]]
    cmd = ["docker", "run", "--rm", "--name", name, *trivy._HARDENING]
    cmd += ["-v", f"{root}:/input:ro", "-v", f"{cache}:/cache:ro", TRIVY_IMAGE, *args]
    proc = run_container(cmd, name, timeout=300)
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    return {
        res["Target"]: sorted(f"{p['Name']}=={p['Version']}" for p in res.get("Packages", []))
        for res in report.get("Results", [])
    }


@needs_trivy
def test_real_trivy_does_not_follow_includes_and_adapter_records_gap(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", INCLUDES)
    assert _trivy_packages(tmp_path, root) == {"requirements.txt": ["requests==2.19.0"]}
    cache = write_empty_db(tmp_path / "cache")
    r = TrivyScanner(db_cache_dir=cache, runner=DockerTrivyRunner()).scan(_req(root))
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("include_not_followed", 2),)


@needs_trivy
def test_real_trivy_requirements_without_includes_is_unchanged(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": b"requests==2.19.0\n"})
    cache = write_empty_db(tmp_path / "cache")
    r = TrivyScanner(db_cache_dir=cache, runner=DockerTrivyRunner()).scan(_req(root))
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


# --- I6: Semgrep が Python と見なさない名前 ---------------------------------------------

SHEBANG = b"#!/usr/bin/env python3\n" + REAL
I6_FILES: dict[str, tuple[bytes, int, bool]] = {
    # 名前 → (内容, 権限, 実 Semgrep が検査するか（実測）)
    "app/main.py": (REAL, 0o644, True),
    "bin/tool_exec": (SHEBANG, 0o755, True),
    "bin/tool_py": (b"#!/usr/bin/python\n" + REAL, 0o755, True),
    "bin/tool.sh": (SHEBANG, 0o755, True),
    "bin/tool_noexec": (SHEBANG, 0o644, False),
    "bin/tool_py311": (b"#!/usr/local/bin/python3.11 -u\n" + REAL, 0o755, False),
    "app/gui.pyw": (REAL, 0o644, False),
    "app/legacy.py3": (REAL, 0o644, False),
    "app/Upper.PY": (REAL, 0o644, False),
    "app/Mixed.Py": (REAL, 0o644, False),
    "app/stub.PYI": (REAL, 0o644, False),
}


@needs_semgrep
def test_real_semgrep_nonstandard_python_names_are_gaps(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {k: v for k, (v, _, _) in I6_FILES.items()})
    for rel, (_, mode, _) in I6_FILES.items():
        os.chmod(root / rel, mode)
    r = SemgrepScanner(DockerRunner(), wrapper_sinks=False).scan(
        ScanRequest(root, "python-static-v1", "p")
    )
    scanned = {rel for rel, (_, _, s) in I6_FILES.items() if s}
    assert {o.relative_path for o in r.observations} == scanned
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("nonstandard_python_name", len(I6_FILES) - len(scanned)),)


@needs_semgrep
def test_real_semgrep_control_is_unchanged(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {"app/main.py": REAL, "bin/run.sh": b"#!/bin/sh\necho hi\n", "README.md": b"# x\n"},
    )
    r = SemgrepScanner(DockerRunner(), wrapper_sinks=False).scan(
        ScanRequest(root, "python-static-v1", "p")
    )
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())
