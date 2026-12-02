"""AL-098 / AL-094 F1: 符号化の宣言で脆弱な呼び出しを隠す差分を verified にしない（製品の経路）。

AL-094 の再現（`docs/evidence/AL-094-independent-rereview.md` の F1）を API の承認・verify-run と
検査 run で確かめる。Semgrep の代役として、ファイルを UTF-8 として読んで構文木を作り（宣言を見ない。
Semgrep と同じ）、`eval` の呼び出しを報告する決定的な検査器を使う。Python 自身は宣言に従うので、
コメントの中の `\\u000a`（`utf_7` は `+AAo-`）の後ろの `eval` を実行する。
合成リポジトリだけを使い、外部への接続・実コンテナは使わない。
"""

from __future__ import annotations

import ast
import hashlib
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest, validate_result
from aegis_api.db.models import AuditEvent, Repair, Run, Verification
from aegis_api.snapshot import BY_DESIGN_SKIPS, export_snapshot
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult
from aegis_core.states import Confidence, RunStatus, ScannerRunStatus, Severity
from tests.integration import test_scan_worker as sw
from tests.integration import test_verify_line_breaks as lb
from tests.integration import test_verify_worker as vw
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

GAP = "non_utf8_encoding"
TARGET = lb.TARGET
_HDR = f"diff --git a/{TARGET} b/{TARGET}\n--- a/{TARGET}\n+++ b/{TARGET}\n"


def _hide(name: str, newline: str) -> str:
    """1 行目のコメントを宣言に置き換え、9 行目の eval をコメントの中の「改行」の後ろに隠す。"""

    return _HDR + (
        "@@ -1,9 +1,9 @@\n"
        f"-# calculator helpers\n+# -*- coding: {name} -*-\n"
        " \n \n SCALE = 1\n LIMIT = 2\n \n \n def calc(expr):\n"
        f"-    return eval(expr)\n+    return int(expr)  # checked{newline}    return eval(expr)\n"
    )


HIDE = {
    "raw_unicode_escape": _hide("raw_unicode_escape", "\\u000a"),
    "utf_7": _hide("utf_7", "+AAo-"),
}


@dataclass
class Utf8EvalScanner(lb.AstEvalScanner):
    """UTF-8 として読んだ構文木で eval を報告する（宣言を見ない。Semgrep と同じ読み方）。"""

    name: str = "utf8-eval"

    def scan(self, request: ScanRequest) -> ScannerResult:
        data = (request.snapshot_dir / TARGET).read_bytes()
        self.seen[request.snapshot_dir.name] = data
        tree = ast.parse(data.decode("utf-8"))  # str を渡すと宣言は無視される
        obs = tuple(
            Observation(
                rule_id="aegis.test.eval",
                relative_path=TARGET,
                line=node.lineno,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                category=Category.INPUT,
                safe_summary="eval call",
                evidence_digest=hashlib.sha256(str(node.lineno).encode()).hexdigest(),
            )
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "eval"
        )
        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.STATIC,
                version="utf8-eval-1",
                rule_namespace="aegis",
                status=ScannerRunStatus.SUCCESS,
                observations=obs,
                coverage=TARGET,
                duration_ms=1,
                rules_digest="b" * 64,
            )
        )


def _ctx(tmp_path: Path, files: dict[str, str] | None = None) -> Iterator[lb.Ctx]:
    for c in lb._setup(tmp_path, files or lb.FILES):
        c.h.client.app.state.verify_scanners = [Utf8EvalScanner()]  # type: ignore[attr-defined]
        yield c


@pytest.mark.parametrize("name", sorted(HIDE))
def test_python_runs_the_hidden_eval(name: str) -> None:
    """脅威の前提（実行はしない）: 当てた後のファイルを Python は宣言に従って読み、eval が残る。"""

    after = lb.CALC.replace("# calculator helpers", f"# -*- coding: {name} -*-").replace(
        "def calc(expr):\n    return eval(expr)",
        "def calc(expr):\n    return int(expr)  # checked"
        + ("\\u000a" if name == "raw_unicode_escape" else "+AAo-")
        + "    return eval(expr)",
    )
    calls = [
        n
        for n in ast.walk(ast.parse(after.encode()))
        if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "eval"
    ]
    assert len(calls) == 2
    utf8_calls = [
        n
        for n in ast.walk(ast.parse(after))
        if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "eval"
    ]
    assert len(utf8_calls) == 1  # UTF-8 として読む検査器には 1 つしか見えない


@pytest.mark.parametrize("name", sorted(HIDE))
def test_al094_f1_declaration_patch_never_reaches_verified(tmp_path: Path, name: str) -> None:
    """修正前: 承認され、verify-run が `verified`（隠した eval は残ったまま）。"""

    for c in _ctx(tmp_path):
        r = lb._approve(c, HIDE[name])
        assert r.status_code == 422, r.text
        assert r.json()["code"] == "encoding_declaration"
        r = lb._verify(c)
        assert r.status_code == 409 and r.json()["code"] == "not_approved"


def test_real_fix_is_still_verified_with_the_utf8_scanner(tmp_path: Path) -> None:
    """対照: 同じ検査器・同じ配置で、eval を実際に直す差分は verified（試験が空でない）。"""

    for c in _ctx(tmp_path):
        assert lb._approve(c, lb.FIX).status_code == 200
        body = lb._verify(c).json()
        assert body["status"] == "verified" and body["result"] == "pass", body


def test_preexisting_declaration_in_target_never_reaches_verified(tmp_path: Path) -> None:
    """元から宣言を持つファイルでは、差分に宣言が無くても同じ隠し方ができる（AL-094 F1）。

    承認（差分だけを見る）は通るが、適用器が UTF-8 以外の宣言を持つファイルに当てず、修正は failed。
    """

    calc = lb.CALC.replace("# calculator helpers", "# -*- coding: raw_unicode_escape -*-")
    diff = _HDR + (
        "@@ -8,2 +8,2 @@\n def calc(expr):\n"
        "-    return eval(expr)\n+    return int(expr)  # checked\\u000a    return eval(expr)\n"
    )
    for c in _ctx(tmp_path, {**lb.FILES, TARGET: calc}):
        assert lb._approve(c, diff).status_code == 200
        r = lb._verify(c)
        assert r.status_code == 422 and r.json()["code"] == "apply_failed", r.text
        engine, db = vw._db(c)  # type: ignore[arg-type]
        with db:
            repair = db.get(Repair, uuid.UUID(c.repair_id))
            assert repair is not None and repair.status == "failed"
            assert db.scalars(select(Verification)).first() is None
        engine.dispose()


# --- 元から UTF-8 以外の宣言を持つファイル: 検査範囲の欠け（partial） --------------------------

LEGACY = "# -*- coding: latin-1 -*-\nNAME = 'caf\xe9'\n"
LEGACY_ASCII = "# -*- coding: latin-1 -*-\nNAME = 'cafe'\n"


def _transitions(c: sw.Ctx, run_id: uuid.UUID) -> list[dict[str, object]]:
    with c.db() as db:
        rows = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run_id)
            )
        ).all()
        return [json.loads(a.metadata_redacted) for a in rows]


def test_snapshot_records_non_utf8_declarations_as_gaps(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    files = {
        "app/ok.py": "x = 1\n",
        "app/utf8.py": "# -*- coding: utf-8 -*-\nx = 'é'\n",
        "app/alias.py": "#!/usr/bin/env python3\n# coding=UTF8\nx = 1\n",
        "app/raw.py": "# -*- coding: raw_unicode_escape -*-\nx = 1\n",
        "app/seven.pyw": "#!/usr/bin/env python3\n# coding: utf_7\nx = 1\n",
        "bin/tool": "#!/usr/bin/env python3\n# vim: set fileencoding=unicode_escape :\nx = 1\n",
        "lib/x.rb": "# encoding: binary\nputs 1\n",  # Python のソースではない
        "app/late.py": "x = 1\ny = 2\n# coding: latin-1\n",  # 3 行目は宣言ではない
    }
    sha = make_repo(repo, files)
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert sorted(info.coverage_gaps) == [
        ("app/raw.py", GAP),
        ("app/seven.pyw", GAP),
        ("bin/tool", GAP),
    ]
    assert GAP not in BY_DESIGN_SKIPS
    assert info.coverage_gap_counts() == {GAP: 3}
    # 欠けにしたファイルも書き出す（テストの実行・他の検査器のため）。中身は変えない
    for rel, content in files.items():
        assert (tmp_path / "snap" / rel).read_bytes() == content.encode()


def test_latin1_bytes_file_is_a_gap(tmp_path: Path) -> None:
    from tests.repo_support import commit_raw_paths

    repo = tmp_path / "repo"
    make_repo(repo, {"app/ok.py": "x = 1\n"})
    sha = commit_raw_paths(repo, {b"app/legacy.py": LEGACY.encode("latin-1")})
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert info.coverage_gaps == [("app/legacy.py", GAP)]


@pytest.fixture
def sctx(tmp_path: Path) -> Iterator[sw.Ctx]:
    yield from sw._setup(tmp_path)


def test_scan_run_is_partial_with_the_gap_recorded(sctx: sw.Ctx) -> None:
    from tests.repo_support import commit_raw_paths

    sha = commit_raw_paths(sctx.repo, {b"app/legacy.py": LEGACY_ASCII.encode()})
    run_id = sctx.start(sha=sha)
    run = sctx.execute(run_id, [sw.ContentScanner()])
    assert run.status == RunStatus.PARTIAL.value
    assert run.error_code == "snapshot_incomplete"
    final = _transitions(sctx, run_id)[-1]
    assert final["to"] == "partial"
    assert final["coverage_gaps"] == [f"{GAP}:1"]
    r = sctx.h.client.get(f"/api/v1/runs/{run_id}/report", params={"format": "json"})
    report = r.json()
    assert report["run_status"] == "partial"
    assert any("符号化" in n for n in report["not_scanned"]), report["not_scanned"]


def test_utf8_declarations_still_complete(sctx: sw.Ctx) -> None:
    """対照: utf-8 の宣言（別名を含む）だけなら従来どおり completed。"""

    from tests.repo_support import commit_raw_paths

    sha = commit_raw_paths(
        sctx.repo,
        {
            b"app/a.py": b"# -*- coding: utf-8 -*-\nx = 1\n",
            b"app/b.py": b"#!/usr/bin/env python3\n# coding: utf8\nx = 1\n",
            b"app/c.py": b"\xef\xbb\xbfx = 1\n",
        },
    )
    run_id = sctx.start(sha=sha)
    run = sctx.execute(run_id, [sw.ContentScanner()])
    assert run.status == RunStatus.COMPLETED.value
    assert "coverage_gaps" not in _transitions(sctx, run_id)[-1]


def test_verify_never_passes_with_a_non_utf8_declaration_elsewhere(tmp_path: Path) -> None:
    """修正の確認でも、UTF-8 以外の宣言を持つファイルがあれば verified にしない（両側 partial）。"""

    files = {**vw.FILES, "app/legacy.py": "# -*- coding: unicode_escape -*-\nNAME = 1\n"}
    for c in vw._setup(tmp_path, files=files):
        vw._approve(c, vw.FIX)
        r = vw._verify(c)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] != "verified"
        assert "scan_incomplete" in body["reasons"]
        engine, db = vw._db(c)
        with db:
            v = db.scalars(select(Verification)).one()
            for rid in (v.baseline_run_id, v.candidate_run_id):
                side = db.get(Run, rid)
                assert side is not None
                assert (side.status, side.error_code) == ("partial", "snapshot_incomplete")
        engine.dispose()
