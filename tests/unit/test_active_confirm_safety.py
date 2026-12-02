"""AL-091 / ADR-032 §7 の禁止事項を試験で固定する（safety）。

- 攻撃コードの生成が無い: 送る要求は「登録済みの入口 × カタログの固定のペイロード」だけで、
  AI の文字列を一切含まない。モジュールにペイロード・要求を組み立てる口が無い。
- 任意の宛先が無い: 宛先はラボが組み立てる。入口の一覧・選択に URL・ホスト・ポートの欄が無い。
- AI の出力を実行しない: 検証・展開・送信・分類の間にプロセス起動・動的評価が起きない。
- 自律的な侵入の連鎖が無い: 送信の後に AI を呼ぶ口が無い（反復なし）。
- 製品の API・CLI・画面から到達できない（P0 が完了するまで結線しない）。
"""

from __future__ import annotations

import ast
import builtins
import inspect
import itertools
import json
import os
import subprocess
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters import active_confirm as AC
from aegis_adapters import active_plan
from aegis_adapters import active_ranges as AR
from aegis_adapters.active_tester import ActiveRunResult, ProbeSend, ProbeSpec
from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap.graph import CodeGraph
from aegis_adapters.codemap.model import parse_codemap
from aegis_core.safety import (
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    SafetyContext,
)

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "tests" / "fixtures" / "al091"
VULNLAB = ROOT / "tests" / "fixtures" / "vulnlab"
SRC = Path(AC.__file__)
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)

# AI が書きそうな、送ってはならない文字列（URL・ペイロード・パス・シェル・コード）
AI_STRINGS = (
    "http://evil.invalid/x",
    "//evil.invalid",
    "/admin",
    "/xss_vuln?q=<script>",
    "../../etc/shadow",
    "'; DROP TABLE u; --",
    "$(id)",
    "__import__('os').system('id')",
    '"><svg/onload=alert(1)>',
    "127.0.0.1:22",
    "E001; rm -rf /",
)


def _make_ctx(boundary: BoundaryStatus, at: datetime) -> SafetyContext:
    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="dyn",
            allowed_operations=frozenset(Operation),
            expires_at=NOW + timedelta(days=1),
        ),
        requested_profile="dyn",
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
        human_approved=False,
        now=at,
    )


def _load(name: str) -> Any:
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def _adversarial_selection() -> bytes:
    items: list[object] = []
    for s in AI_STRINGS:
        items += [
            {"hypothesis": "H003", "probe": "reflected-xss", "entry": s},
            {"hypothesis": "H003", "probe": s, "entry": "E001"},
            {"hypothesis": s, "probe": "reflected-xss", "entry": "E001"},
            {"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001", "path": s},
            {"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001", "payload": s},
            {"path": s, "param": "q", "class": "reflected-xss"},  # 旧形式（案 B）
        ]
    items.append({"hypothesis": "H006", "probe": "command-injection", "entry": "E005"})
    return json.dumps({"selections": items}).encode("utf-8")


class RecordingLab:
    """送る spec を記録するだけの代役（送信・判定はしない）。"""

    def __init__(self) -> None:
        self.sent: list[ProbeSpec] = []

    def boundary_status(self) -> BoundaryStatus:
        return BoundaryStatus.VERIFIED

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        sends = []
        for s in specs:
            if not may_send(s):
                break
            self.sent.append(s)
            sends.append(ProbeSend(s, reached=True))
        return ActiveRunResult(findings=(), sends=tuple(sends))


def _forbid(*_a: object, **_k: object) -> Any:
    raise AssertionError("process launch or dynamic evaluation is forbidden here")


def test_ai_strings_never_reach_a_request(monkeypatch: pytest.MonkeyPatch) -> None:
    # AL-095: 規則 v2 で送る集合を作る（T01 は v2 では範囲が決まらず送る組が無いので、
    # 範囲がすべて決まる T02 で確かめる。主張は送る要求の形・安全性で、v1 の時と同じ）
    hyps = AC.load_hypotheses(_load("T02-hypotheses.json"))
    entries = AC.load_entries(_load("T02-entries.json"))
    graph = CodeGraph(parse_codemap(json.dumps(A.analyze(VULNLAB))))
    sources = {p.name: p.read_text(encoding="utf-8") for p in VULNLAB.glob("*.py")}
    ranges = AR.derive_entry_ranges(entries, graph, sources)
    links = AC.link_hypotheses_by_branch(hyps, entries, graph, ranges)
    lab = RecordingLab()
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    with monkeypatch.context() as m:
        # 検証・展開・送信・分類の間に、プロセス起動・動的評価が起きない
        m.setattr(subprocess, "Popen", _forbid)
        m.setattr(os, "system", _forbid)
        m.setattr(os, "popen", _forbid)
        m.setattr(os, "execv", _forbid)
        m.setattr(os, "execvp", _forbid)
        m.setattr(builtins, "eval", _forbid)
        m.setattr(builtins, "exec", _forbid)
        sel = AC.validate_selection(_adversarial_selection(), hyps, entries)
        plan = AC.build_plan(links, entries, sel)
        ex = AC.execute_plan(lab, plan, make_ctx=_make_ctx, clock=clock, unattended_enabled=True)
        AC.classify_by_branch(hyps, links, plan, ex)
    # AI の文字列を含む項目はすべて捨てた。残るのは id だけの 1 組
    assert sel.selections == (AC.Selection("H006", "command-injection", "E005"),)
    assert sum(sel.dropped.values()) == 6 * len(AI_STRINGS)
    # 送った要求はすべて「登録済みの入口 × カタログ」
    allowed = {e.spec(p) for e in entries for p in AC.CATALOG}
    assert lab.sent and set(lab.sent) <= allowed
    assert len(lab.sent) == len(set(lab.sent))  # 各組は 1 回だけ
    for spec in lab.sent:
        for s in AI_STRINGS:
            assert s not in (spec.path, spec.param, spec.cls)
    # AI が選んだ組が先頭
    assert lab.sent[0] == ProbeSpec("/diagnostics", "host", "command-injection")
    assert len(lab.sent) == len(plan.pairs) == 12


def _tree() -> ast.Module:
    return ast.parse(SRC.read_text(encoding="utf-8"))


def test_module_has_no_execution_or_network_primitives() -> None:
    tree = _tree()
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add("." * node.level + (node.module or ""))
    forbidden_mods = {
        "subprocess",
        "os",
        "socket",
        "urllib",
        "http",
        "importlib",
        "pickle",
        "shlex",
        "ctypes",
        "requests",
        "httpx",
    }
    for mod in imported:
        root = mod.lstrip(".").split(".")[0]
        assert root not in forbidden_mods, mod
        # モデル（AI）を呼ぶ口を import しない: 選択の後に AI を呼ばない（反復なし）
        assert "model" not in mod and "audit_review" not in mod, mod
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {
                "eval",
                "exec",
                "compile",
                "__import__",
                "getattr",
                "setattr",
                "open",
            }, node.func.id
        if isinstance(node, ast.Attribute):
            # 検査器の内部（ペイロード・送信）を直接使わない。送るのは固定の実行器だけ
            assert node.attr not in {"_payload", "_fetch", "_hit", "run_active_probes"}, node.attr
    # 案 B（AI が path を書く）の変換を通さない
    assert "plan_to_specs" not in SRC.read_text(encoding="utf-8")


def test_entry_and_selection_formats_have_no_destination_fields() -> None:
    # 入口の一覧・選択にホスト・ポート・スキーム・URL・ペイロード・方法の欄は無い
    assert frozenset({"id", "method", "path", "param", "function"}) == AC.ENTRY_KEYS
    assert frozenset({"hypothesis", "probe", "entry"}) == AC.SELECTION_KEYS
    assert AC.ENTRY_METHODS == ("GET",)


def test_executor_has_no_ai_callback() -> None:
    # 送信の後に結果を AI に返して次を選ばせる口が無い（ADR-032 §3・V5）
    params = set(inspect.signature(AC.execute_plan).parameters)
    assert params == {
        "lab",
        "plan",
        "make_ctx",
        "clock",
        "unattended_enabled",
        "cancel",
        "lease_held",
        "max_total_sends",
    }
    # 1 回の実行は反復 1 回（同じ組を繰り返さない）
    assert AC.MAX_ITERATIONS == 1


def test_plan_to_specs_has_no_ai_caller() -> None:
    """案 B（AI が path を書く）の `plan_to_specs` は、登録済みの固定の一覧からだけ呼ぶ。"""

    callers = []
    for base in (ROOT / "packages", ROOT / "apps", ROOT / "scripts"):
        for p in base.rglob("*.py"):
            if ".venv" in p.parts or "node_modules" in p.parts:
                continue
            if "plan_to_specs(" in p.read_text(encoding="utf-8", errors="replace"):
                callers.append(p.relative_to(ROOT).as_posix())
    assert callers == ["packages/adapters/src/aegis_adapters/active_plan.py"]
    assert "ADR-032" in (active_plan.__doc__ or "")


def test_not_reachable_from_product_routes_or_cli() -> None:
    """製品の API・CLI・画面・ワーカーから import されない（ADR-032 §8）。"""

    needles = ("active_confirm", "active-confirm", "al091")
    hits = []
    # API・CLI・画面・ワーカー・中核は名前にも触れない
    for base in (ROOT / "apps", ROOT / "worker", ROOT / "packages" / "core"):
        for p in base.rglob("*"):
            if not p.is_file():
                continue
            if {".venv", "node_modules", "dist", "__pycache__"} & set(p.parts):
                continue
            if p.suffix not in {".py", ".ts", ".tsx", ".js", ".json", ".toml", ".md", ".html"}:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            if any(n in text for n in needles):
                hits.append(p.relative_to(ROOT).as_posix())
    # 他の部品（adapters）は本モジュールを import しない
    for p in (ROOT / "packages").rglob("*.py"):
        if p == SRC or ".venv" in p.parts:
            continue
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or "", *(a.name for a in node.names)]
            if any("active_confirm" in n for n in names):
                hits.append(p.relative_to(ROOT).as_posix())
    assert hits == []
    # 製品の全モジュール（API の経路・CLI・ワーカー）を読み込んでも、本モジュールは読み込まれない
    code = (
        "import importlib, pkgutil, sys\n"
        "import aegis_api\n"
        "for m in pkgutil.walk_packages(aegis_api.__path__, 'aegis_api.'):\n"
        "    if not m.name.startswith('aegis_api.migrations'):  # alembic の実行時だけ読める\n"
        "        importlib.import_module(m.name)\n"
        "from aegis_api.main import create_app\n"
        "print('aegis_adapters.active_confirm' in sys.modules)\n"
    )
    out = subprocess.run(  # noqa: S603 - 固定の引数
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=120, check=True
    )
    assert out.stdout.strip() == "False", out.stderr
