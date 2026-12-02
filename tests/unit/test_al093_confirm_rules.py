"""AL-093: 能動検査による裏付けの判定規則 v2 の単体試験（ADR-032 の追記 AL-093）。

- 規則 1（結び付けの粒度）: 仮説は、その行が入口の「処理する範囲」（登録した関数の中の、その入口の
  パスでの振り分けの分岐）に入るときだけ、その入口に結び付く。範囲を機械的に決められない入口には
  結び付けず（関数の単位へ戻さない）、結び付く入口が無ければ unknown（``link_incomplete``）。
- 規則 2（上限）: 結び付く入口が 1 仮説あたりの上限（V6、10 件）で切られた仮説は refuted にせず、
  unknown（``entries_truncated``）にする。

合成のソース（試験の中で書く）と代役のラボだけを使う。Docker・ネットワーク・AI は使わない。

AL-095: v1 は製品のパッケージから除いた。v1 との対比は、評価用の v1 の写し
（scripts/al091_rules_v1.py）で行う。
"""

from __future__ import annotations

import ast
import importlib.util
import itertools
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from aegis_adapters import active_confirm as AC
from aegis_adapters import active_ranges as AR
from aegis_adapters.active_tester import ActiveFinding, ActiveRunResult, ProbeSend, ProbeSpec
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
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def _rules_v1() -> ModuleType:
    """評価用の v1 の写し（scripts/ にだけある。製品のパッケージからは呼べない）。"""

    name = "al091_rules_v1"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


V1 = _rules_v1()

# 1 つの関数がすべての経路を振り分ける（AL-091 の T01・T02 と同じ形）
DISPATCH = """\
def handle(path, q):
    if path == "/a":
        return "A" + q
    elif path == "/b":
        return "B" + q
    elif path in ("/c", "/d"):
        return helper(q)
    return ""


def helper(q):
    return q
"""


@dataclass
class App:
    graph: CodeGraph
    sources: dict[str, str]


def _app(tmp_path: Path, source: str, name: str = "svc.py") -> App:
    (tmp_path / name).write_text(source, encoding="utf-8")
    graph = CodeGraph(parse_codemap(json.dumps(A.analyze(tmp_path))))
    return App(graph, {name: source})


def _entries(paths: Sequence[str], qual: str = "handle", file: str = "svc.py") -> Any:
    return AC.load_entries(
        {
            "format": "aegis-active-entries-v1",
            "target": "T",
            "entries": [
                {
                    "id": f"E{i:03d}",
                    "method": "GET",
                    "path": p,
                    "param": "q",
                    "function": {"file": file, "qual": qual},
                }
                for i, p in enumerate(paths, 1)
            ],
        }
    )


def _hyps(lines: Sequence[int], cls: str = "xss", file: str = "svc.py") -> Any:
    return AC.load_hypotheses(
        {
            "format": "aegis-al091-hypotheses-v1",
            "target": "T",
            "hypotheses": [
                {"id": f"H{i:03d}", "class": cls, "file": file, "line": line}
                for i, line in enumerate(lines, 1)
            ],
        }
    )


def _links(app: App, entries: Any, hyps: Any) -> dict[str, AC.HypothesisLink]:
    ranges = AR.derive_entry_ranges(entries, app.graph, app.sources)
    return AC.link_hypotheses_by_branch(hyps, entries, app.graph, ranges)


# --- 規則 1: 入口ごとの処理する範囲（振り分けの分岐） ------------------------------------------


def test_ranges_are_the_branch_of_each_route(tmp_path: Path) -> None:
    app = _app(tmp_path, DISPATCH)
    entries = _entries(["/a", "/b", "/c", "/d"])
    ranges = AR.derive_entry_ranges(entries, app.graph, app.sources)
    assert {k: (r.file, r.start, r.end, r.reason) for k, r in ranges.items()} == {
        "E001": ("svc.py", 3, 3, None),
        "E002": ("svc.py", 5, 5, None),
        "E003": ("svc.py", 7, 7, None),
        "E004": ("svc.py", 7, 7, None),
    }
    assert all(r.determined for r in ranges.values())


def test_hypothesis_links_only_to_the_entry_whose_branch_holds_it(tmp_path: Path) -> None:
    app = _app(tmp_path, DISPATCH)
    entries = _entries(["/a", "/b", "/c", "/d"])
    hyps = _hyps([3, 5, 7, 12, 8, 2])
    links = _links(app, entries, hyps)
    assert links["H001"].status == AC.LINKED and links["H001"].linked == ("E001",)
    assert links["H002"].linked == ("E002",)
    assert links["H003"].linked == ("E003", "E004")  # 2 つの経路が同じ分岐を共有
    for hid in ("H001", "H002", "H003"):
        assert links[hid].truncated is False and links[hid].partial is False
    # 呼び出し先（helper）・分岐の後の共通の行・条件の行は、どの入口の範囲にも入らない。
    # 関数の単位の結び付けへは戻さず、結び付けない（地図では入口から届くので link_incomplete）
    for hid in ("H004", "H005", "H006"):
        assert links[hid].status == AC.LINK_INCOMPLETE and links[hid].linked == ()
    # 対比: AL-091 の規則（v1、関数の単位）は、振り分け関数の中の仮説を全入口に結び付けていた
    v1 = V1.link_hypotheses(hyps, entries, app.graph)
    assert v1["H001"].linked == ("E001", "E002", "E003", "E004")


def test_not_reachable_hypothesis_is_no_linked_entry(tmp_path: Path) -> None:
    src = DISPATCH + "\n\ndef unrelated(q):\n    return q\n"
    app = _app(tmp_path, src)
    entries = _entries(["/a"])
    links = _links(app, entries, _hyps([16]))
    assert links["H001"].status == AC.NO_LINKED_ENTRY


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        # 振り分けの変数を書き換える（正規化・別の経路への付け替え）: どの分岐が動くか決められない
        (
            'def handle(path, q):\n    path = path.rstrip("/")\n'
            '    if path == "/a":\n        return q\n    elif path == "/b":\n        return q\n',
            "dispatch_rebound",
        ),
        (
            'def handle(path, q):\n    if q:\n        path = "/b"\n'
            '    if path == "/a":\n        return q\n    elif path == "/b":\n        return q\n',
            "dispatch_rebound",
        ),
        # 前の条件が「この入口のパスでは偽」と決められない（呼び出し・別の形の比較）
        (
            'def handle(path, q):\n    if path.startswith("/x"):\n        return q\n'
            '    elif path == "/a":\n        return q\n    elif path == "/b":\n        return q\n',
            "undecidable_test",
        ),
        (
            'def handle(path, q):\n    if path != "/z":\n        return q\n'
            '    elif path == "/a":\n        return q\n    elif path == "/b":\n        return q\n',
            "undecidable_test",
        ),
        # 振り分けの前に抜け得る文がある
        (
            'def handle(path, q):\n    if not q:\n        return ""\n'
            '    if path == "/a":\n        return q\n    elif path == "/b":\n        return q\n',
            "early_exit",
        ),
        # 比べているのが仮引数でない
        (
            "def handle(req, q):\n    route = req\n"
            '    if route == "/a":\n        return q\n    elif route == "/b":\n        return q\n',
            "dispatch_not_param",
        ),
        # 同じパスを比べる箇所が 2 つ
        (
            'def handle(path, q):\n    if path == "/a":\n        q = q + q\n'
            '    if path == "/a":\n        return q\n    elif path == "/b":\n        return q\n',
            "ambiguous_branch",
        ),
        # 関数の直下の if/elif の連鎖でない
        (
            "def handle(path, q):\n    for _ in range(1):\n"
            '        if path == "/a":\n            return q\n        elif path == "/b":\n'
            "            return q\n",
            "not_top_level",
        ),
        # この入口のパスの分岐が無い
        (
            'def handle(path, q):\n    if path == "/b":\n        return q\n    return q\n',
            "no_branch",
        ),
    ],
)
def test_undetermined_range_never_falls_back_to_function_level(
    tmp_path: Path, source: str, reason: str
) -> None:
    app = _app(tmp_path, source)
    entries = _entries(["/a"])
    ranges = AR.derive_entry_ranges(entries, app.graph, app.sources)
    assert ranges["E001"].reason == reason and not ranges["E001"].determined
    assert reason in AR.RANGE_REASONS
    # 関数の中のどの行の仮説も、この入口に結び付かない（v1 なら結び付いた）
    n_lines = len(source.splitlines())
    hyps = _hyps(range(2, n_lines + 1))
    links = AC.link_hypotheses_by_branch(hyps, entries, app.graph, ranges)
    v1 = V1.link_hypotheses(hyps, entries, app.graph)
    assert any(v1[h].status == AC.LINKED for h in v1)
    for link in links.values():
        assert link.linked == () and link.planned == ()
        assert link.status == AC.LINK_INCOMPLETE


def test_ranges_need_matching_source(tmp_path: Path) -> None:
    app = _app(tmp_path, DISPATCH)
    entries = _entries(["/a"])
    assert AR.derive_entry_ranges(entries, app.graph, {})["E001"].reason == "source_missing"
    # 地図を作ったソースと行数の違うソースは使わない
    other = {"svc.py": DISPATCH + "\n# extra\n"}
    assert AR.derive_entry_ranges(entries, app.graph, other)["E001"].reason == "source_missing"
    no_fn = AC.load_entries(
        {
            "format": "aegis-active-entries-v1",
            "target": "T",
            "entries": [
                {"id": "E001", "method": "GET", "path": "/a", "param": "q", "function": None}
            ],
        }
    )
    assert AR.derive_entry_ranges(no_fn, app.graph, app.sources)["E001"].reason == "no_function"


def test_ranges_must_cover_every_entry(tmp_path: Path) -> None:
    app = _app(tmp_path, DISPATCH)
    entries = _entries(["/a", "/b"])
    ranges = AR.derive_entry_ranges(entries[:1], app.graph, app.sources)
    with pytest.raises(ValueError):
        AC.link_hypotheses_by_branch(_hyps([3]), entries, app.graph, ranges)


def test_undetermined_sibling_blocks_refuted_but_not_confirmed(tmp_path: Path) -> None:
    # /e は分岐が無い（範囲を決められない）が、同じ関数を登録している: 関数の中のどこを通るか
    # 分からないので、/a の分岐の仮説を「結び付く入口すべてに送った」とは言えない
    app = _app(tmp_path, DISPATCH)
    entries = _entries(["/a", "/e"])
    hyps = _hyps([3])
    links = _links(app, entries, hyps)
    assert links["H001"].linked == ("E001",) and links["H001"].partial is True
    out = _classify(hyps, links, entries, ScriptedLab())
    assert (out["H001"].outcome, out["H001"].reason) == (AC.UNKNOWN, "link_incomplete")
    hit = ScriptedLab(hits={ProbeSpec("/a", "q", "reflected-xss"): "reflected"})
    assert _classify(hyps, links, entries, hit)["H001"].outcome == AC.CONFIRMED


# --- 規則 2: 上限で切った入口は unknown（entries_truncated） --------------------------------


@dataclass
class ScriptedLab:
    """送った spec を記録し、決めた結果を返す代役のラボ（送信はしない）。"""

    hits: dict[ProbeSpec, str] = field(default_factory=dict)
    sent: list[ProbeSpec] = field(default_factory=list)

    def boundary_status(self) -> BoundaryStatus:
        return BoundaryStatus.VERIFIED

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        sends: list[ProbeSend] = []
        findings: list[ActiveFinding] = []
        for s in specs:
            if not may_send(s):
                break
            self.sent.append(s)
            sends.append(ProbeSend(s, reached=True))
            if s in self.hits:
                findings.append(ActiveFinding(s.path, s.param, s.cls, self.hits[s]))
        return ActiveRunResult(findings=tuple(findings), sends=tuple(sends))


def _ctx(boundary: BoundaryStatus, at: datetime) -> SafetyContext:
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


def _execute(
    links: dict[str, AC.HypothesisLink], entries: Any, lab: ScriptedLab
) -> tuple[AC.SendPlan, AC.Execution]:
    plan = AC.build_plan(links, entries)
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    ex = AC.execute_plan(lab, plan, make_ctx=_ctx, clock=clock, unattended_enabled=True)
    assert ex.completed
    return plan, ex


def _classify(
    hyps: Any, links: dict[str, AC.HypothesisLink], entries: Any, lab: ScriptedLab
) -> dict[str, AC.Outcome]:
    plan, ex = _execute(links, entries, lab)
    return AC.classify_by_branch(hyps, links, plan, ex)


ELEVEN = [f"/p{i:02d}" for i in range(1, 12)]
SHARED = (
    "def handle(path, q):\n    if path in ("
    + ", ".join(f'"{p}"' for p in ELEVEN)
    + "):\n        return q\n    return ''\n"
)


def test_truncated_entries_are_unknown_not_refuted(tmp_path: Path) -> None:
    app = _app(tmp_path, SHARED)
    entries = _entries(ELEVEN)
    hyps = _hyps([3])
    links = _links(app, entries, hyps)
    link = links["H001"]
    assert len(link.linked) == 11 and len(link.planned) == AC.MAX_ENTRIES_PER_HYPOTHESIS
    assert link.truncated is True
    # 成立なし: 送ったのは先頭 10 件だけ。v1 は refuted にしていた（AL-091 の誤った反証の原因）
    lab = ScriptedLab()
    plan, ex = _execute(links, entries, lab)
    assert len(lab.sent) == 10 and ProbeSpec("/p11", "q", "reflected-xss") not in lab.sent
    assert V1.classify(hyps, links, plan, ex)["H001"].outcome == AC.REFUTED
    out = AC.classify_by_branch(hyps, links, plan, ex)["H001"]
    assert (out.outcome, out.reason) == (AC.UNKNOWN, "entries_truncated")
    assert out.entries_truncated is True
    assert "entries_truncated" in AC.UNKNOWN_REASONS


def test_truncated_hit_in_planned_entries_is_still_confirmed(tmp_path: Path) -> None:
    app = _app(tmp_path, SHARED)
    entries = _entries(ELEVEN)
    hyps = _hyps([3])
    links = _links(app, entries, hyps)
    lab = ScriptedLab(hits={ProbeSpec("/p02", "q", "reflected-xss"): "reflected"})
    out = _classify(hyps, links, entries, lab)["H001"]
    assert out.outcome == AC.CONFIRMED and out.hit_entries == ("E002",)
    # 脆弱な入口が上限の外（送らなかった）なら、成立なしでも refuted にしない
    lab = ScriptedLab(hits={ProbeSpec("/p11", "q", "reflected-xss"): "reflected"})
    out = _classify(hyps, links, entries, lab)["H001"]
    assert (out.outcome, out.reason) == (AC.UNKNOWN, "entries_truncated")


def test_link_incomplete_is_not_reported_as_hit_unlinked(tmp_path: Path) -> None:
    # 範囲を決められない仮説は、別の入口で同じ項目が成立しても link_incomplete のまま
    app = _app(tmp_path, DISPATCH)
    entries = _entries(["/a", "/b"])
    hyps = _hyps([12, 3])  # helper の中（決められない）と /a の分岐
    links = _links(app, entries, hyps)
    lab = ScriptedLab(hits={ProbeSpec("/a", "q", "reflected-xss"): "reflected"})
    out = _classify(hyps, links, entries, lab)
    assert (out["H001"].outcome, out["H001"].reason) == (AC.UNKNOWN, "link_incomplete")
    assert out["H002"].outcome == AC.CONFIRMED


def test_unchanged_refuted_when_all_linked_entries_were_sent(tmp_path: Path) -> None:
    app = _app(tmp_path, DISPATCH)
    entries = _entries(["/a", "/b", "/c", "/d"])
    hyps = _hyps([3, 7])
    links = _links(app, entries, hyps)
    out = _classify(hyps, links, entries, ScriptedLab())
    assert out["H001"].outcome == AC.REFUTED and out["H002"].outcome == AC.REFUTED
    for o in out.values():
        assert o.outcome in {AC.CONFIRMED, AC.REFUTED, AC.UNKNOWN}
        assert o.reason is None or o.reason in AC.UNKNOWN_REASONS


# --- 安全: 範囲の導出は構文木を読むだけ -------------------------------------------------------


def test_ranges_module_has_no_execution_or_network_primitives() -> None:
    src = Path(AR.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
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
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name.split(".")[0] not in forbidden_mods, a.name
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in forbidden_mods, node.module
            assert "model" not in (node.module or "") or node.module == "codemap.model"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {
                "eval",
                "exec",
                "compile",
                "__import__",
                "getattr",
                "setattr",
                "open",
            }, node.func.id
        elif isinstance(node, ast.Attribute):
            # 構文木の literal_eval も使わない（値は Constant の比較だけで決める）
            assert node.attr not in {"literal_eval", "run_active_probes", "_payload"}, node.attr


def test_ranges_module_is_not_reachable_from_product() -> None:
    needles = ("active_ranges", "link_hypotheses_by_branch", "classify_by_branch")
    hits = []
    for base in (ROOT / "apps", ROOT / "worker", ROOT / "packages" / "core"):
        for p in base.rglob("*.py"):
            if {".venv", "node_modules", "__pycache__"} & set(p.parts):
                continue
            if any(n in p.read_text(encoding="utf-8", errors="replace") for n in needles):
                hits.append(p.relative_to(ROOT).as_posix())
    users = []
    for p in (ROOT / "packages").rglob("*.py"):
        if ".venv" in p.parts:
            continue
        if "active_ranges" in p.read_text(encoding="utf-8", errors="replace"):
            users.append(p.relative_to(ROOT).as_posix())
    assert hits == []
    # 使うのは active_confirm だけ（自分自身を除く）
    assert set(users) - {"packages/adapters/src/aegis_adapters/active_ranges.py"} == {
        "packages/adapters/src/aegis_adapters/active_confirm.py"
    }
