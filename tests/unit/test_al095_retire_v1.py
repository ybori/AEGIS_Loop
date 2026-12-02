"""AL-095: 能動検査の判定規則 v1 の廃止（製品のパッケージは v2 だけ）。

- 製品のパッケージ（apps/・packages/）は v1 の結び付け・分類（``link_hypotheses``・``classify``、
  関数の単位の結び付け、上限で切った入口でも refuted）を定義も import もしない（構文木の走査と、
  実際に import した結果の両方で確かめる）。
- v1 の写しは評価用の ``scripts/al091_rules_v1.py`` にだけあり、AL-091 の記録を送り直さずに、
  記録の v1 の分類・件数をそのまま再現する（``scripts/al091_confirm.py rescore``）。同じ再判定が
  AL-093 の v2 の件数も同じに出す（記録した出力と 1 バイトも違わない）。
- v2 の分類は、AL-093 で採用した定義（v1 の分類に 3 つの規則を足したもの）と同じ結果を出す
  （v1 を除くために書き直したが、意味は変えていない）。

固定の合成フィクスチャと記録データ（docs/evidence/data）だけを使う。Docker・ネットワーク・AI は
使わない。
"""

from __future__ import annotations

import ast
import importlib.util
import itertools
import json
import subprocess
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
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
DATA = ROOT / "docs" / "evidence" / "data"
FIX = ROOT / "tests" / "fixtures" / "al091"
VULNLAB = ROOT / "tests" / "fixtures" / "vulnlab"
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
RECORDS = ("T01-D", "T01-C-a1", "T02-D", "T02-C-a1")

PRODUCT_DIRS = (ROOT / "apps", ROOT / "packages")
V1_NAMES = frozenset({"link_hypotheses", "classify", "RULES_V1"})
V1_RULES_ID = "aegis-confirm-rules-v1"
V1_LINK_PARAMS = ("hypotheses", "entries", "graph")
CLASSIFY_PARAMS = ("hypotheses", "links", "plan", "execution")


def _load(name: str) -> ModuleType:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def S() -> ModuleType:
    return _load("al091_confirm")


@pytest.fixture(scope="module")
def V1() -> ModuleType:
    return _load("al091_rules_v1")


def _product_files() -> Iterator[Path]:
    for base in PRODUCT_DIRS:
        for p in sorted(base.rglob("*.py")):
            if {".venv", "node_modules", "__pycache__", "dist"} & set(p.relative_to(ROOT).parts):
                continue
            yield p


# --- 製品のパッケージに v1 が無い（構文木の走査） ----------------------------------------------


def _params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    a = fn.args
    return tuple(x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs))


def test_no_product_module_defines_or_imports_v1_rules() -> None:
    files = list(_product_files())
    assert any(p.name == "active_confirm.py" for p in files)  # 走査の対象に入っている
    hits: list[str] = []
    for p in files:
        rel = p.relative_to(ROOT).as_posix()
        text = p.read_text(encoding="utf-8")
        if V1_RULES_ID in text:
            hits.append(f"{rel}: v1 rules id")
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                params = _params(node)
                # v1 の名前（gitleaks_skips.classify(root) のような無関係の同名は、引数で区別する）
                if node.name == "link_hypotheses" or (
                    node.name == "classify" and params == CLASSIFY_PARAMS
                ):
                    hits.append(f"{rel}: def {node.name}")
                # 名前を変えた v1 の結び付け（範囲を受け取らない、関数の単位の結び付け）
                if params == V1_LINK_PARAMS and "link" in node.name:
                    hits.append(f"{rel}: v1-shaped linker {node.name}")
                # 分類の形の関数は v2 の classify_by_branch だけ
                if params == CLASSIFY_PARAMS and node.name != "classify_by_branch":
                    hits.append(f"{rel}: classifier {node.name}")
            elif isinstance(node, ast.Assign | ast.AnnAssign):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name) and t.id == "RULES_V1":
                        hits.append(f"{rel}: RULES_V1")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if "al091" in mod:
                    hits.append(f"{rel}: from {mod}")
                if "active_confirm" in mod or any(a.name == "active_confirm" for a in node.names):
                    hits += [f"{rel}: import {a.name}" for a in node.names if a.name in V1_NAMES]
            elif isinstance(node, ast.Import):
                hits += [f"{rel}: import {a.name}" for a in node.names if "al091" in a.name]
            elif isinstance(node, ast.Attribute) and node.attr in {"link_hypotheses", "RULES_V1"}:
                hits.append(f"{rel}: .{node.attr}")
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "classify"
                and len(node.args) == len(CLASSIFY_PARAMS)
            ):
                hits.append(f"{rel}: .classify(4 args)")
    assert hits == []


def test_v2_classifier_does_not_delegate_to_another_classifier() -> None:
    """``classify_by_branch`` は自分で判定する（v1 の分類を呼んで後から直す形にしない）。"""

    tree = ast.parse(Path(AC.__file__).read_text(encoding="utf-8"))
    fn = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef) and n.name == "classify_by_branch"
    )
    called = {
        n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", "")
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
    }
    assert not {"classify", "link_hypotheses", "replace"} & called
    # 規則 2 と partial は分類の中にある
    src = ast.get_source_segment(Path(AC.__file__).read_text(encoding="utf-8"), fn) or ""
    assert "link.truncated" in src and "ENTRIES_TRUNCATED" in src and "link.partial" in src


# --- 製品のパッケージから v1 を呼べない（実際に import して確かめる） ------------------------


def test_v1_rules_are_not_reachable_by_import() -> None:
    assert not {n for n in V1_NAMES if hasattr(AC, n)}
    with pytest.raises(ImportError):
        from aegis_adapters.active_confirm import link_hypotheses  # noqa: F401
    with pytest.raises(ImportError):
        from aegis_adapters.active_confirm import classify  # noqa: F401
    # 製品の全モジュールを読み込んでも、v1 の写しは読み込まれず、v1 の名前の関数も無い。
    # 製品の import の経路（sys.path）からは scripts/ の写しを探せない
    code = (
        "import importlib, importlib.util, inspect, pkgutil, sys\n"
        "bad = []\n"
        "for pkg in ('aegis_core', 'aegis_adapters', 'aegis_api'):\n"
        "    root = importlib.import_module(pkg)\n"
        "    names = [pkg] + [m.name for m in pkgutil.walk_packages(root.__path__, pkg + '.')]\n"
        "    for name in names:\n"
        "        if '.migrations' in name:  # alembic の実行時だけ読める\n"
        "            continue\n"
        "        mod = importlib.import_module(name)\n"
        "        for attr, obj in vars(mod).items():\n"
        "            if attr in ('link_hypotheses', 'RULES_V1'):\n"
        "                bad.append(f'{name}.{attr}')\n"
        "            if getattr(obj, '__module__', '') in ('al091_rules_v1', 'al091_confirm'):\n"
        "                bad.append(f'{name}.{attr} from scripts')\n"
        "            if attr == 'classify' and callable(obj):\n"
        "                params = tuple(inspect.signature(obj).parameters)\n"
        "                if params == ('hypotheses', 'links', 'plan', 'execution'):\n"
        "                    bad.append(f'{name}.classify')\n"
        "bad += [m for m in ('al091_rules_v1', 'al091_confirm') if m in sys.modules]\n"
        "bad += [m for m in ('al091_rules_v1', 'al091_confirm')\n"
        "        if importlib.util.find_spec(m) is not None]\n"
        "print(sorted(bad))\n"
    )
    out = subprocess.run(  # noqa: S603 - 固定の引数
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=180,
        check=True,
        cwd=ROOT / "packages",
    )
    assert out.stdout.strip() == "[]", out.stderr


def test_v1_copy_lives_only_in_evaluation_tooling() -> None:
    owners = []
    for p in sorted(ROOT.rglob("*.py")):
        rel_parts = set(p.relative_to(ROOT).parts)
        if {".venv", "node_modules", "__pycache__", ".git", ".claude"} & rel_parts:
            continue
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8", errors="replace"))):
            if isinstance(node, ast.FunctionDef) and node.name == "link_hypotheses":
                owners.append(p.relative_to(ROOT).as_posix())
    assert owners == ["scripts/al091_rules_v1.py"]
    # scripts/ はパッケージではない（製品のパッケージの部分にならない）
    assert not (ROOT / "scripts" / "__init__.py").exists()


def test_v1_copy_has_no_execution_or_network_primitives() -> None:
    tree = ast.parse((ROOT / "scripts" / "al091_rules_v1.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            mods = [node.module or ""]
        else:
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "compile", "__import__", "open"}
            continue
        for m in mods:
            assert m.split(".")[0] in {
                "__future__",
                "collections",
                "typing",
                "aegis_adapters",
                "aegis_core",
            }, m
            assert "model" not in m and "active_tester" not in m, m


def test_run_requires_explicit_rules(S: ModuleType, tmp_path: Path) -> None:
    """開発用の実行も、規則を明示しなければ動かない（既定で v1 を使わない）。"""

    with pytest.raises(SystemExit) as exc:
        S.main(["run", "--out", str(tmp_path / "o"), "--target", "T02", "--config", "D"])
    assert exc.value.code == 2  # argparse の引数の誤り（何も送らない）


# --- 再判定: AL-091 の v1 の数と AL-093 の v2 の数を、記録からそのまま出す ------------------


def _rec(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((DATA / f"al091-record-{name}.json").read_text("utf-8"))
    return data


V1_COUNTS = {
    "T01": {
        "confirmed": 13,
        "refuted": 6,
        "unknown": 5,
        "unknown_by_reason": {"hit_unlinked": 1, "link_incomplete": 1, "not_in_catalog": 3},
    },
    "T02": {
        "confirmed": 6,
        "refuted": 5,
        "unknown": 2,
        "unknown_by_reason": {"link_incomplete": 1, "not_in_catalog": 1},
    },
}
V2_COUNTS = {
    "T01": {
        "confirmed": 0,
        "refuted": 0,
        "unknown": 24,
        "unknown_by_reason": {"link_incomplete": 21, "not_in_catalog": 3},
    },
    "T02": {
        "confirmed": 3,
        "refuted": 3,
        "unknown": 7,
        "unknown_by_reason": {"link_incomplete": 1, "not_in_catalog": 1, "not_in_record": 5},
    },
}


@pytest.mark.parametrize("name", RECORDS)
def test_v1_copy_reproduces_the_al091_records(S: ModuleType, name: str) -> None:
    rec = _rec(name)
    tid = rec["target"]
    got = S.reproduce_v1(rec)  # 結び付け・送る集合・分類が記録と一致しなければ止まる
    assert got["rules"] == V1_RULES_ID
    assert got["counts"] == rec["counts"] == V1_COUNTS[tid]
    # AL-091 の採点の記録（al091-score*.json）の数とも同じ
    scores = json.loads((DATA / "al091-score.json").read_text("utf-8"))["scores"]
    by_record = {s["record"]: s["counts"] for s in scores}
    assert by_record[name + ".json"] == got["counts"]


def test_v1_reproduction_is_not_vacuous(S: ModuleType) -> None:
    """記録と違う分類・送信は、再現の失敗として止まる（一致の確認が空でない）。"""

    rec = _rec("T01-D")
    flipped = [
        {**o, "outcome": "refuted"} if o["hypothesis"] == "H005" else o for o in rec["outcomes"]
    ]
    with pytest.raises(SystemExit):
        S.reproduce_v1({**rec, "outcomes": flipped})
    # 記録の送信の成立を 1 つ消すと、v1 の分類が変わり、記録と合わない
    sends = [dict(s) for s in rec["sends"]]
    first_hit = next(s for s in sends if s["hit"])
    first_hit.update(hit=False, evidence=None)
    with pytest.raises(SystemExit):
        S.reproduce_v1({**rec, "sends": sends})
    with pytest.raises(SystemExit):
        S.reproduce_v1({**rec, "rules": "aegis-confirm-rules-v2"})


def test_rescore_reproduces_v1_and_v2_counts_exactly(S: ModuleType, tmp_path: Path) -> None:
    out = tmp_path / "rescore.json"
    assert S.main(["rescore", "--records", str(DATA), "--write", str(out)]) == 0
    # AL-093 で記録した再判定の出力と 1 バイトも違わない（v2 の数・理由・範囲・切り分けすべて）
    assert out.read_bytes() == (DATA / "al093-rescore.json").read_bytes()
    doc = json.loads(out.read_text("utf-8"))
    for r in doc["records"]:
        tid = r["target"]
        assert r["before"]["counts"] == V1_COUNTS[tid]
        assert r["after"]["counts"] == V2_COUNTS[tid]
        assert r["after"]["vs_truth"]["confirmed_false"] == 0
        assert r["after"]["vs_truth"]["refuted_true"] == 0


def test_v2_additional_run_record_still_classifies_the_same(S: ModuleType) -> None:
    """AL-093 の追加の実行（T02・構成 D・v2）の記録を、今の v2 で分類し直すと記録と同じ。"""

    rec = json.loads((DATA / "al093-record-T02-D-v2.json").read_text("utf-8"))
    assert rec["rules"] == AC.RULES_V2
    hyps, entries = S._registrations("T02")
    ranges, links = S._links_v2(hyps, entries, S._graph(), S._sources())
    assert {k: AR.range_record(r) for k, r in sorted(ranges.items())} == rec["entry_ranges"]
    assert {k: {**S._link_record(v), "partial": v.partial} for k, v in links.items()} == rec[
        "links"
    ]
    plan = AC.build_plan(links, entries)
    assert [(p.entry, p.probe) for p in plan.pairs] == [
        (p["entry"], p["probe"]) for p in rec["plan"]
    ]
    out = AC.classify_by_branch(hyps, links, plan, S._execution_from_record(rec))
    assert [AC.outcome_record(out[k]) for k in sorted(out)] == rec["outcomes"]
    assert rec["counts"]["confirmed"] == 3 and rec["counts"]["refuted"] == 8


# --- v2 の意味は変えていない（AL-093 の定義と同じ結果） -------------------------------------------


def _al093_definition(
    V1: ModuleType,
    hyps: Sequence[AC.Hypothesis],
    links: dict[str, AC.HypothesisLink],
    plan: AC.SendPlan,
    ex: AC.Execution,
) -> dict[str, AC.Outcome]:
    """AL-093 で採用した v2 の分類の定義（eba7c0d の classify_by_branch そのまま）。

    v1 の分類に、3 つの規則（link_incomplete を hit_unlinked にしない・上限で切れば
    entries_truncated・partial なら link_incomplete）を足す。比べるためだけに試験の中に置く。
    """

    out: dict[str, AC.Outcome] = {}
    for hid, o in V1.classify(hyps, links, plan, ex).items():
        link = links[hid]
        if o.outcome == AC.UNKNOWN and link.status == AC.LINK_INCOMPLETE:
            o = replace(o, reason=AC.LINK_INCOMPLETE)
        elif o.outcome == AC.REFUTED and link.truncated:
            o = replace(o, outcome=AC.UNKNOWN, reason=AC.ENTRIES_TRUNCATED)
        elif o.outcome == AC.REFUTED and link.partial:
            o = replace(o, outcome=AC.UNKNOWN, reason=AC.LINK_INCOMPLETE)
        out[hid] = o
    return out


@dataclass
class Lab:
    hits: set[ProbeSpec] = field(default_factory=set)
    unreached: set[ProbeSpec] = field(default_factory=set)
    boundary: Sequence[BoundaryStatus] = (BoundaryStatus.VERIFIED,)
    skip_ssrf: bool = False
    fail_on_batch: int | None = None
    lie: bool = False
    calls: int = 0
    batches: int = 0

    def boundary_status(self) -> BoundaryStatus:
        s = self.boundary[min(self.calls, len(self.boundary) - 1)]
        self.calls += 1
        return s

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        self.batches += 1
        if self.fail_on_batch == self.batches:
            raise RuntimeError("lab broke")
        sends: list[ProbeSend] = []
        findings: list[ActiveFinding] = []
        for s in specs:
            if self.skip_ssrf and s.cls == "ssrf":
                continue
            if not may_send(s):
                break
            reached = s not in self.unreached
            sends.append(ProbeSend(s, reached=reached))
            if reached and s in self.hits:
                findings.append(ActiveFinding(s.path, s.param, s.cls, "hit"))
        if self.lie:
            sends.append(ProbeSend(ProbeSpec("/admin", "q", "reflected-xss"), reached=True))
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


def _registration(paths: Sequence[str], lines: Sequence[tuple[str, int]]) -> tuple[Any, Any]:
    entries = AC.load_entries(
        {
            "format": "aegis-active-entries-v1",
            "target": "T",
            "entries": [
                {
                    "id": f"E{i:03d}",
                    "method": "GET",
                    "path": p,
                    "param": "q",
                    "function": {"file": "svc.py", "qual": "handle"},
                }
                for i, p in enumerate(paths, 1)
            ],
        }
    )
    hyps = AC.load_hypotheses(
        {
            "format": "aegis-al091-hypotheses-v1",
            "target": "T",
            "hypotheses": [
                {"id": f"H{i:03d}", "class": cls, "file": "svc.py", "line": line}
                for i, (cls, line) in enumerate(lines, 1)
            ],
        }
    )
    return hyps, entries


ELEVEN = [f"/p{i:02d}" for i in range(1, 12)]
SYNTHETIC = (
    "def handle(path, q):\n"
    '    if path == "/a":\n'
    "        return q\n"
    "    elif path in (" + ", ".join(f'"{p}"' for p in ELEVEN) + "):\n"
    "        return helper(q)\n"
    '    elif path == "/s":\n'
    "        return q\n"
    '    return ""\n'
    "\n\ndef helper(q):\n"
    "    return q\n"
    "\n\ndef unrelated(q):\n"
    "    return q\n"
)


def _scenarios() -> Iterator[tuple[str, Lab, dict[str, Any]]]:
    xss = {
        ProbeSpec("/search", "term", "reflected-xss"),
        ProbeSpec("/a", "q", "reflected-xss"),
        ProbeSpec("/p02", "q", "reflected-xss"),
    }
    sqli = {
        ProbeSpec("/account", "acct", "sql-injection"),
        ProbeSpec("/order", "id", "sql-injection"),
    }
    v, f = BoundaryStatus.VERIFIED, BoundaryStatus.FAILED
    yield "clean", Lab(), {}
    yield "hits", Lab(hits=xss), {}
    yield "unreached", Lab(unreached=sqli | {ProbeSpec("/p11", "q", "reflected-xss")}), {}
    yield "boundary-lost", Lab(hits=xss, boundary=(v, f)), {}
    yield "boundary-lost-after", Lab(boundary=(v, v, f)), {}
    yield "send-limit", Lab(hits=xss), {"max_total_sends": 5}
    yield "skip-ssrf", Lab(skip_ssrf=True), {}
    yield "lab-error", Lab(hits=xss, fail_on_batch=2), {}
    yield "contract", Lab(hits=xss, lie=True), {}
    cancel = iter([False] * 4 + [True] * 1000)
    yield "cancel", Lab(), {"cancel": lambda: next(cancel)}


def _cases(V1: ModuleType, graph: CodeGraph, sources: dict[str, str], tmp: Path) -> Iterator[Any]:
    hyps, entries = (
        AC.load_hypotheses(json.loads((FIX / "T02-hypotheses.json").read_text("utf-8"))),
        AC.load_entries(json.loads((FIX / "T02-entries.json").read_text("utf-8"))),
    )
    ranges = AR.derive_entry_ranges(entries, graph, sources)
    yield "T02-v2", hyps, entries, AC.link_hypotheses_by_branch(hyps, entries, graph, ranges)
    # 切り分け（AL-093 §5）: v1 の結び付けに v2 の分類を当てる場合も同じ
    yield "T02-v1links", hyps, entries, V1.link_hypotheses(hyps, entries, graph)
    (tmp / "svc.py").write_text(SYNTHETIC, encoding="utf-8")
    g = CodeGraph(parse_codemap(json.dumps(A.analyze(tmp))))
    # /a の分岐・共有の分岐・/s の分岐・呼び出し先・どこからも呼ばれない関数・カタログ外
    lines = [("xss", 3), ("xss", 5), ("xss", 7), ("xss", 12), ("xss", 16), ("hardcoded-secret", 3)]
    # /e は分岐が無い（範囲が決まらない兄弟 → partial）。11 経路が共有する分岐（上限で切る）
    h2, e2 = _registration(["/a", *ELEVEN, "/s", "/e"], lines)
    r2 = AR.derive_entry_ranges(e2, g, {"svc.py": SYNTHETIC})
    links2 = AC.link_hypotheses_by_branch(h2, e2, g, r2)
    assert links2["H002"].truncated and links2["H001"].partial
    yield "synthetic-v2", h2, e2, links2
    h3, e3 = _registration(["/a", *ELEVEN, "/s"], lines)
    r3 = AR.derive_entry_ranges(e3, g, {"svc.py": SYNTHETIC})
    yield "synthetic-v2-no-sibling", h3, e3, AC.link_hypotheses_by_branch(h3, e3, g, r3)


def test_v2_classifier_matches_the_al093_definition(V1: ModuleType, tmp_path: Path) -> None:
    graph = CodeGraph(parse_codemap(json.dumps(A.analyze(VULNLAB))))
    sources = {p.name: p.read_text(encoding="utf-8") for p in sorted(VULNLAB.glob("*.py"))}
    compared = 0
    seen: set[tuple[str, str | None]] = set()
    for case, hyps, entries, links in _cases(V1, graph, sources, tmp_path):
        for name, lab, kw in _scenarios():
            plan = AC.build_plan(links, entries)
            clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
            ex = AC.execute_plan(
                lab, plan, make_ctx=_ctx, clock=clock, unattended_enabled=True, **kw
            )
            got = AC.classify_by_branch(hyps, links, plan, ex)
            assert got == _al093_definition(V1, hyps, links, plan, ex), (case, name)
            seen |= {(o.outcome, o.reason) for o in got.values()}
            compared += 1
    assert compared == 4 * 10
    # 比べた場面が、分類のどの枝も通っている（比較が空でない）
    assert {
        (AC.CONFIRMED, None),
        (AC.REFUTED, None),
        (AC.UNKNOWN, "not_in_catalog"),
        (AC.UNKNOWN, "no_linked_entry"),
        (AC.UNKNOWN, "link_incomplete"),
        (AC.UNKNOWN, "hit_unlinked"),
        (AC.UNKNOWN, "unreached"),
        (AC.UNKNOWN, "boundary_not_verified"),
        (AC.UNKNOWN, "stopped"),
        (AC.UNKNOWN, "lab_error"),
        (AC.UNKNOWN, "ssrf_without_canary"),
        (AC.UNKNOWN, "entries_truncated"),
    } <= seen
