"""AL-100: 開発用の部品の低リスク指摘の修正（AL-094 の F5・F6・I4・I7・I8）。

I3（AST の正規表現の走査）は ``tests/unit/test_regex_anchor_scan.py`` に試験を足した。

- F5: 経路を書き換え得るデコレーター（または同じ名前への包み直し）のある振り分け関数には、規則 v2 の
  分岐の範囲を決めない（``decorated_dispatch`` / ``function_rebound``）。そこの仮説は結び付かず
  ``link_incomplete``（安全な行の仮説が confirmed にならない）。
- F6: ``CodeGraph.flows_to`` は、同じ関数の中の同じ呼び出しの繰り返しで 2 乗にならない（辺の索引）。
- I4: ``validate_selection`` は深い入れ子を ``RecursionError`` を出さずに ``too_deep`` で拒否する。
- I7: ``scripts/al091_confirm.py`` は、規則のラベルの無い記録を黙って v1 とみなさない。
- I8: ``active_ranges`` の行数は Python の行の定義（``\\n``・``\\r\\n``・``\\r``）で数える。

固定の合成ソース（試験の中で書く）と記録データ（docs/evidence/data）だけを使う。Docker・ネットワーク・
AI は使わない。合成ソースは解析するだけで実行しない。
"""

from __future__ import annotations

import ast
import importlib.util
import itertools
import json
import sys
import time
from collections.abc import Callable, Iterator, Sequence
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
from aegis_adapters.codemap.model import Call, parse_codemap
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
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


# --- 共通の部品 -----------------------------------------------------------------------------


@dataclass
class App:
    graph: CodeGraph
    sources: dict[str, str]


def _app(tmp_path: Path, source: str, name: str = "svc.py") -> App:
    (tmp_path / name).write_bytes(source.encode("utf-8"))
    graph = CodeGraph(parse_codemap(json.dumps(A.analyze(tmp_path))))
    return App(graph, {name: source})


def _entries(paths: Sequence[str], qual: str, file: str = "svc.py") -> Any:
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


def _classify(
    hyps: Any, links: dict[str, AC.HypothesisLink], entries: Any, lab: ScriptedLab
) -> dict[str, AC.Outcome]:
    plan = AC.build_plan(links, entries)
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    ex = AC.execute_plan(lab, plan, make_ctx=_ctx, clock=clock, unattended_enabled=True)
    assert ex.completed
    return AC.classify_by_branch(hyps, links, plan, ex)


# =====================================================================================
# F5: 経路を書き換えるデコレーター
# =====================================================================================

# AL-094 F5 の形: 引数のパスを小文字にして呼ぶデコレーター。構文木の上では "/Report" の分岐は
# 安全な行（10 行目）だが、実行時の "/Report" は小文字になり、"/report" の分岐（12 行目）が動く。
DECORATED = """\
def lower_path(fn):
    def wrapper(path, q):
        return fn(path.lower(), q)
    return wrapper


@lower_path
def route(path, q):
    if path == "/Report":
        return "safe:" + q
    elif path == "/report":
        return "unsafe:" + q
    return ""
"""


def test_f5_decorated_dispatch_gets_no_branch_range(tmp_path: Path) -> None:
    app = _app(tmp_path, DECORATED)
    (route,) = [f for f in app.graph.functions if f.qual == "route"]
    assert route.decorated is True  # 地図は振る舞いを変え得るデコレーターに印を付けている
    entries = _entries(["/Report", "/report"], "route")
    ranges = AR.derive_entry_ranges(entries, app.graph, app.sources)
    assert {k: (r.start, r.end, r.reason) for k, r in ranges.items()} == {
        "E001": (None, None, "decorated_dispatch"),
        "E002": (None, None, "decorated_dispatch"),
    }
    assert "decorated_dispatch" in AR.RANGE_REASONS
    assert not any(r.determined for r in ranges.values())


def test_f5_safe_line_hypothesis_is_never_confirmed(tmp_path: Path) -> None:
    app = _app(tmp_path, DECORATED)
    entries = _entries(["/Report", "/report"], "route")
    hyps = _hyps([10, 12])  # 安全な行・文字列連結の行
    ranges = AR.derive_entry_ranges(entries, app.graph, app.sources)
    links = AC.link_hypotheses_by_branch(hyps, entries, app.graph, ranges)
    for link in links.values():
        assert link.status == AC.LINK_INCOMPLETE and link.linked == () and link.planned == ()
    # "/Report" の送信が成立した記録でも、安全な行の仮説（H001）は confirmed にならない
    lab = ScriptedLab(hits={ProbeSpec("/Report", "q", "reflected-xss"): "reflected"})
    out = _classify(hyps, links, entries, lab)
    assert lab.sent == []  # 結び付く組が無いので送らない
    for o in out.values():
        assert (o.outcome, o.reason) == (AC.UNKNOWN, "link_incomplete")


_BODY = (
    '    if path == "/a":\n'
    "        return q\n"
    '    elif path == "/b":\n'
    "        return q\n"
    '    return ""\n'
)


@pytest.mark.parametrize(
    ("source", "qual", "reason"),
    [
        # 呼び出しの形・属性の形のデコレーター
        ('@app.route("/x")\ndef handle(path, q):\n' + _BODY, "handle", "decorated_dispatch"),
        ("@mod.deco\ndef handle(path, q):\n" + _BODY, "handle", "decorated_dispatch"),
        # 地図が「振る舞いを変えない」とみなすデコレーターでも、保守的に範囲を決めない
        (
            "class K:\n    @staticmethod\n    def handle(path, q):\n"
            + "".join("    " + ln + "\n" for ln in _BODY.splitlines()),
            "K.handle",
            "decorated_dispatch",
        ),
        # 外側のクラスのデコレーター（メソッドを包み直せる）
        (
            "@deco\nclass K:\n    def handle(self, path, q):\n"
            + "".join("    " + ln + "\n" for ln in _BODY.splitlines()),
            "K.handle",
            "decorated_dispatch",
        ),
        # 外側の関数のデコレーター
        (
            "@deco\ndef outer():\n    def handle(path, q):\n"
            + "".join("    " + ln + "\n" for ln in _BODY.splitlines())
            + "    return handle\n",
            "outer.handle",
            "decorated_dispatch",
        ),
        # デコレーターの構文を使わない包み直し（同じ名前に代入し直す）
        (
            "def handle(path, q):\n" + _BODY + "handle = lower_path(handle)\n",
            "handle",
            "function_rebound",
        ),
        (
            "class K:\n    def handle(self, path, q):\n"
            + "".join("    " + ln + "\n" for ln in _BODY.splitlines())
            + "K.handle = wrap(K.handle)\n",
            "K.handle",
            "function_rebound",
        ),
    ],
)
def test_f5_wrapped_dispatch_variants(tmp_path: Path, source: str, qual: str, reason: str) -> None:
    app = _app(tmp_path, source)
    assert [f.qual for f in app.graph.functions if f.qual == qual] == [qual]
    entries = _entries(["/a", "/b"], qual)
    ranges = AR.derive_entry_ranges(entries, app.graph, app.sources)
    assert {r.reason for r in ranges.values()} == {reason}
    assert reason in AR.RANGE_REASONS
    n_lines = len(source.splitlines())
    links = AC.link_hypotheses_by_branch(_hyps(range(1, n_lines + 1)), entries, app.graph, ranges)
    assert all(link.linked == () for link in links.values())


def test_f5_undecorated_control_is_still_determined(tmp_path: Path) -> None:
    # 対照: デコレーターも包み直しも無ければ、従来どおり範囲が決まる（変更が過剰でない）
    app = _app(tmp_path, "def handle(path, q):\n" + _BODY)
    ranges = AR.derive_entry_ranges(_entries(["/a", "/b"], "handle"), app.graph, app.sources)
    assert {k: (r.start, r.end, r.reason) for k, r in ranges.items()} == {
        "E001": (3, 3, None),
        "E002": (5, 5, None),
    }


# =====================================================================================
# F6: flows_to の計算量
# =====================================================================================

F6_N = 16_000  # AL-094 の再現（倍にすると時間がほぼ 4 倍、16,000 で 7.36 秒）


@pytest.fixture(scope="module")
def repeated_calls(tmp_path_factory: pytest.TempPathFactory) -> tuple[CodeGraph, int]:
    d = tmp_path_factory.mktemp("f6")
    src = "def g(y):\n    return y\n\n\ndef f(x):\n" + "    g(x)\n" * F6_N
    (d / "m.py").write_text(src, encoding="utf-8")
    graph = CodeGraph(parse_codemap(json.dumps(A.analyze(d))))
    (f,) = [fn.fid for fn in graph.functions if fn.qual == "f"]
    assert len(graph.out_edges[f]) == F6_N
    return graph, f


class _CountingEdges(list[Call]):
    """``out_edges`` の 1 関数ぶんの一覧。反復で取り出した要素の数を数える。"""

    taken = 0

    def __iter__(self) -> Iterator[Call]:
        for c in super().__iter__():
            _CountingEdges.taken += 1
            yield c


def test_f6_flows_to_does_not_scan_edges_per_flow(
    repeated_calls: tuple[CodeGraph, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    graph, f = repeated_calls
    monkeypatch.setitem(graph.out_edges, f, _CountingEdges(graph.out_edges[f]))
    _CountingEdges.taken = 0
    r = graph.flows_to({"fid": f, "param": 0, "sink_kind": "all", "max_depth": 6})
    # 流れ 1 本ごとに辺の一覧を線形に探すと約 n²/2（1.28 億）回。線形なら n の定数倍まで
    assert _CountingEdges.taken <= 4 * F6_N, _CountingEdges.taken
    # 結果は従来どおり fail-closed（状態の上限に触れたので unknown・complete: false）
    assert r["ok"] is True and r["complete"] is False
    assert r["result"]["status"] == "unknown"


def test_f6_flows_to_time_is_linear(repeated_calls: tuple[CodeGraph, int]) -> None:
    graph, f = repeated_calls
    start = time.perf_counter()
    r = graph.flows_to({"fid": f, "param": 0, "sink_kind": "all", "max_depth": 6})
    elapsed = time.perf_counter() - start
    # 修正前の実測は 7.25 秒（このコンテナ、AL-094 では 7.36 秒）。大きく余裕を取った上限
    assert elapsed < 2.0, elapsed
    assert r["result"]["status"] == "unknown"


def test_f6_flows_to_results_unchanged_on_small_graph(tmp_path: Path) -> None:
    # 辺の索引にしても、経路・段・名前だけで結んだ辺の印は同じ
    src = (
        "import os\n\n\n"
        "def sink(c):\n    os.system(c)\n\n\n"
        "def mid(a, b):\n    sink(b)\n    sink(a)\n\n\n"
        "def top(x):\n    mid(x, x)\n    mid(1, x)\n"
    )
    app = _app(tmp_path, src)
    (top,) = [fn.fid for fn in app.graph.functions if fn.qual == "top"]
    r = app.graph.flows_to({"fid": top, "param": 0, "sink_kind": "all", "max_depth": 6})
    assert r["ok"] is True and r["result"]["status"] == "found"
    lines = sorted(tuple(s["line"] for s in p["steps"]) for p in r["result"]["paths"])
    assert lines == [(14, 9, 5), (14, 10, 5), (15, 9, 5)]
    assert all(p["via_name"] is False for p in r["result"]["paths"])


# =====================================================================================
# I4: 選択の深い入れ子
# =====================================================================================


def test_i4_deep_nesting_is_rejected_not_raised() -> None:
    for raw in (
        b"[" * 60000,
        b'{"selections": ' + b"[" * 5000 + b"]" * 5000 + b"}",
        b'{"selections": [' + b'{"a": ' * 3000 + b"1" + b"}" * 3000 + b"]}",
    ):
        res = AC.validate_selection(raw, (), ())
        assert res.rejected == "too_deep" and res.selections == ()
    assert "too_deep" in AC.SELECTION_REJECT_REASONS


def test_i4_depth_limit_is_exact_and_ignores_brackets_in_strings() -> None:
    limit = AC.MAX_SELECTION_DEPTH
    ok = b'{"selections": ' + b"[" * (limit - 1) + b"]" * (limit - 1) + b"}"
    deep = b'{"selections": ' + b"[" * limit + b"]" * limit + b"}"
    assert AC.validate_selection(ok, (), ()).rejected is None
    assert AC.validate_selection(deep, (), ()).rejected == "too_deep"
    # 文字列の中の括弧（エスケープした引用符の後も）は数えない
    s = json.dumps(
        {"selections": [{"hypothesis": '\\"' + "[{" * 5000, "probe": "x", "entry": "E"}]}
    )
    res = AC.validate_selection(s.encode("utf-8"), (), ())
    assert res.rejected is None and res.dropped == {"unknown_hypothesis": 1}


def test_i4_recursion_error_from_parser_is_a_fixed_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    # 深さの検査をすり抜けた場合の備え: 解析器の RecursionError も固定の語で拒否する
    def boom(*_a: object, **_k: object) -> object:
        raise RecursionError

    monkeypatch.setattr(json, "loads", boom)  # active_confirm が使う json.loads（試験の間だけ）
    assert AC.validate_selection(b'{"selections": []}', (), ()).rejected == "too_deep"


# =====================================================================================
# I7: ラベルの無い記録を v1 とみなさない
# =====================================================================================


def _script() -> ModuleType:
    name = "al091_confirm"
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
    return _script()


def _rec(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((DATA / f"al091-record-{name}.json").read_text("utf-8"))
    return data


def test_i7_no_rules_default_in_the_script() -> None:
    """``rec.get("rules", <既定>)`` の形（ラベルが無ければ v1 とみなす）が残っていない。"""

    tree = ast.parse((ROOT / "scripts" / "al091_confirm.py").read_text("utf-8"))
    bad = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "rules"
        ):
            bad.append(node.lineno)
        if isinstance(node, ast.keyword) and node.arg == "default":
            val = node.value
            if isinstance(val, ast.Constant) and val.value == "v1":
                bad.append(node.value.lineno)
    assert bad == []


def test_i7_unlabelled_record_is_not_assumed_v1(S: ModuleType, tmp_path: Path) -> None:
    rec = _rec("T02-D")
    assert "rules" not in rec  # AL-091 の凍結した記録はラベルを付ける前に作った
    assert S.record_rules(rec) == "aegis-confirm-rules-v1"  # AL-091 の事前登録の記録だと分かる
    other = {**rec, "run": {**rec["run"], "approval": "something else"}}
    with pytest.raises(SystemExit):
        S.record_rules(other)
    with pytest.raises(SystemExit):
        S.reproduce_v1(other)
    with pytest.raises(SystemExit):
        S.rescore_record(other)
    # rescore の一括の実行でも、ラベルの無い他の記録は v1 として扱わず止まる
    (tmp_path / "x.json").write_text(json.dumps(other), encoding="utf-8")
    with pytest.raises(SystemExit):
        S.main(["rescore", "--records", str(tmp_path)])


def test_i7_unknown_rules_label_is_not_skipped_silently(S: ModuleType, tmp_path: Path) -> None:
    rec = {**_rec("T02-D"), "rules": "aegis-confirm-rules-v9"}
    with pytest.raises(SystemExit):
        S.record_rules(rec)
    (tmp_path / "x.json").write_text(json.dumps(rec), encoding="utf-8")
    with pytest.raises(SystemExit):
        S.main(["rescore", "--records", str(tmp_path)])
    # null のラベルも「無い」と同じには扱わない
    with pytest.raises(SystemExit):
        S.record_rules({**_rec("T02-D"), "rules": None})


def test_i7_labelled_records_keep_their_rules(S: ModuleType) -> None:
    v2 = json.loads((DATA / "al093-record-T02-D-v2.json").read_text("utf-8"))
    assert S.record_rules(v2) == AC.RULES_V2
    assert S.record_rules({**_rec("T01-D"), "rules": "aegis-confirm-rules-v1"}) == (
        "aegis-confirm-rules-v1"
    )
    # v2 の記録は v1 の再現に通さない
    with pytest.raises(SystemExit):
        S.reproduce_v1(v2)


# =====================================================================================
# I8: 行の数え方
# =====================================================================================

DISPATCH = (
    "def handle(path, q):\n"
    '    if path == "/a":\n'
    '        return "A" + q\n'
    '    elif path == "/b":\n'
    '        return "B" + q\n'
    '    return ""\n'
)


@pytest.mark.parametrize(
    "head",
    [
        "# page\x0cbreak\n",  # AL-094 I8 の形
        "# a\x0bb\x1cc\x1dd\x1ee\x85f\u2028g\u2029h\n",  # str.splitlines だけが分ける文字
        "x = 1\r\n",  # CRLF は Python でも 1 行
    ],
)
def test_i8_line_count_matches_python(tmp_path: Path, head: str) -> None:
    src = head + DISPATCH
    app = _app(tmp_path, src)
    assert app.graph.lines["svc.py"] == 7
    ranges = AR.derive_entry_ranges(_entries(["/a", "/b"], "handle"), app.graph, app.sources)
    assert {k: (r.start, r.end, r.reason) for k, r in ranges.items()} == {
        "E001": (4, 4, None),
        "E002": (6, 6, None),
    }


def test_i8_mismatched_source_is_still_source_missing(tmp_path: Path) -> None:
    # 行数が違うソースは従来どおり使わない（数え方を変えても緩めない）
    app = _app(tmp_path, DISPATCH)
    entries = _entries(["/a"], "handle")
    for other in (DISPATCH + "\n", "\n" + DISPATCH, DISPATCH.replace("\n", "\r", 1) + "\n"):
        assert AR.derive_entry_ranges(entries, app.graph, {"svc.py": other})["E001"].reason == (
            "source_missing"
        )
