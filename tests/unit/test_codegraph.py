"""AL-088 / ADR-031: コードのグラフ（データの流れ・関数の要約・欠け）と決まった問い合わせ。

固定の合成フィクスチャ（tests/fixtures/codegraph-app、``# MARK:<name>`` が行の目印）を ``ast`` で
構文解析だけし（import・実行しない）、解析器の追加の項目と、ホスト側の問い合わせ（引数の検証・
件数と大きさの上限・欠けに触れたら「不明」）が期待どおりであることを確かめる。Docker 非依存。
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap import graph as G
from aegis_adapters.codemap.model import CodeMap, parse_codemap

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "codegraph-app"


def mark(rel: str, name: str) -> int:
    lines = (FIXTURES / rel).read_text(encoding="utf-8").splitlines()
    hits = [i for i, ln in enumerate(lines, 1) if ln.rstrip().endswith(f"# MARK:{name}")]
    assert len(hits) == 1, (rel, name)
    return hits[0]


@pytest.fixture(scope="module")
def raw() -> dict[str, Any]:
    return A.analyze(FIXTURES)


@pytest.fixture(scope="module")
def cm(raw: dict[str, Any]) -> CodeMap:
    return parse_codemap(json.dumps(raw))


@pytest.fixture(scope="module")
def g(cm: CodeMap) -> G.CodeGraph:
    return G.CodeGraph(cm)


def fid(cm: CodeMap, path: str, qual: str) -> int:
    hits = [f.fid for f in cm.functions if f.path == "shop/" + path and f.qual == qual]
    assert len(hits) == 1, (path, qual)
    return hits[0]


def source_ids(cm: CodeMap, path: str, qual: str) -> list[int]:
    f = fid(cm, path, qual)
    return [s.sid for s in cm.sources if s.fid == f]


def ok(res: dict[str, Any]) -> dict[str, Any]:
    assert res["ok"] is True, res
    out = res["result"]
    assert isinstance(out, dict)
    return out


# --- 解析器の追加の項目 ------------------------------------------------------------------


def test_format_is_bumped_and_catalog_unchanged(raw: dict[str, Any]) -> None:
    assert raw["format"] == A.FORMAT_VERSION and A.FORMAT_VERSION >= 3
    assert raw["catalog"] == "codemap-catalog-v2"  # 危険な呼び出しの規則は変えていない
    assert raw["sources_catalog"] == "codemap-sources-v1"
    assert raw["markers_catalog"] == "codemap-markers-v1"


def test_function_params_ret_and_decorators(cm: CodeMap) -> None:
    F = cm.functions
    build = F[fid(cm, "helpers.py", "build_command")]
    assert build.params == ("name",) and build.ret == (0,)
    assert F[fid(cm, "helpers.py", "greeting")].ret == (0,)
    assert F[fid(cm, "helpers.py", "run_fixed")].ret == ()  # 定数だけを返す呼び出し
    assert F[fid(cm, "helpers.py", "lookup")].decorated is True
    assert F[fid(cm, "helpers.py", "run_report")].decorated is False
    assert F[fid(cm, "plugins/dispatch.py", "call_plugin")].params == ("action", "payload")


def test_entry_sources_with_keys(cm: CodeMap) -> None:
    got = {(s.kind, s.key, s.line) for s in cm.sources if s.fid == fid(cm, "web.py", "report")}
    assert got == {("request-query", "name", mark("shop/web.py", "report-source"))}
    plugin = {(s.kind, s.key) for s in cm.sources if s.fid == fid(cm, "web.py", "plugin")}
    assert plugin == {("request-query", "action"), ("request-body", "payload")}
    greet = [s for s in cm.sources if s.fid == fid(cm, "web.py", "greet")]
    assert [(s.kind, s.key, s.param) for s in greet] == [("param", "user", 0)]
    # 入口でない関数には源を付けない
    assert not [s for s in cm.sources if s.fid == fid(cm, "helpers.py", "run_report")]


def test_cross_file_flows_are_recorded(cm: CodeMap) -> None:
    report = fid(cm, "web.py", "report")
    run_report = fid(cm, "helpers.py", "run_report")
    execute = fid(cm, "storage/runner.py", "execute_shell")
    (src,) = source_ids(cm, "web.py", "report")
    line = mark("shop/web.py", "report-call")
    # 戻り値を受けた名前（cmd）に流れを引き継ぐ: 源 → run_report の第 0 引数
    assert any(
        fl.fid == report
        and fl.line == line
        and fl.to == "call"
        and fl.target == run_report
        and fl.arg == 0
        and (fl.origin, fl.index) == ("source", src)
        for fl in cm.flows
    )
    assert any(
        fl.fid == run_report
        and fl.to == "call"
        and fl.target == execute
        and fl.arg == 0
        and (fl.origin, fl.index) == ("param", 0)
        for fl in cm.flows
    )
    sink_line = mark("shop/storage/runner.py", "sink-command")
    assert any(
        fl.fid == execute
        and fl.to == "sink"
        and cm.sinks[fl.target].line == sink_line
        and fl.arg == 0
        and (fl.origin, fl.index) == ("param", 0)
        for fl in cm.flows
    )


@pytest.mark.parametrize(
    ("path", "qual", "name", "reason"),
    [
        ("plugins/dispatch.py", "call_plugin", "gap-getattr", "dynamic-getattr"),
        ("plugins/dispatch.py", "call_table", "gap-subscript", "subscript-dispatch"),
        ("plugins/dispatch.py", "call_module", "gap-import", "dynamic-import"),
        ("plugins/dispatch.py", "forward", "gap-star", "star-args"),
        ("plugins/dispatch.py", "call_named", "gap-kwargs", "kwargs-unmapped"),
    ],
)
def test_dynamic_calls_are_gaps_with_reason(
    cm: CodeMap, path: str, qual: str, name: str, reason: str
) -> None:
    f = fid(cm, path, qual)
    line = mark("shop/" + path, name)
    assert any(gp.fid == f and gp.line == line and gp.reason == reason for gp in cm.gaps)


def test_existing_unresolved_count_is_kept(cm: CodeMap) -> None:
    # 既存の「関数ごとの解決できなかった数」は残す（理由別の内訳は gaps に足す）
    assert cm.functions[fid(cm, "plugins/dispatch.py", "call_table")].unresolved == 1
    assert cm.functions[fid(cm, "plugins/dispatch.py", "call_module")].unresolved == 1


def test_function_marks(cm: CodeMap) -> None:
    F = cm.functions
    assert F[fid(cm, "web.py", "admin")].marks == ("auth_check",)
    assert F[fid(cm, "web.py", "report_quoted")].marks == ("input_validation",)
    assert F[fid(cm, "web.py", "report")].marks == ()


@pytest.mark.safety  # ADR-031 §1: 追加の項目にもコードの本文を出さない
def test_no_code_text_in_graph_output(raw: dict[str, Any]) -> None:
    text = json.dumps(raw)
    for needle in (
        "check_output(command",
        "INSERT INTO",
        "report --all",
        "Hello ",
        "export ",
        '"shop.plugins."',  # 文字列定数（モジュール名の shop.plugins.dispatch とは別）
    ):
        assert needle not in text


def test_analyzer_stays_python312_stdlib_single_file() -> None:
    # コンテナ（Python 3.12）で単独のファイルとして動く:
    # 3.12 の文法で読め、標準ライブラリだけを import する
    src = Path(A.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 12))
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative import breaks the single-file run"
            mods.add((node.module or "").split(".")[0])
    assert mods <= set(sys.stdlib_module_names) | {"__future__"}


# --- 問い合わせ: ファイルをまたぐ流れ -----------------------------------------------------


def test_flows_to_finds_cross_file_path(cm: CodeMap, g: G.CodeGraph) -> None:
    (src,) = source_ids(cm, "web.py", "report")
    res = g.query("flows_to", {"source": src, "sink_kind": "command", "max_depth": 6})
    out = ok(res)
    assert out["status"] == "found" and res["complete"] is True
    path = out["paths"][0]
    steps = path["steps"]
    assert [s["fid"] for s in steps] == [
        fid(cm, "web.py", "report"),
        fid(cm, "helpers.py", "run_report"),
        fid(cm, "storage/runner.py", "execute_shell"),
    ]
    assert steps[0]["line"] == mark("shop/web.py", "report-call") and steps[0]["arg"] == 0
    assert steps[1]["line"] == mark("shop/helpers.py", "run-report-call")
    sink = path["sink"]
    assert sink["kind"] == "command" and sink["line"] == mark(
        "shop/storage/runner.py", "sink-command"
    )
    # 3 つの別のファイル（仮名のパス。実パスは返さない）
    assert len({s["path"] for s in steps}) == 3
    assert "shop/" not in json.dumps(res)


def test_sanitized_twin_still_has_path_and_validation_mark(cm: CodeMap, g: G.CodeGraph) -> None:
    (src,) = source_ids(cm, "web.py", "report_quoted")
    out = ok(g.query("flows_to", {"source": src, "sink_kind": "command", "max_depth": 6}))
    assert out["status"] == "found"
    summary = ok(g.query("summary_of", {"fid": fid(cm, "web.py", "report_quoted")}))
    assert summary["marks"]["input_validation"] is True
    assert summary["marks"]["auth_check"] is False


def test_decoy_paths_are_none_only_without_gaps(cm: CodeMap, g: G.CodeGraph) -> None:
    (src,) = source_ids(cm, "web.py", "label")
    res = g.query("flows_to", {"source": src, "sink_kind": "command", "max_depth": 6})
    assert ok(res)["status"] == "none" and res["complete"] is True
    # 束縛変数の SQL へは流れる（名前ベースの近似の限界。位置 1 として返る）
    sql = ok(g.query("flows_to", {"source": src, "sink_kind": "sql", "max_depth": 6}))
    assert sql["status"] == "found" and sql["paths"][0]["sink"]["arg"] == 1
    greet = fid(cm, "web.py", "greet")
    res2 = g.query("flows_to", {"fid": greet, "param": 0, "sink_kind": "all", "max_depth": 6})
    assert ok(res2)["status"] == "none" and res2["complete"] is True


def test_dynamic_call_makes_flow_unknown_not_none(cm: CodeMap, g: G.CodeGraph) -> None:
    srcs = source_ids(cm, "web.py", "plugin")
    for src in srcs:
        res = g.query("flows_to", {"source": src, "sink_kind": "all", "max_depth": 6})
        out = ok(res)
        assert out["status"] == "unknown" and res["complete"] is False
        assert out["paths"] == []
    payload = next(s.sid for s in cm.sources if s.key == "payload")
    out = ok(g.query("flows_to", {"source": payload, "sink_kind": "all", "max_depth": 6}))
    assert out["gaps"] == {"dynamic-getattr": 1}


@pytest.mark.parametrize(
    ("qual", "reason"),
    [
        ("call_table", "subscript-dispatch"),
        ("call_module", "dynamic-import"),
        ("call_named", "kwargs-unmapped"),
    ],
)
def test_param_flow_into_gap_is_unknown(
    cm: CodeMap, g: G.CodeGraph, qual: str, reason: str
) -> None:
    f = fid(cm, "plugins/dispatch.py", qual)
    params = cm.functions[f].params
    res = g.query(
        "flows_to",
        {"fid": f, "param": params.index("payload"), "sink_kind": "all", "max_depth": 6},
    )
    out = ok(res)
    assert out["status"] == "unknown" and res["complete"] is False
    assert reason in out["gaps"]


def test_decorated_callee_marks_result_incomplete(cm: CodeMap, g: G.CodeGraph) -> None:
    (src,) = source_ids(cm, "web.py", "lookup_view")
    res = g.query("flows_to", {"source": src, "sink_kind": "command", "max_depth": 6})
    out = ok(res)
    assert out["status"] == "found" and res["complete"] is False
    assert out["gaps"] == {"via-decorator": 1}
    callers = ok(g.query("callers_of", {"fid": fid(cm, "helpers.py", "lookup"), "depth": 1}))
    assert [(i["fid"], i["via_decorator"]) for i in callers["items"]] == [
        (fid(cm, "web.py", "lookup_view"), True)
    ]


def test_depth_limit_is_unknown(cm: CodeMap, g: G.CodeGraph) -> None:
    (src,) = source_ids(cm, "web.py", "report")
    res = g.query("flows_to", {"source": src, "sink_kind": "command", "max_depth": 1})
    out = ok(res)
    assert out["status"] == "unknown" and res["complete"] is False


# --- 問い合わせ: その他の関数 -------------------------------------------------------------


def test_function_at(cm: CodeMap, g: G.CodeGraph) -> None:
    alias = g.alias_of("shop/storage/runner.py")
    line = mark("shop/storage/runner.py", "sink-command")
    out = ok(g.query("function_at", {"path": alias, "line": line}))
    assert out["fid"] == fid(cm, "storage/runner.py", "execute_shell")
    top = ok(g.query("function_at", {"path": alias, "line": 3}))
    assert top["fid"] is None and top["scope"] == "module"


def test_callers_and_callees(cm: CodeMap, g: G.CodeGraph) -> None:
    execute = fid(cm, "storage/runner.py", "execute_shell")
    callers = ok(g.query("callers_of", {"fid": execute, "depth": 1}))
    assert {i["fid"] for i in callers["items"]} == {
        fid(cm, "helpers.py", q) for q in ("run_report", "run_fixed", "lookup")
    }
    callees = ok(g.query("callees_of", {"fid": fid(cm, "helpers.py", "run_report"), "depth": 2}))
    kinds = [(i["type"], i["depth"]) for i in callees["items"]]
    assert ("call", 1) in kinds and ("sink", 2) in kinds
    gap = g.query("callees_of", {"fid": fid(cm, "plugins/dispatch.py", "call_plugin"), "depth": 1})
    items = ok(gap)["items"]
    assert {"type": "gap", "reason": "dynamic-getattr"}.items() <= items[0].items()
    assert gap["complete"] is False


def test_summary_of(cm: CodeMap, g: G.CodeGraph) -> None:
    out = ok(g.query("summary_of", {"fid": fid(cm, "web.py", "report")}))
    assert out["marks"]["reaches_sink"] == ["command"]
    assert [s["kind"] for s in out["sources"]] == ["request-query"]
    build = ok(g.query("summary_of", {"fid": fid(cm, "helpers.py", "build_command")}))
    assert build["param_to_return"] == [0]
    assert ok(g.query("summary_of", {"fid": fid(cm, "web.py", "admin")}))["marks"]["auth_check"]
    gaps = ok(g.query("summary_of", {"fid": fid(cm, "plugins/dispatch.py", "forward")}))["gaps"]
    assert gaps == {"star-args": 1}


def test_entries_reaching(cm: CodeMap, g: G.CodeGraph) -> None:
    res = g.query(
        "entries_reaching", {"fid": fid(cm, "storage/runner.py", "execute_shell"), "max_depth": 3}
    )
    out = ok(res)
    assert {e["fid"] for e in out["entries"]} == {
        fid(cm, "web.py", q) for q in ("report", "report_quoted", "label", "lookup_view")
    }
    assert out["status"] == "found"
    # 地図に解決できなかった呼び出しがあるため、呼び出し元の探索は完全とは言えない
    assert res["complete"] is False
    none = g.query(
        "entries_reaching", {"fid": fid(cm, "plugins/dispatch.py", "forward"), "max_depth": 6}
    )
    assert ok(none)["status"] == "unknown"  # 欠けがあるので「無い」とは言わない


def test_results_are_deterministic(cm: CodeMap) -> None:
    a, b = G.CodeGraph(cm), G.CodeGraph(cm)
    (src,) = source_ids(cm, "web.py", "report")
    for fn, args in (
        ("flows_to", {"source": src, "sink_kind": "all", "max_depth": 6}),
        ("callers_of", {"fid": fid(cm, "storage/runner.py", "execute_shell"), "depth": 3}),
        ("summary_of", {"fid": fid(cm, "web.py", "plugin")}),
    ):
        assert json.dumps(a.query(fn, args)) == json.dumps(b.query(fn, args))


# --- 引数の検証 ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fn", "args", "reason"),
    [
        ("eval", {}, "unknown_function"),
        ("callers_of; drop", {"fid": 0, "depth": 1}, "unknown_function"),
        ("callers_of", [], "bad_args"),
        ("callers_of", {"fid": 0}, "missing_argument"),
        ("callers_of", {"fid": 0, "depth": 1, "x": 1}, "unknown_argument"),
        ("callers_of", {"fid": True, "depth": 1}, "bad_type"),
        ("callers_of", {"fid": "0", "depth": 1}, "bad_type"),
        ("callers_of", {"fid": 0.0, "depth": 1}, "bad_type"),
        ("callers_of", {"fid": -1, "depth": 1}, "unknown_id"),
        ("callers_of", {"fid": 10**9, "depth": 1}, "unknown_id"),
        ("callers_of", {"fid": 0, "depth": 0}, "out_of_range"),
        ("callees_of", {"fid": 0, "depth": 4}, "out_of_range"),
        ("entries_reaching", {"fid": 0, "max_depth": 7}, "out_of_range"),
        ("flows_to", {"source": 0, "sink_kind": "rce", "max_depth": 3}, "unknown_sink_kind"),
        ("flows_to", {"source": 0, "sink_kind": "all", "max_depth": 0}, "out_of_range"),
        ("flows_to", {"source": 10**6, "sink_kind": "all", "max_depth": 3}, "unknown_id"),
        ("flows_to", {"sink_kind": "all", "max_depth": 3}, "missing_argument"),
        (
            "flows_to",
            {"source": 0, "fid": 0, "param": 0, "sink_kind": "all", "max_depth": 3},
            "unknown_argument",
        ),
        ("flows_to", {"fid": 0, "sink_kind": "all", "max_depth": 3}, "missing_argument"),
        ("flows_to", {"fid": 0, "param": 64, "sink_kind": "all", "max_depth": 3}, "out_of_range"),
        ("summary_of", {"fid": None}, "bad_type"),
        ("function_at", {"path": "shop/web.py", "line": 1}, "unknown_path"),
        ("function_at", {"path": "../F001.py", "line": 1}, "unknown_path"),
        ("function_at", {"path": "F001.py", "line": 0}, "out_of_range"),
        ("function_at", {"path": "F001.py", "line": 10**6}, "out_of_range"),
    ],
)
def test_query_arguments_are_validated(g: G.CodeGraph, fn: str, args: Any, reason: str) -> None:
    res = g.query(fn, args)
    assert res == {"fn": res["fn"], "ok": False, "reason": reason}
    assert res["fn"] is None or res["fn"] in G.QUERY_FUNCTIONS


def test_param_out_of_function_range(cm: CodeMap, g: G.CodeGraph) -> None:
    f = fid(cm, "helpers.py", "greeting")
    res = g.query("flows_to", {"fid": f, "param": 1, "sink_kind": "all", "max_depth": 3})
    assert res["reason"] == "out_of_range"


# --- 件数と大きさの上限 -------------------------------------------------------------------


def _fan_in_map(tmp_path: Path, n: int, name_len: int) -> CodeMap:
    long = "f" + "x" * (name_len - 1)
    lines = ["import os", "", "def target(a):", "    os.system(a)", ""]
    for i in range(n):
        lines += [f"def {long[: name_len - 4]}{i:04d}(v):", "    target(v)", ""]
    (tmp_path / "fan.py").write_text("\n".join(lines), encoding="utf-8")
    return parse_codemap(json.dumps(A.analyze(tmp_path)))


def test_count_cap_truncates_and_marks_incomplete(tmp_path: Path) -> None:
    cm = _fan_in_map(tmp_path, 120, 8)
    g = G.CodeGraph(cm)
    target = next(f.fid for f in cm.functions if f.qual == "target")
    res = g.query("callers_of", {"fid": target, "depth": 1})
    assert len(ok(res)["items"]) == G.LIMITS["callers_of"] == 50
    assert res["truncated"] is True and res["complete"] is False


def test_size_cap_8kib(tmp_path: Path) -> None:
    cm = _fan_in_map(tmp_path, 60, 100)
    g = G.CodeGraph(cm)
    target = next(f.fid for f in cm.functions if f.qual == "target")
    res = g.query("callers_of", {"fid": target, "depth": 1})
    assert len(json.dumps(res, separators=(",", ":")).encode()) <= G.MAX_RESULT_BYTES == 8192
    assert res["truncated"] is True and res["complete"] is False
    assert 0 < len(ok(res)["items"]) < 50


def test_flow_path_cap(tmp_path: Path) -> None:
    body = ["import os", "", "def entry_fn(request):", "    q = request.args['q']"]
    body += [f"    os.system(q + '{i}')" for i in range(30)]
    (tmp_path / "many.py").write_text("\n".join(body) + "\n", encoding="utf-8")
    cm = parse_codemap(json.dumps(A.analyze(tmp_path)))
    g = G.CodeGraph(cm)
    src = cm.sources[[s.kind for s in cm.sources].index("request-query")].sid
    res = g.query("flows_to", {"source": src, "sink_kind": "command", "max_depth": 2})
    out = ok(res)
    assert len(out["paths"]) == G.LIMITS["flows_to"] == 20
    assert out["status"] == "found" and res["truncated"] is True and res["complete"] is False


def test_truncated_map_never_answers_none(raw: dict[str, Any], cm: CodeMap) -> None:
    data = dict(raw)
    data["truncated"] = ["time_limit"]
    partial = G.CodeGraph(parse_codemap(json.dumps(data)))
    (src,) = source_ids(cm, "web.py", "label")
    res = partial.query("flows_to", {"source": src, "sink_kind": "command", "max_depth": 6})
    assert ok(res)["status"] == "unknown" and res["complete"] is False


def test_names_are_masked(tmp_path: Path) -> None:
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (tmp_path / "m.py").write_text(f"def {token}(a):\n    return a\n", encoding="utf-8")
    cm = parse_codemap(json.dumps(A.analyze(tmp_path)))
    res = G.CodeGraph(cm).query("summary_of", {"fid": 0})
    assert token not in json.dumps(res)


# --- 仲介の分配器（AL-090 の構成 C） --------------------------------------------------------


def _write(tmp_path: Path, name: str, obj: Any) -> Path:
    p = tmp_path / name
    p.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
    return p


def test_dispatcher_answers_fixed_functions(tmp_path: Path, cm: CodeMap, g: G.CodeGraph) -> None:
    session = G.QuerySession(g)
    (src,) = source_ids(cm, "web.py", "report")
    req = {
        "queries": [
            {"fn": "flows_to", "args": {"source": src, "sink_kind": "command", "max_depth": 6}},
            {"fn": "summary_of", "args": {"fid": "__import__('os')"}},
            {"fn": "os.system", "args": {}},
        ]
    }
    out = session.answer_file(_write(tmp_path, "q1.json", req))
    assert out["ok"] is True and out["round"] == 1
    answers = out["answers"]
    assert answers[0]["ok"] is True and answers[0]["result"]["status"] == "found"
    assert answers[1] == {"fn": "summary_of", "ok": False, "reason": "bad_type"}
    assert answers[2] == {"fn": None, "ok": False, "reason": "unknown_function"}
    assert out["queries_used"] == 3 and out["queries_left"] == 17
    log = session.log[0]
    assert len(log["request_sha256"]) == 64 and len(log["answer_sha256"]) == 64
    assert log["request"] == json.dumps(req) and json.loads(log["answer"]) == out


def test_dispatcher_limits_rounds_and_queries(tmp_path: Path, g: G.CodeGraph) -> None:
    session = G.QuerySession(g)
    q = {"fn": "summary_of", "args": {"fid": 0}}
    first = session.answer_file(_write(tmp_path, "a.json", {"queries": [q] * 15}))
    assert first["queries_left"] == 5
    second = session.answer_file(_write(tmp_path, "b.json", {"queries": [q] * 8}))
    assert [a["ok"] for a in second["answers"]] == [True] * 5 + [False] * 3
    assert second["answers"][-1]["reason"] == "query_limit"
    third = session.answer_file(_write(tmp_path, "c.json", {"queries": [q]}))
    assert third == {"ok": False, "reason": "round_limit"}


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        ("not json", "bad_request"),
        ('{"queries": [], "queries": []}', "bad_request"),
        ('{"queries": [{"fn": "summary_of", "args": {"fid": NaN}}]}', "bad_request"),
        ({"queries": [], "cmd": "ls"}, "bad_request"),
        ({"query": []}, "bad_request"),
        ({"queries": {}}, "bad_request"),
        ({"queries": [{"fn": "summary_of"}]}, "bad_request"),
        ({"queries": [{"fn": "summary_of", "args": {"fid": 0}, "eval": "x"}]}, "bad_request"),
        ({"queries": [{"fn": "summary_of", "args": {"fid": 0}}] * 21}, "query_limit"),
        ("[" * 50_000, "request_too_large"),
    ],
)
def test_dispatcher_rejects_bad_requests(
    tmp_path: Path, g: G.CodeGraph, content: Any, reason: str
) -> None:
    session = G.QuerySession(g)
    out = session.answer_file(_write(tmp_path, "bad.json", content))
    assert out == {"ok": False, "reason": reason}


def test_dispatcher_refuses_links(tmp_path: Path, g: G.CodeGraph) -> None:
    real = _write(tmp_path, "real.json", {"queries": []})
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert G.QuerySession(g).answer_file(link) == {"ok": False, "reason": "bad_request"}
