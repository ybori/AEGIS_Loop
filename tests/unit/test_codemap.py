"""AL-048 / ADR-021 §K: コードの地図（入口・危険な呼び出し・呼び出しの関係）と経路の切り出し。

固定の合成フィクスチャ（fixtures/codemap-cases、``# MARK:<name>`` が行の目印）を ``ast`` で
構文解析だけし（import・実行しない）、入口・危険な呼び出し・呼び出しの関係・スライス・網羅の
指標・差分による再レビュー対象が期待どおりであることを確かめる。Docker 非依存。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap.coverage import (
    carry_over,
    changed_line_ranges,
    coverage_document,
    coverage_metrics,
    slices_touching,
)
from aegis_adapters.codemap.model import CodeMap, parse_codemap
from aegis_adapters.codemap.slicer import SliceConfig, build_slices

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "codemap-cases"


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
    # 解析器の出力は、ホスト側の厳格な検証をそのまま通る
    return parse_codemap(json.dumps(raw))


def _fn(cm: CodeMap, path: str, qual: str) -> int:
    hits = [f.fid for f in cm.functions if f.path == path and f.qual == qual]
    assert len(hits) == 1, (path, qual)
    return hits[0]


def _entry_kinds(cm: CodeMap, path: str, qual: str) -> set[str]:
    fid = _fn(cm, path, qual)
    return {e.kind for e in cm.entries if e.fid == fid}


def _sinks(cm: CodeMap) -> set[tuple[str, int, str]]:
    return {(s.path, s.line, s.kind) for s in cm.sinks}


# --- 一覧（inventory） ---------------------------------------------------------------


def test_inventory_modules_functions_classes_imports(cm: CodeMap) -> None:
    paths = {m.path for m in cm.modules}
    assert "flaskapp/app.py" in paths and "djapp/shop/views.py" in paths
    assert cm.files_skipped == 0 and not cm.truncated
    views = cm.module("djapp/shop/views.py")
    assert views.module == "djapp.shop.views"
    assert {c.name for c in views.classes} == {"ItemView", "ItemViewSet"}
    item_view = next(c for c in views.classes if c.name == "ItemView")
    assert item_view.start == mark("djapp/shop/views.py", "dj-classview") - 1
    assert item_view.bases == ("View",)
    app = cm.module("flaskapp/app.py")
    assert ("get_remote", "flaskapp.utils.fetch", "symbol") in app.imports
    assert ("utils", "flaskapp.utils", "module") in app.imports
    # 入れ子の関数は外側の関数を親に持ち、範囲はその内側
    inner = _fn(cm, "flaskapp/app.py", "create_app.inner_view")
    parent = cm.functions[inner].parent
    assert parent is not None and cm.functions[parent].qual == "create_app"
    f = cm.functions[_fn(cm, "flaskapp/app.py", "ping")]
    assert f.start == mark("flaskapp/app.py", "ping") - 1  # デコレーターの行から
    assert f.chars > 0


@pytest.mark.safety  # AL-067: コードの地図に本文を出さない（ADR-021 §K.2）
def test_no_code_text_in_output(raw: dict[str, Any]) -> None:
    text = json.dumps(raw)
    for needle in ("check_output(cmd", "SELECT * FROM", "ping -c 1", "request.args"):
        assert needle not in text


# --- 入口 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "qual", "kind"),
    [
        ("flaskapp/app.py", "ping", "http-route"),
        ("flaskapp/app.py", "fetch_view", "http-route"),
        ("flaskapp/app.py", "create_app.inner_view", "http-route"),
        ("fastapiapp/main.py", "import_doc", "http-route"),
        ("fastapiapp/main.py", "ws_endpoint", "http-route"),
        ("fastapiapp/main.py", "application", "wsgi-asgi"),
        ("djapp/shop/views.py", "search", "url-pattern"),
        ("djapp/shop/views.py", "search", "request-handler"),
        ("djapp/shop/views.py", "legacy", "url-pattern"),
        ("djapp/shop/views.py", "ItemView.get", "class-view"),
        ("djapp/shop/views.py", "ItemView.get", "url-pattern"),
        ("djapp/shop/views.py", "ItemViewSet.list", "class-view"),
        ("djapp/shop/views.py", "ItemViewSet.export", "class-view"),
        ("gqlapp/schema.py", "Query.resolve_debug", "graphql-resolver"),
        ("gqlapp/schema.py", "CreateUser.mutate", "graphql-resolver"),
        ("gqlapp/schema.py", "resolve_hello", "graphql-resolver"),
        ("gqlapp/schema.py", "SQuery.item", "graphql-resolver"),
        ("tasksapp/tasks.py", "restore", "task"),
        ("tasksapp/tasks.py", "cleanup", "task"),
        ("cliapp/cli.py", "main", "cli"),
        ("cliapp/cli.py", "clean", "cli"),
        ("cliapp/cli.py", "sync", "cli"),
        ("cliapp/cli.py", "started_from_main_block", "cli"),
        ("handlers/server.py", "Handler.do_GET", "http-handler"),
        ("handlers/server.py", "Handler.do_POST", "http-handler"),
        ("handlers/server.py", "wsgi_app", "wsgi-asgi"),
        ("llmapp/tools.py", "calculator", "llm-tool"),
        ("llmapp/tools.py", "query_memory", "llm-tool"),
        ("llmapp/tools.py", "unpack", "llm-tool"),
        ("llmapp/tools.py", "read_doc", "llm-tool"),
    ],
)
def test_entry_points(cm: CodeMap, path: str, qual: str, kind: str) -> None:
    assert kind in _entry_kinds(cm, path, qual)


@pytest.mark.parametrize(
    ("path", "qual"),
    [
        ("flaskapp/app.py", "not_an_entry"),
        ("flaskapp/app.py", "create_app"),
        ("flaskapp/utils.py", "_shell"),
        ("djapp/shop/views.py", "ItemView.helper"),
        ("cliapp/cli.py", "run"),
        ("misc/patterns.py", "caller"),
    ],
)
def test_non_entries(cm: CodeMap, path: str, qual: str) -> None:
    assert _entry_kinds(cm, path, qual) == set()


# --- 危険な呼び出し -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "name", "kind"),
    [
        ("flaskapp/utils.py", "shell-sink", "command"),  # import subprocess as sp
        ("flaskapp/utils.py", "ssrf-sink", "ssrf"),
        ("flaskapp/utils.py", "unused-open", "file"),
        ("flaskapp/app.py", "redirect", "redirect"),
        ("djapp/shop/views.py", "dj-sql", "sql"),
        ("djapp/shop/views.py", "dj-raw", "sql"),
        ("fastapiapp/service.py", "fa-httpx", "ssrf"),
        ("fastapiapp/service.py", "fa-yaml", "deserialization"),
        ("gqlapp/schema.py", "gql-popen", "command"),
        ("gqlapp/schema.py", "gql-eval", "code-eval"),
        ("tasksapp/tasks.py", "task-pickle", "deserialization"),
        ("tasksapp/tasks.py", "task-rmtree", "file"),
        ("llmapp/tools.py", "tool-eval", "code-eval"),
        ("llmapp/tools.py", "tool-sql", "sql"),
        ("llmapp/tools.py", "tool-extract", "archive"),
        ("llmapp/tools.py", "tool-open", "file"),
        ("wrapapp/lib/db.py", "wrap-execute", "sql"),
        ("wrapapp/lib/shell.py", "wrap-system", "command"),  # from os import system as run_it
        ("cliapp/cli.py", "cli-subprocess", "command"),
        ("handlers/server.py", "hh-popen", "command"),
        ("handlers/server.py", "hh-xml", "xml"),
        ("misc/patterns.py", "misc-from-string", "template"),
        ("misc/patterns.py", "misc-np-pickle", "deserialization"),
        ("misc/patterns.py", "misc-ldap", "ldap"),
        ("misc/patterns.py", "misc-md5", "weak-crypto"),
        ("misc/patterns.py", "misc-random", "insecure-random"),
    ],
)
def test_sinks(cm: CodeMap, path: str, name: str, kind: str) -> None:
    assert (path, mark(path, name), kind) in _sinks(cm)


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("fastapiapp/service.py", "fa-yaml-safe"),  # Loader=SafeLoader
        ("misc/patterns.py", "misc-np-safe"),  # allow_pickle なし
        ("misc/patterns.py", "misc-const-open"),  # 定数のパス
    ],
)
def test_safe_forms_are_not_sinks(cm: CodeMap, path: str, name: str) -> None:
    line = mark(path, name)
    assert not any(s.path == path and s.line == line for s in cm.sinks)


def test_catalog_is_versioned_and_tiered() -> None:
    assert A.CATALOG_VERSION.startswith("codemap-catalog-v")
    assert set(A.SINK_TIERS) == A.SINK_KINDS
    assert set(A.QUALIFIED_SINKS.values()) <= A.SINK_KINDS
    assert {k for k, _ in A.METHOD_SINKS.values()} <= A.SINK_KINDS


def test_config_sinks_generated_at_runtime(tmp_path: Path) -> None:
    # 秘密値らしい代入はリポジトリに置かず、ここで生成する（fixtures/README.md）
    fake = "x" * 12
    (tmp_path / "settings.py").write_text(
        f'SECRET_KEY = "{fake}"\nDEBUG = True\nNAME = "{fake}"\napp = None\napp.run(debug=True)\n',
        encoding="utf-8",
    )
    cm = parse_codemap(json.dumps(A.analyze(tmp_path)))
    got = {(s.line, s.kind, s.callee) for s in cm.sinks}
    assert got == {(1, "config", "SECRET_KEY"), (2, "config", "DEBUG"), (5, "config", "debug")}
    assert all(s.fid is None and s.start <= s.line <= s.end for s in cm.sinks)
    assert fake not in json.dumps(A.analyze(tmp_path))


# --- 呼び出しの関係 -----------------------------------------------------------------------


def _edges(cm: CodeMap) -> set[tuple[str, str, str]]:
    F = cm.functions
    return {(F[c.caller].qual, F[c.callee].qual, c.how) for c in cm.calls}


@pytest.mark.parametrize(
    "edge",
    [
        ("ping", "run_ping", "exact"),  # module.func（import した別名のモジュール）
        ("fetch_view", "fetch", "exact"),  # from x import f as g
        ("run_ping", "_shell", "exact"),  # 同じモジュールの関数
        ("create_app.inner_view", "run_ping", "exact"),  # 入れ子の関数
        ("import_doc", "Loader.load_remote", "exact"),  # Cls().m()
        ("Loader.load_remote", "Loader.parse", "exact"),  # self.m()
        ("lookup", "Service.lookup", "exact"),  # x = Cls(); x.m()
        ("Service.lookup", "Database.query", "exact"),  # self.db = Cls()（別ファイル）; self.db.m()
        ("tool_view", "run_tool", "exact"),  # from pkg import mod as alias
        ("ping_b", "ping_a", "exact"),  # 相互再帰
        ("self_loop", "self_loop", "exact"),  # 自己再帰
        ("caller", "Uniq.very_specific_operation", "name"),  # 受け手不明・同名が 1 つだけ
    ],
)
def test_call_edges(cm: CodeMap, edge: tuple[str, str, str]) -> None:
    assert edge in _edges(cm)


def test_outer_function_does_not_own_nested_calls(cm: CodeMap) -> None:
    assert ("create_app", "run_ping", "exact") not in _edges(cm)


def test_unresolved_calls_are_counted(cm: CodeMap) -> None:
    dyn = cm.functions[_fn(cm, "wrapapp/web.py", "dyn")]
    assert dyn.unresolved >= 1  # getattr(sh, handler)()
    assert cm.unresolved_calls >= dyn.unresolved


# --- スライス -------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def slices(cm: CodeMap) -> Any:
    return build_slices(cm)


def _entry_slice(ss: Any, entry: str, sink_path: str, sink_mark: str) -> Any:
    line = mark(sink_path, sink_mark)
    hits = [
        s
        for s in ss.slices
        if s.kind == "entry"
        and s.entry is not None
        and s.entry.qual == entry
        and s.sink is not None
        and (s.sink.path, s.sink.line) == (sink_path, line)
    ]
    assert hits, (entry, sink_path, sink_mark)
    return hits[0]


def test_cross_file_slice_orders_spans_from_entry_to_sink(slices: Any) -> None:
    s = _entry_slice(slices, "ping", "flaskapp/utils.py", "shell-sink")
    assert [sp.qual for sp in s.spans] == ["ping", "run_ping", "_shell"]
    assert [sp.path for sp in s.spans] == [
        "flaskapp/app.py",
        "flaskapp/utils.py",
        "flaskapp/utils.py",
    ]
    assert s.depth == 2 and s.spans[-1].start <= s.sink.line <= s.spans[-1].end
    assert s.lines == sum(sp.lines for sp in s.spans)
    assert len(s.id) == 64 and len(s.path_key) == 64


@pytest.mark.parametrize(
    ("entry", "sink_path", "sink_mark"),
    [
        ("create_app.inner_view", "flaskapp/utils.py", "shell-sink"),
        ("fetch_view", "flaskapp/utils.py", "ssrf-sink"),
        ("import_doc", "fastapiapp/service.py", "fa-yaml"),
        ("lookup", "wrapapp/lib/db.py", "wrap-execute"),
        ("tool_view", "wrapapp/lib/shell.py", "wrap-system"),
        ("search", "djapp/shop/views.py", "dj-sql"),
        ("calculator", "llmapp/tools.py", "tool-eval"),
        ("query_memory", "llmapp/tools.py", "tool-sql"),
        ("main", "cliapp/cli.py", "cli-subprocess"),
        ("Handler.do_GET", "handlers/server.py", "hh-popen"),
        ("restore", "tasksapp/tasks.py", "task-pickle"),
    ],
)
def test_entry_slices(slices: Any, entry: str, sink_path: str, sink_mark: str) -> None:
    _entry_slice(slices, entry, sink_path, sink_mark)


def test_depth_limit_and_cycles(cm: CodeMap) -> None:
    # entry_a → ping_a → deep_1 → deep_2 → deep_3 → deep_4（5 段）: 既定の深さ 4 では届かない
    ss = build_slices(cm)
    sink_line = mark("cycles/graph.py", "cyc-deep-sink")
    entry_hits = [
        s
        for s in ss.slices
        if s.kind == "entry"
        and s.sink is not None
        and s.sink.key[:2] == ("cycles/graph.py", sink_line)
    ]
    assert entry_hits == []
    only = [
        s
        for s in ss.slices
        if s.kind == "sink-only" and s.sink and s.sink.key[:2] == ("cycles/graph.py", sink_line)
    ]
    assert len(only) == 1 and [sp.qual for sp in only[0].spans] == ["deep_4"]
    assert ss.unreached_by_depth >= 1
    deeper = build_slices(cm, SliceConfig(max_depth=5))
    hit = [
        s
        for s in deeper.slices
        if s.kind == "entry"
        and s.sink is not None
        and s.sink.key[:2] == ("cycles/graph.py", sink_line)
    ]
    assert len(hit) == 1
    quals = [sp.qual for sp in hit[0].spans]
    assert quals == ["entry_a", "ping_a", "deep_1", "deep_2", "deep_3", "deep_4"]
    assert len(set(quals)) == len(quals)  # 循環（ping_a ↔ ping_b）を繰り返さない


def test_sink_only_and_entry_only(slices: Any) -> None:
    kinds = {s.kind for s in slices.slices}
    assert kinds == {"entry", "sink-only", "entry-only"}
    unused = mark("flaskapp/utils.py", "unused-open")
    so = [
        s
        for s in slices.slices
        if s.sink is not None and (s.sink.path, s.sink.line) == ("flaskapp/utils.py", unused)
    ]
    assert [s.kind for s in so] == ["sink-only"]
    eo = [s for s in slices.slices if s.kind == "entry-only"]
    assert any(s.entry is not None and s.entry.qual == "CreateUser.mutate" for s in eo)
    # 優先度: 入口からの経路 > 危険な呼び出しだけ > 入口だけ
    pr = {k: [s.priority for s in slices.slices if s.kind == k] for k in kinds}
    assert min(pr["entry"]) > max(pr["sink-only"]) > max(pr["entry-only"])
    assert [s.priority for s in slices.slices] == sorted(
        (s.priority for s in slices.slices), reverse=True
    )


def test_slices_are_deterministic(cm: CodeMap) -> None:
    a = [s.id for s in build_slices(cm).slices]
    b = [s.id for s in build_slices(cm).slices]
    assert a == b and len(set(a)) == len(a)


def test_budget_trims_to_windows(tmp_path: Path) -> None:
    body = "\n".join(f"    x{i} = {i}" for i in range(300))
    (tmp_path / "app.py").write_text(
        "import os\nfrom flask import Flask\napp = Flask(__name__)\n\n"
        "@app.route('/x')\ndef view():\n" + body + "\n    return helper()\n\n"
        "def helper():\n" + body + "\n    return os.system('date')\n",
        encoding="utf-8",
    )
    cm = parse_codemap(json.dumps(A.analyze(tmp_path)))
    ss = build_slices(cm, SliceConfig(max_lines=100, max_chars=10_000))
    s = next(s for s in ss.slices if s.kind == "entry")
    assert s.lines <= 100 and s.chars_est <= 10_000 and not s.over_budget
    assert all(sp.trimmed for sp in s.spans)
    assert s.spans[-1].start <= s.sink.line <= s.spans[-1].end
    call_line = next(c.line for c in cm.calls)
    assert s.spans[0].start <= call_line <= s.spans[0].end


def test_fanout_and_slice_limits(cm: CodeMap) -> None:
    ss = build_slices(cm, SliceConfig(max_slices=3))
    assert len(ss.slices) == 3 and "slice_limit" in ss.truncated
    ss2 = build_slices(cm, SliceConfig(max_fanout=1))
    assert "fanout_limit" in ss2.truncated


# --- 網羅・記憶・差分 ------------------------------------------------------------------


def test_coverage_metrics(cm: CodeMap, slices: Any) -> None:
    m = coverage_metrics(cm, slices)
    assert m["functions_total"] == len(cm.functions)
    assert 0 < m["functions_in_slices"] <= m["functions_total"]
    assert 0 < m["sinks_reached_from_entry"] < m["sinks_total"]
    assert m["calls_unresolved"] == cm.unresolved_calls
    assert m["slices_total"] == m["slices_entry"] + m["slices_sink_only"] + m["slices_entry_only"]
    assert m["lines_in_slices_unique"] <= m["lines_total"]


@pytest.mark.safety  # AL-067: 網羅の記録に本文を出さない（ADR-021 §K.2）
def test_coverage_document_has_no_code_and_review_slots(cm: CodeMap, slices: Any) -> None:
    doc = coverage_document(cm, slices, commit="a" * 40)
    text = json.dumps(doc)
    assert "check_output(cmd" not in text and "SELECT * FROM" not in text
    assert doc["catalog"] == A.CATALOG_VERSION
    assert all(s["review"]["status"] == "pending" for s in doc["slices"])
    assert all(m["summary"] is None for m in doc["modules"])
    assert json.dumps(coverage_document(cm, slices, commit="a" * 40)) == text  # 決定的


def test_changed_line_ranges() -> None:
    old = "a\nb\nc\nd\n"
    assert changed_line_ranges(old, old) == []
    assert changed_line_ranges(old, "a\nB\nc\nd\n") == [(2, 2)]
    assert changed_line_ranges(old, "a\nb\nX\nY\nc\nd\n") == [(3, 4)]
    assert changed_line_ranges(old, "a\nd\n") == [(1, 2)]  # 削除は前後の行
    assert changed_line_ranges(None, "a\nb\n") == [(1, 2)]
    assert changed_line_ranges(old, None) == []


def test_incremental_review_and_carry_over(cm: CodeMap, slices: Any) -> None:
    doc = coverage_document(cm, slices)
    for s in doc["slices"]:
        s["review"] = {
            "status": "reviewed",
            "reviewer": "human:test",
            "reviewed_at": "2026-12-01T00:00:00Z",
            "verdict": "no-issue",
            "content_sha256": None,
        }
    shell_line = mark("flaskapp/utils.py", "shell-sink")
    changes = {"flaskapp/utils.py": [(shell_line, shell_line)]}
    touched = slices_touching(slices.slices, changes)
    assert touched and touched == slices_touching(doc["slices"], changes)
    for sid in touched:
        sl = next(s for s in slices.slices if s.id == sid)
        assert any(sp.path == "flaskapp/utils.py" for sp in sl.spans)
    new_doc = coverage_document(cm, slices)
    stats = carry_over(doc, new_doc, touched)
    assert stats["needs_review"] == len(touched)
    assert stats["carried"] == len(new_doc["slices"]) - len(touched)
    # カタログの版が違えば引き継がない
    other = coverage_document(cm, slices)
    doc["catalog"] = "codemap-catalog-v0"
    assert carry_over(doc, other, [])["carried"] == 0
