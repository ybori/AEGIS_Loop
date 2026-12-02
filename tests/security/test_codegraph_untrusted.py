"""AL-088 / ADR-031: コードのグラフの安全境界（Docker 非依存、safety）。

- 解析器の追加の項目（仮引数・戻り値・印・源・流れ・欠け）も信頼しない入力: 未知・欠落のキー、
  固定の語以外、範囲外の id・位置・行、件数の上限超過、本文を運び得る文字列で、地図全体を拒否する。
- 問い合わせのモジュールは、プロセス起動・動的評価・動的 import・SQL・getattr を使わない
  （静的試験）。
"""

from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap import model as M

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]

APP = (
    "import os\n"  # 1
    "from flask import Flask, request\n"  # 2
    "app = Flask(__name__)\n"  # 3
    "\n"  # 4
    "@app.route('/x')\n"  # 5
    "def view():\n"  # 6
    "    return helper(request.args['c'])\n"  # 7
    "\n"  # 8
    "def helper(c):\n"  # 9
    "    os.system(c)\n"  # 10
    "    return getattr(os, c)(c)\n"  # 11
)


@pytest.fixture
def good(tmp_path: Path) -> dict[str, Any]:
    p = tmp_path / "snap" / "pkg" / "app.py"
    p.parent.mkdir(parents=True)
    p.write_text(APP, encoding="utf-8")
    return A.analyze(tmp_path / "snap")


def _reject(data: Any) -> None:
    with pytest.raises(M.InvalidCodeMap):
        M.parse_codemap(json.dumps(data))


def _flow(d: dict[str, Any], to: str) -> dict[str, Any]:
    flow: dict[str, Any] = next(f for f in d["flows"] if f["to"] == to)
    return flow


def test_good_graph_output_parses(good: dict[str, Any]) -> None:
    cm = M.parse_codemap(json.dumps(good))
    assert len(cm.sources) == 1 and cm.sources[0].key == "c"
    assert {f.to for f in cm.flows} == {"call", "sink", "gap"}
    assert [g.reason for g in cm.gaps] == ["dynamic-getattr"]
    assert cm.functions[1].params == ("c",) and cm.functions[1].ret == (0,)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.__setitem__("format", 1),  # 旧い形式（グラフの項目なし）は受け付けない
        lambda d: d.__setitem__("sources_catalog", "codemap-sources-v0"),
        lambda d: d.__setitem__("markers_catalog", "x"),
        lambda d: d.pop("flows"),
        lambda d: d.pop("gaps"),
        lambda d: d.pop("sources"),
        # 関数の追加の項目
        lambda d: d["functions"][1].pop("params"),
        lambda d: d["functions"][1].__setitem__("params", ["os.system(c)"]),
        lambda d: d["functions"][1].__setitem__("params", ["c"] * 65),
        lambda d: d["functions"][1].__setitem__("params", "c"),
        lambda d: d["functions"][1].__setitem__("dec", 1),
        lambda d: d["functions"][1].__setitem__("dec", "yes"),
        lambda d: d["functions"][1].__setitem__("marks", ["safe"]),
        lambda d: d["functions"][1].__setitem__("marks", ["auth_check", "auth_check"]),
        lambda d: d["functions"][1].__setitem__("ret", [1]),
        lambda d: d["functions"][1].__setitem__("ret", [0, 0]),
        lambda d: d["functions"][1].__setitem__("ret", [-1]),
        lambda d: d["functions"][1].__setitem__("code", "return c"),
        # 源
        lambda d: d["sources"][0].__setitem__("kind", "anything"),
        lambda d: d["sources"][0].__setitem__("key", "a b"),
        lambda d: d["sources"][0].__setitem__("key", "x" * 101),
        lambda d: d["sources"][0].__setitem__("f", 99),
        lambda d: d["sources"][0].__setitem__("line", 1),  # 関数の外
        lambda d: d["sources"][0].__setitem__("i", 0),  # 仮引数でない源に位置
        lambda d: d["sources"][0].__setitem__("kind", "param"),  # 仮引数の源に位置が無い
        lambda d: d["sources"][0].__setitem__("text", "request.args['c']"),
        # 流れ
        lambda d: _flow(d, "call").__setitem__("a", 64),
        lambda d: _flow(d, "call").__setitem__("a", 1),  # 呼び出し先の仮引数の数を超える
        lambda d: _flow(d, "call").__setitem__("a", None),
        lambda d: _flow(d, "call").__setitem__("t", 99),
        lambda d: _flow(d, "call").__setitem__("t", 0),  # 対応する呼び出しの辺が無い
        lambda d: _flow(d, "call").__setitem__("line", 1),
        lambda d: _flow(d, "call").__setitem__("from", "global"),
        lambda d: _flow(d, "call").__setitem__("o", 5),  # 範囲外の源
        lambda d: _flow(d, "call").__setitem__("from", "param"),  # view に仮引数は無い
        lambda d: _flow(d, "call").__setitem__("to", "shell"),
        lambda d: _flow(d, "sink").__setitem__("t", 5),
        lambda d: _flow(d, "sink").__setitem__("a", -1),
        lambda d: _flow(d, "sink").__setitem__("line", 11),  # 危険な呼び出しの行と違う
        lambda d: _flow(d, "gap").__setitem__("t", 3),
        lambda d: _flow(d, "gap").__setitem__("a", 0),
        lambda d: _flow(d, "gap").__setitem__("expr", "c"),
        lambda d: d["flows"].append(dict(d["flows"][0])),
        # 欠け
        lambda d: d["gaps"][0].__setitem__("reason", "unknown"),
        lambda d: d["gaps"][0].__setitem__("f", 0),  # 関数の範囲外の行になる
        lambda d: d["gaps"][0].__setitem__("line", 3),
        lambda d: d["gaps"].append(dict(d["gaps"][0])),
        lambda d: d["gaps"][0].__setitem__("callee", "getattr(os, c)"),
        lambda d: d.__setitem__("truncated", ["flow_limit", "nope"]),
    ],
)
def test_rejects_malformed_graph_items(good: dict[str, Any], mutate: Any) -> None:
    data = copy.deepcopy(good)
    mutate(data)
    _reject(data)


@pytest.mark.parametrize("limit", ["MAX_FLOWS", "MAX_GAPS", "MAX_SOURCES"])
def test_rejects_too_many_graph_items(
    good: dict[str, Any], monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    monkeypatch.setattr(M, limit, 0)
    _reject(good)


def test_new_truncation_reasons_are_accepted_but_incomplete(good: dict[str, Any]) -> None:
    for reason in ("flow_limit", "gap_limit", "source_limit"):
        data = copy.deepcopy(good)
        data["truncated"] = [reason]
        assert M.parse_codemap(json.dumps(data)).truncated == (reason,)


def test_analyzer_graph_limits_are_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = tmp_path / "pkg" / "app.py"
    p.parent.mkdir(parents=True)
    p.write_text(APP, encoding="utf-8")
    for name, reason in (
        ("MAX_FLOWS", "flow_limit"),
        ("MAX_GAPS", "gap_limit"),
        ("MAX_SOURCES", "source_limit"),
    ):
        with monkeypatch.context() as m:
            m.setattr(A, name, 0)
            cm = M.parse_codemap(json.dumps(A.analyze(tmp_path)))
            assert reason in cm.truncated


# --- 問い合わせのモジュールに実行経路が無い -------------------------------------------------

_FORBIDDEN_MODULES = {
    "subprocess",
    "importlib",
    "runpy",
    "pty",
    "ctypes",
    "shlex",
    "code",
    "sqlite3",
    "sqlalchemy",
    "pickle",
    "marshal",
    "shelve",
    "socket",
    "urllib",
    "http",
}
_FORBIDDEN_CALLS = {
    "exec",
    "eval",
    "compile",
    "__import__",
    "getattr",
    "setattr",
    "system",
    "popen",
    "spawn",
    "execv",
    "execute",
    "executescript",
    "import_module",
}


def test_query_module_has_no_execution_paths_static() -> None:
    path = ROOT / "packages/adapters/src/aegis_adapters/codemap/graph.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            bad += [a.name for a in node.names if a.name.split(".")[0] in _FORBIDDEN_MODULES]
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in _FORBIDDEN_MODULES:
                bad.append(node.module or "")
        elif isinstance(node, ast.Call):
            f = node.func
            name = (
                f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            )
            is_re = (  # re.compile は正規表現
                isinstance(f, ast.Attribute)
                and isinstance(f.value, ast.Name)
                and f.value.id == "re"
            )
            if name in _FORBIDDEN_CALLS and not is_re:
                bad.append(f"call {name} at {node.lineno}")
    assert bad == []
