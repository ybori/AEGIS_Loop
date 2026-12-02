"""ADR-018: ラッパー関数の推定（ast のみ）と生成規則の検証（Docker 非依存）。

合成コードを tmp_path に書き、wrapper_sinks.analyze が「引数を加工なしで危険な呼び出しへ渡す関数」と
その呼び出し箇所だけを返すことを確かめる。規則生成側は、コンテナ出力を信頼しない入力として
識別子・パスを厳格に検証し、対象由来の文字列が規則の構造（YAML）に入り込まないことを確かめる。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters import wrapper_sinks as ws


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _wrappers(res: ws.AnalysisResult) -> set[tuple[str, str, str, str]]:
    return {(w["path"], w["qualname"], w["class"], w["arg_name"]) for w in res.wrappers}


def _sites(res: ws.AnalysisResult) -> set[tuple[str, str, str]]:
    return {(c["path"], c["form"], c["class"]) for c in res.call_sites}


HELPERS = """\
import os
import shlex
import subprocess
from subprocess import run as sp_run


def run_cmd(cmd):
    return os.popen(cmd).read()


def run_prefixed(arg, flag=None):
    full = "ps " + arg
    return os.system(full)


def run_shell(c):
    return sp_run(f"sh -c {c}", shell=True)


def run_list(c):
    return subprocess.run(["ls", c])


def run_quoted(c):
    return os.system("ls " + shlex.quote(c))


def run_reassigned(c):
    c = c.strip()
    return os.system(c)


def run_fixed(c):
    return os.system("uptime")


def chain(x):
    return run_cmd(x)


def chain2(y):
    return chain(y)


def chain3(z):
    return chain2(z)


def evaluate(expr):
    return eval(expr)
"""


def test_detects_direct_wrappers_and_chains(tmp_path: Path) -> None:
    root = _write(tmp_path, {"pkg/__init__.py": "", "pkg/helpers.py": HELPERS})
    res = ws.analyze(root)
    got = _wrappers(res)
    assert ("pkg/helpers.py", "run_cmd", "command", "cmd") in got
    assert ("pkg/helpers.py", "run_prefixed", "command", "arg") in got  # ローカル変数経由
    assert ("pkg/helpers.py", "run_shell", "command", "c") in got  # from-import の別名 + shell=True
    assert ("pkg/helpers.py", "chain", "command", "x") in got  # 深さ 2
    assert ("pkg/helpers.py", "chain2", "command", "y") in got  # 深さ 3
    assert ("pkg/helpers.py", "evaluate", "code-eval", "expr") in got
    depth = {w["qualname"]: w["depth"] for w in res.wrappers}
    assert depth["run_cmd"] == 1 and depth["chain"] == 2 and depth["chain2"] == 3


def test_negatives_are_not_wrappers(tmp_path: Path) -> None:
    root = _write(tmp_path, {"pkg/__init__.py": "", "pkg/helpers.py": HELPERS})
    names = {w["qualname"] for w in ws.analyze(root).wrappers}
    assert "run_list" not in names  # shell を通さないリスト引数
    assert "run_quoted" not in names  # shlex.quote（関数呼び出し）を通すと追跡を切る
    assert "run_reassigned" not in names  # 再代入される引数は加工ありとみなす
    assert "run_fixed" not in names  # 固定文字列だけ
    assert "chain3" not in names  # 深さ上限（MAX_DEPTH=3）を超える


def test_call_sites_across_files_with_aliases(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/helpers.py": HELPERS,
            "pkg/views.py": (
                "from pkg import helpers\n"
                "from pkg.helpers import run_cmd as rc\n"
                "import pkg.helpers as h\n"
                "from . import helpers as rel\n"
                "from .helpers import evaluate\n"
                "\n"
                "def a(q):\n"
                "    helpers.run_cmd(q)\n"
                "    rc(q)\n"
                "    h.run_prefixed(q)\n"
                "    rel.chain(q)\n"
                "    evaluate(q)\n"
                "    helpers.run_list(q)\n"
            ),
        },
    )
    sites = _sites(ws.analyze(root))
    assert ("pkg/views.py", "helpers.run_cmd", "command") in sites
    assert ("pkg/views.py", "rc", "command") in sites
    assert ("pkg/views.py", "h.run_prefixed", "command") in sites
    assert ("pkg/views.py", "rel.chain", "command") in sites
    assert ("pkg/views.py", "evaluate", "code-eval") in sites
    assert not any(form == "helpers.run_list" for _, form, _ in sites)


def test_method_wrappers_called_through_self(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "svc.py": (
                "import os\n"
                "\n"
                "class Runner:\n"
                "    def _exec(self, command):\n"
                "        return os.system(command)\n"
                "\n"
                "    def handle(self, user_value):\n"
                "        return self._exec('echo ' + user_value)\n"
                "\n"
                "    @staticmethod\n"
                "    def static_exec(command):\n"
                "        return os.popen(command)\n"
                "\n"
                "class Other:\n"
                "    def handle(self, v):\n"
                "        return self._exec(v)\n"
            )
        },
    )
    res = ws.analyze(root)
    got = _wrappers(res)
    assert ("svc.py", "Runner._exec", "command", "command") in got
    assert ("svc.py", "Runner.static_exec", "command", "command") in got
    sites = [c for c in res.call_sites if c["form"] == "self._exec"]
    # Other._exec は存在しないので Other.handle の呼び出しは対象外
    assert [(c["class_scope"], c["arg_index"]) for c in sites] == [("Runner", 0)]


def test_dvga_like_resolver_flow(tmp_path: Path) -> None:
    """GraphQL リゾルバー引数 → 別ファイルの helpers.run_cmd → os.popen（DVGA 型の合成例）。"""

    root = _write(
        tmp_path,
        {
            "core/__init__.py": "",
            "core/helpers.py": "import os\n\ndef run_cmd(cmd):\n  return os.popen(cmd).read()\n",
            "core/views.py": (
                "from core import helpers\n"
                "\n"
                "class Query:\n"
                "  def resolve_debug(self, info, arg=None):\n"
                "    return helpers.run_cmd('ps {}'.format(arg))\n"
                "  def resolve_health(self, info):\n"
                "    return helpers.run_cmd('uptime')\n"
            ),
        },
    )
    res = ws.analyze(root)
    assert ("core/views.py", "helpers.run_cmd", "command") in _sites(res)
    # 定数だけを渡す呼び出しも呼び出し箇所としては返る（リテラル除外は生成規則側で行う）
    rules = ws.build_rules(ws.parse_analysis(json.dumps(res.to_json())))
    (rule,) = [r for r in rules["rules"] if r["paths"]["include"] == ["/core/views.py"]]
    blocks = rule["pattern-either"]
    assert {"pattern-not": 'helpers.run_cmd("...", ...)'} in blocks[0]["patterns"]


def test_src_layout_and_script_names(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "src/app/__init__.py": "",
            "src/app/util.py": "import os\n\ndef sh(c):\n    os.system(c)\n",
            "src/app/main.py": "from app.util import sh\n\ndef go(x):\n    sh(x)\n",
            "Lab-1/run-me.py": "import os\n\ndef w(c):\n    os.system(c)\n\ndef m(v):\n    w(v)\n",
        },
    )
    res = ws.analyze(root)
    assert res.files_skipped == 0
    sites = _sites(res)
    assert ("src/app/main.py", "sh", "command") in sites  # 後方一致で app.util に解決
    assert ("Lab-1/run-me.py", "w", "command") in sites  # import できない名前のスクリプト


@pytest.mark.safety  # AL-067: 対象コードを import・実行しない
def test_deterministic_and_never_executes(tmp_path: Path) -> None:
    marker = tmp_path / "executed"
    root = _write(
        tmp_path / "snap",
        {
            "boom.py": f"open({str(marker)!r}, 'w').write('x')\nimport os\n\ndef f(c):\n"
            "    os.system(c)\n",
            "use.py": "from boom import f\n\ndef g(x):\n    f(x)\n",
        },
    )
    a = ws.analyze(root).to_json()
    b = ws.analyze(root).to_json()
    assert a == b
    assert not marker.exists()  # 構文解析のみ（import・実行しない）


@pytest.mark.safety  # AL-067: シンボリックリンクをたどらない・上限を守る
def test_bounds_skip_large_unparsable_and_symlinked_files(tmp_path: Path) -> None:
    root = tmp_path / "snap"
    root.mkdir()
    (root / "big.py").write_text("x = 1\n" * (ws.MAX_FILE_BYTES // 6 + 10), encoding="utf-8")
    (root / "py2.py").write_text("print 'hello'\n", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("import os\n\ndef f(c):\n    os.system(c)\n", encoding="utf-8")
    os.symlink(outside, root / "link.py")
    res = ws.analyze(root)
    assert res.files_parsed == 0
    assert res.files_skipped == 2  # 大きすぎる 1 + 構文エラー 1（リンクは数えずたどらない）
    assert res.wrappers == []


def test_file_limit_marks_truncation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _write(tmp_path, {f"m{i}.py": "x = 1\n" for i in range(5)})
    monkeypatch.setattr(ws, "MAX_FILES", 3)
    res = ws.analyze(root)
    assert res.files_parsed == 3
    assert res.to_json()["truncated"] == ["file_limit"]


def test_main_writes_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _write(tmp_path, {"a.py": "import os\n\ndef f(c):\n    os.system(c)\n"})
    assert ws.main([str(root)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["format"] == ws.FORMAT_VERSION and len(out["wrappers"]) == 1
    assert ws.main([]) == 2
    assert ws.main([str(tmp_path / "missing")]) == 2


# --- 規則生成: コンテナ出力の検証（安全境界） ---------------------------------------------


def _strings(obj: object) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() for s in (*_strings(k), *_strings(v))]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v)]
    return []


def _analysis(**site: Any) -> str:
    base: dict[str, Any] = {
        "path": "core/views.py",
        "class": "command",
        "form": "helpers.run_cmd",
        "class_scope": None,
        "arg_index": 0,
        "arg_name": "cmd",
    }
    base.update(site)
    return json.dumps(
        {
            "format": 1,
            "files_parsed": 1,
            "files_skipped": 0,
            "truncated": [],
            "wrappers": [],
            "call_sites": [base],
        }
    )


@pytest.mark.safety
@pytest.mark.parametrize(
    "override",
    [
        {"path": "core/views.py\n- id: injected"},
        {"path": "../etc/passwd.py"},
        {"path": "/abs/path.py"},
        {"path": "core/*.py"},
        {"path": "core/views.txt"},
        {"path": 'core/vi"ews.py'},
        {"form": "helpers.run_cmd($X); os.system"},
        {"form": "helpers.run_cmd\n  - pattern: $Y"},
        {"form": "helpers..run_cmd"},
        {"form": "a.b.c.d.e.f.g"},
        {"form": "import.run"},
        {"form": "ｈelpers.run_cmd"},
        {"arg_name": "cmd=1, x"},
        {"arg_name": "class"},
        {"arg_index": -1},
        {"arg_index": 99},
        {"arg_index": True},
        {"arg_index": "0"},
        {"class": "sql-injection"},
        {"class": "command\n"},
        {"class_scope": "Runner"},  # self. 形式でないのに class_scope がある
        {"form": "self.run", "class_scope": None},
        {"form": "self.run", "class_scope": "^.*$"},
    ],
)
def test_untrusted_analysis_fields_are_rejected(override: dict[str, Any]) -> None:
    with pytest.raises(ws.InvalidAnalysis):
        ws.parse_analysis(_analysis(**override))


@pytest.mark.safety
@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        json.dumps({"format": 2, "call_sites": [], "wrappers": []}),
        json.dumps(
            {
                "format": 1,
                "files_parsed": 0,
                "files_skipped": 0,
                "truncated": ["something-else"],
                "wrappers": [],
                "call_sites": [],
            }
        ),
        json.dumps(
            {
                "format": 1,
                "files_parsed": -1,
                "files_skipped": 0,
                "truncated": [],
                "wrappers": [],
                "call_sites": [],
            }
        ),
        json.dumps(
            {
                "format": 1,
                "files_parsed": 0,
                "files_skipped": 0,
                "truncated": [],
                "wrappers": [],
                "call_sites": ["x"],
            }
        ),
    ],
)
def test_malformed_analysis_is_rejected(text: str) -> None:
    with pytest.raises(ws.InvalidAnalysis):
        ws.parse_analysis(text)


@pytest.mark.safety
def test_too_many_call_sites_rejected() -> None:
    site = json.loads(_analysis())["call_sites"][0]
    data = json.loads(_analysis())
    data["call_sites"] = [site] * (ws.MAX_CALL_SITES + 1)
    with pytest.raises(ws.InvalidAnalysis):
        ws.parse_analysis(json.dumps(data))


@pytest.mark.safety
def test_generated_rules_use_fixed_ids_and_only_validated_parts() -> None:
    parsed = ws.parse_analysis(_analysis(arg_index=2, arg_name="command"))
    text = ws.rules_text(parsed)
    rules = json.loads(text)["rules"]  # JSON（YAML の部分集合）として読める
    (rule,) = rules
    assert rule["id"] == "aegis.python.wrapped-sink.command"
    assert rule["paths"] == {"include": ["/core/views.py"]}
    assert rule["metadata"] == {"category": "input", "confidence": "LOW"}
    positional, keyword_form = rule["pattern-either"]
    assert positional["patterns"] == [
        {"pattern": "helpers.run_cmd($A0, $A1, $X, ...)"},
        {"pattern-not": 'helpers.run_cmd($A0, $A1, "...", ...)'},
    ]
    assert keyword_form["patterns"] == [
        {"pattern": "helpers.run_cmd(..., command=$X, ...)"},
        {"pattern-not": 'helpers.run_cmd(..., command="...", ...)'},
    ]
    assert all("\n" not in v for v in _strings(rule))  # 値に改行（YAML 構造）を含まない


@pytest.mark.safety
def test_method_rule_is_scoped_to_class() -> None:
    parsed = ws.parse_analysis(_analysis(form="self._exec", class_scope="Runner"))
    (rule,) = ws.build_rules(parsed)["rules"]
    block = rule["pattern-either"][0]["patterns"]
    assert block[0] == {"pattern-inside": "class $AEGIS_CLS(...):\n  ..."}
    assert block[-1] == {"metavariable-regex": {"metavariable": "$AEGIS_CLS", "regex": "^Runner$"}}


@pytest.mark.safety
def test_rule_count_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    data = json.loads(_analysis())
    site = data["call_sites"][0]
    data["call_sites"] = [dict(site, path=f"m{i}.py") for i in range(10)]
    monkeypatch.setattr(ws, "MAX_RULES", 4)
    assert ws.rule_count(ws.parse_analysis(json.dumps(data))) == 4


@pytest.mark.safety
def test_every_sink_class_has_catalog_entries(repo_root: Path) -> None:
    from aegis_adapters import semgrep
    from aegis_core.explanations import ExplanationLibrary

    lib = ExplanationLibrary.load(repo_root / "config" / "explanations")
    for cls in ws.SINK_CLASSES:
        rid = ws.RULE_ID_PREFIX + cls
        assert rid in semgrep._CATEGORIES, rid
        assert rid in semgrep._SUMMARIES, rid
        assert rid in lib.rule_ids(), rid
    for sink in ws.BASE_SINKS.values():
        assert sink.cls in ws.SINK_CLASSES
