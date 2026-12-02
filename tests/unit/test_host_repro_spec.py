"""AL-073 / ADR-026 案 G（T11-O4・T11-O8）: ホスト判定の再現テストの仕様をホストで厳密に検証する。

仕様（`security_tests/*.repro.json`）は人がコミットしたデータで、差分の禁止パス。モジュール名・関数名は
識別子に限り、対象のスナップショット内の通常のファイルだけを呼べる。
入力・期待は上限つきの JSON の値、
期待の種類と例外の型は固定の語彙だけ。違反は全体を拒否する（→ 再現の結果は unknown）。
固定の合成フィクスチャ（tests/ 内で生成）だけを使う。
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from aegis_api.host_repro import (
    ALLOWED_EXCEPTIONS,
    MAX_CASES,
    MAX_SPEC_BYTES,
    MAX_SPEC_FILES,
    ExpectKind,
    SpecError,
    canonical,
    has_host_repro_specs,
    host_repro_digest,
    load_specs,
    parse_spec,
)
from aegis_core.patching import PatchRejected, validate_patch
from tests.host_repro_support import SPEC, VULNERABLE, write_project

pytestmark = pytest.mark.safety


def _case(**over: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "c1",
        "module": "app",
        "function": "safe_name",
        "args": ["x"],
        "expect": {"kind": "returns", "value": "x"},
    }
    base.update(over)
    return base


def _doc(*cases: dict[str, object], **over: object) -> dict[str, object]:
    doc: dict[str, object] = {
        "format": "aegis-host-judged-repro",
        "version": 1,
        "cases": list(cases) or [_case()],
    }
    doc.update(over)
    return doc


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return write_project(tmp_path / "p", VULNERABLE)


def _parse(root: Path, doc: object) -> list[object]:
    return list(parse_spec(json.dumps(doc).encode(), root))


def _code(root: Path, doc: object) -> str:
    with pytest.raises(SpecError) as ei:
        parse_spec(json.dumps(doc).encode() if not isinstance(doc, bytes) else doc, root)
    return ei.value.code


def test_fixture_spec_loads(root: Path) -> None:
    spec = load_specs(root)
    assert [c.id for c in spec.cases] == [
        "traversal-rejected",
        "plain-name-kept",
        "markup-escaped",
        "markup-not-raw",
        "control-chars-stripped",
    ]
    c = spec.cases[0]
    assert (c.module, c.function, c.args, dict(c.kwargs)) == (
        "app",
        "safe_name",
        ("../etc/passwd",),
        {},
    )
    assert c.expect.kind is ExpectKind.RAISES and c.expect.exception == "ValueError"
    assert spec.cases[4].module == "pkg.text" and spec.cases[4].function == "Cleaner.strip_ctl"
    assert spec.digest == host_repro_digest(root) and len(spec.digest) == 64


def test_expected_values_are_canonical(root: Path) -> None:
    (c,) = _parse(
        root, _doc(_case(expect={"kind": "returns", "value": {"b": 1, "a": [1.0, True]}}))
    )
    assert c.expect.value == '{"a":[1.0,true],"b":1}'  # type: ignore[attr-defined]
    # 1 と 1.0 と true は別の値（型を区別して比べる）
    assert len({canonical(1), canonical(1.0), canonical(True)}) == 3


# --- モジュール名・関数名（任意の呼び出しにしない） -------------------------------------------


@pytest.mark.parametrize(
    "module",
    [
        "",
        "-m",
        "../x",
        "app/x",
        "app.",
        ".app",
        "app..x",
        "a b",
        "app;os",
        "__main__",
        "app.__init__",
        "1app",
        "class",
        "аpp",  # キリル文字の а（ASCII の識別子だけ）
        "a.b.c.d.e.f.g.h.i",
        "x" * 65,
        5,
        None,
        ["app"],
    ],
)
def test_bad_module_names_are_rejected(root: Path, module: object) -> None:
    assert _code(root, _doc(_case(module=module))) == "module_invalid"


@pytest.mark.parametrize(
    ("module", "code"),
    [
        ("os", "module_reserved"),  # 標準ライブラリ（os.system などを呼ばせない）
        ("os.path", "module_reserved"),
        ("subprocess", "module_reserved"),
        ("builtins", "module_reserved"),
        ("json", "module_reserved"),
        ("tests.test_util", "module_reserved"),  # テスト・仕様そのものは対象にしない
        ("security_tests", "module_reserved"),
        ("Security_Tests.x", "module_reserved"),
        ("missing", "module_not_found"),  # スナップショットに無い（依存のパッケージ等）
        ("pkg.missing", "module_not_found"),
        ("pkg", "ok"),
        ("pkg.text", "ok"),
        ("util", "ok"),
    ],
)
def test_module_must_be_a_file_in_the_snapshot(root: Path, module: str, code: str) -> None:
    doc = _doc(_case(module=module))
    if code == "ok":
        assert _parse(root, doc)
    else:
        assert _code(root, doc) == code


def test_symlinked_module_is_rejected(root: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("def f():\n    return 1\n")
    (root / "linked.py").symlink_to(outside)
    assert _code(root, _doc(_case(module="linked", function="f"))) == "module_symlink"
    (root / "linkdir").symlink_to(root / "pkg")
    assert _code(root, _doc(_case(module="linkdir.text"))) == "module_symlink"


@pytest.mark.parametrize(
    "function",
    [
        "",
        "__class__",
        "safe_name.__globals__",
        "Cleaner.__subclasses__",
        "a.b.c.d.e",
        "safe_name()",
        "lambda",
        "eval('1')",
        3,
    ],
)
def test_bad_function_names_are_rejected(root: Path, function: object) -> None:
    assert _code(root, _doc(_case(function=function))) == "function_invalid"


def test_single_underscore_and_dotted_functions_are_allowed(root: Path) -> None:
    assert _parse(root, _doc(_case(function="_private"), _case(id="c2", function="A.b.c.d")))


# --- 引数・期待（JSON の値と固定の語彙だけ） -----------------------------------------------


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"args": "x"}, "args_invalid"),
        ({"args": {"a": 1}}, "args_invalid"),
        ({"args": list(range(17))}, "args_invalid"),
        ({"kwargs": []}, "kwargs_invalid"),
        ({"kwargs": {"not-ident": 1}}, "kwargs_invalid"),
        ({"kwargs": {"class": 1}}, "kwargs_invalid"),
        ({"kwargs": {f"k{i}": i for i in range(17)}}, "kwargs_invalid"),
        ({"args": ["x" * 4097]}, "value_limits"),
        ({"args": [2**53 + 1]}, "value_limits"),
        ({"args": [[[[[[[[[1]]]]]]]]]}, "value_limits"),
        ({"args": [list(range(300))]}, "value_limits"),
        ({"expect": {"kind": "returns", "value": "x" * 5000}}, "value_limits"),
        ({"expect": {"kind": "eval", "value": "1"}}, "expect_kind_unknown"),
        ({"expect": {"kind": "returns"}}, "expect_invalid"),
        ({"expect": {"kind": "returns", "value": 1, "code": "x"}}, "expect_invalid"),
        ({"expect": "returns"}, "expect_invalid"),
        ({"expect": {"kind": "raises", "exception": "Exception"}}, "exception_not_allowed"),
        ({"expect": {"kind": "raises", "exception": "BaseException"}}, "exception_not_allowed"),
        ({"expect": {"kind": "raises", "exception": "SystemExit"}}, "exception_not_allowed"),
        ({"expect": {"kind": "raises", "exception": "TypeError"}}, "exception_not_allowed"),
        ({"expect": {"kind": "raises", "exception": "RuntimeError"}}, "exception_not_allowed"),
        ({"expect": {"kind": "raises", "exception": "app.Custom"}}, "exception_not_allowed"),
        ({"expect": {"kind": "raises", "exception": ["ValueError"]}}, "exception_not_allowed"),
        ({"id": "has space"}, "case_id_invalid"),
        ({"id": ""}, "case_id_invalid"),
        ({"id": 1}, "case_id_invalid"),
        ({"code": "import os"}, "case_keys"),  # コードの文字列の欄は無い
        ({"setup": "x"}, "case_keys"),
        ({"description": 1}, "description_invalid"),
        ({"description": "x" * 501}, "description_invalid"),
    ],
)
def test_bad_case_fields_are_rejected(root: Path, over: dict[str, object], code: str) -> None:
    assert _code(root, _doc(_case(**over))) == code


def test_missing_case_keys_are_rejected(root: Path) -> None:
    for key in ("id", "module", "function", "expect"):
        c = _case()
        del c[key]
        assert _code(root, _doc(c)) == "case_keys"


@pytest.mark.parametrize("name", ALLOWED_EXCEPTIONS)
def test_allowed_exceptions_are_builtin_and_specific(root: Path, name: str) -> None:
    import builtins

    cls = getattr(builtins, name)
    assert issubclass(cls, Exception) and cls is not Exception
    assert not issubclass(cls, (TypeError, AttributeError, NameError, ImportError, RuntimeError))
    assert _parse(root, _doc(_case(expect={"kind": "raises", "exception": name})))


# --- ファイル全体 --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("doc", "code"),
    [
        (b"", "spec_not_json"),
        (b"\xff\xfe", "spec_not_json"),
        (b"{'format': 1}", "spec_not_json"),
        (b"[]", "spec_not_object"),
        (
            b'{"format": "aegis-host-judged-repro", "version": 1, "cases": [], "cases": []}',
            "spec_not_json",
        ),
        (b'{"format": "aegis-host-judged-repro", "version": 1, "cases": [NaN]}', "spec_not_json"),
        (
            b'{"format": "aegis-host-judged-repro", "version": 1, "cases": [Infinity]}',
            "spec_not_json",
        ),
        (b"[" * 30000 + b"]" * 30000, "spec_not_json"),  # 解析器の再帰の上限（RecursionError）
        (b" " * (MAX_SPEC_BYTES + 1), "spec_too_large"),
    ],
)
def test_bad_spec_bytes_are_rejected(root: Path, doc: bytes, code: str) -> None:
    assert _code(root, doc) == code


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"format": "other"}, "spec_format"),
        ({"version": 2}, "spec_version"),
        ({"version": True}, "spec_version"),
        ({"version": 1.0}, "spec_version"),
        ({"cases": []}, "cases_count"),
        ({"cases": {}}, "cases_count"),
        ({"extra": 1}, "spec_keys"),
        ({"pickle": "gASV"}, "spec_keys"),
    ],
)
def test_bad_spec_top_level_is_rejected(root: Path, over: dict[str, object], code: str) -> None:
    assert _code(root, _doc(**over)) == code


def test_deep_nesting_inside_values_is_rejected(root: Path) -> None:
    raw = json.dumps(_doc()).replace('"args": ["x"]', '"args": ' + "[" * 5000 + "]" * 5000)
    assert _code(root, raw.encode()) == "value_limits"


def test_float_overflow_is_rejected(root: Path) -> None:
    raw = json.dumps(_doc()).replace('"value": "x"', '"value": 1e400').encode()
    assert _code(root, raw) == "value_limits"


def test_too_many_cases_is_rejected(root: Path) -> None:
    cases = [_case(id=f"c{i}") for i in range(MAX_CASES + 1)]
    assert _code(root, _doc(*cases)) == "cases_count"


def _write_spec(root: Path, name: str, doc: object) -> None:
    (root / "security_tests" / name).write_text(json.dumps(doc))


def test_case_ids_must_be_unique_across_files(root: Path) -> None:
    _write_spec(root, "more.repro.json", _doc(_case(id="plain-name-kept")))
    with pytest.raises(SpecError, match="case_id_duplicate"):
        load_specs(root)


def test_total_cases_are_limited_across_files(root: Path) -> None:
    for n in range(6):
        cases = [_case(id=f"f{n}c{i}") for i in range(6)]
        _write_spec(root, f"x{n}.repro.json", _doc(*cases))
    with pytest.raises(SpecError, match="cases_count"):
        load_specs(root)


def test_too_many_spec_files_is_rejected(root: Path) -> None:
    for n in range(MAX_SPEC_FILES):
        _write_spec(root, f"x{n}.repro.json", _doc(_case(id=f"x{n}")))
    with pytest.raises(SpecError, match="too_many_spec_files"):
        load_specs(root)


def test_nested_spec_is_rejected_not_ignored(root: Path) -> None:
    (root / "security_tests" / "sub").mkdir()
    _write_spec(root, "sub/x.repro.json", _doc(_case(id="nested")))
    assert has_host_repro_specs(root)
    with pytest.raises(SpecError, match="spec_nested"):
        load_specs(root)


def test_symlinked_spec_is_rejected(root: Path, tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    other.write_text(json.dumps(_doc(_case(id="z"))))
    (root / "security_tests" / "z.repro.json").symlink_to(other)
    assert has_host_repro_specs(root)
    with pytest.raises(SpecError, match="spec_not_regular_file"):
        load_specs(root)


def test_invalid_spec_file_rejects_whole_set(root: Path) -> None:
    _write_spec(root, "bad.repro.json", _doc(_case(id="bad", module="os")))
    with pytest.raises(SpecError, match="module_reserved"):
        load_specs(root)


def test_no_specs(tmp_path: Path) -> None:
    assert not has_host_repro_specs(tmp_path)
    assert host_repro_digest(tmp_path) == ""
    with pytest.raises(SpecError, match="no_specs"):
        load_specs(tmp_path)
    (tmp_path / "security_tests").mkdir()
    (tmp_path / "security_tests" / "test_x.py").write_text("")
    assert not has_host_repro_specs(tmp_path)  # unittest 形式の再現テストだけ


def test_uppercase_suffix_counts_as_spec(root: Path) -> None:
    _write_spec(root, "X.REPRO.JSON", {"broken": True})
    with pytest.raises(SpecError, match="spec_keys"):
        load_specs(root)


def test_digest_changes_with_spec_content(root: Path, tmp_path: Path) -> None:
    other = write_project(tmp_path / "q", VULNERABLE)
    assert host_repro_digest(root) == host_repro_digest(other)
    spec = copy.deepcopy(SPEC)
    spec["cases"][1]["args"] = ["other.txt"]  # type: ignore[index]
    _write_spec(other, "app.repro.json", spec)
    assert host_repro_digest(root) != host_repro_digest(other)


# --- T11-O8: 差分で仕様を書き換えさせない ---------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "security_tests/app.repro.json",
        "Security_Tests/app.repro.json",
        "security_tests/new.repro.json",
    ],
)
def test_patch_touching_spec_is_rejected(path: str) -> None:
    diff = (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        '@@ -1,3 +1,3 @@\n {\n-  "version": 1,\n+  "version": 1, \n }\n'
    )
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "forbidden_path"
