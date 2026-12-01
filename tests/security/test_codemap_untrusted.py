"""AL-048 / ADR-021 §K: コードの地図の安全境界（Docker 非依存、safety）。

- 解析器の出力（コンテナの標準出力）は信頼しない入力: 形式・パス・識別子・種類・行・参照の
  どれか 1 つでも不正なら全体を拒否する。コードの本文を運ぶ余地（未知のキー）を拒否する。
- 解析器はシンボリックリンクをたどらない・上限で打ち切ったことを隠さない・
  ASCII でない名前を出さない。
- 実行は固定 argv・読み取り専用のマウントだけ。出力が不正・打ち切りなら「完全」としない。
- スパンの本文の読み出しはスナップショットの外へ出ない・リンクをたどらない・除去関数が必須。
- 差分（再レビュー対象）は gitsafe の読み取りだけで取り、git diff を使わない。
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from subprocess import CompletedProcess
from typing import Any

import pytest

from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap import model as M
from aegis_adapters.codemap import runner as R
from aegis_adapters.codemap.slicer import Slice, Span, build_slices
from aegis_adapters.codemap.spans import SpanReadError, content_digest, read_slice_text
from tests.repo_support import git, make_repo

pytestmark = pytest.mark.safety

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
    "    return os.system(c)\n"  # 10
)


def _snap(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    root = tmp_path / "snap"
    for rel, text in (files or {"pkg/app.py": APP}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def good(tmp_path: Path) -> dict[str, Any]:
    return A.analyze(_snap(tmp_path))


def _reject(data: Any) -> None:
    with pytest.raises(M.InvalidCodeMap):
        M.parse_codemap(json.dumps(data))


def test_good_output_parses(good: dict[str, Any]) -> None:
    cm = M.parse_codemap(json.dumps(good))
    assert len(cm.functions) == 2 and len(cm.sinks) == 1 and len(cm.calls) == 1


@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/passwd.py",
        "../escape.py",
        "pkg/../../x.py",
        "pkg/./app.py",
        "pkg//app.py",
        "pkg/app.txt",
        "pkg/app.py\n",
        "pkg/ap p.py",
        "pkg/äpp.py",
        "",
        7,
    ],
)
def test_rejects_bad_paths(good: dict[str, Any], bad_path: Any) -> None:
    data = copy.deepcopy(good)
    data["modules"][0]["path"] = bad_path
    _reject(data)
    data = copy.deepcopy(good)
    data["sinks"][0]["path"] = bad_path
    _reject(data)


@pytest.mark.parametrize(
    "bad_name", ["class", "a b", "1abc", "a;b", "a" * 101, "été", "", "a..b", "."]
)
def test_rejects_bad_identifiers(good: dict[str, Any], bad_name: str) -> None:
    for mutate in (
        lambda d: d["functions"][0].__setitem__("q", bad_name),
        lambda d: d["sinks"][0].__setitem__("callee", bad_name),
        lambda d: d["modules"][0]["imports"].append([bad_name, "os", "module"]),
        lambda d: d["modules"][0]["imports"].append(["x", bad_name, "module"]),
    ):
        data = copy.deepcopy(good)
        mutate(data)
        _reject(data)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.__setitem__("format", 2),
        lambda d: d.__setitem__("catalog", "codemap-catalog-v0"),
        lambda d: d.__setitem__("files_parsed", -1),
        lambda d: d.__setitem__("files_skipped", True),
        lambda d: d.__setitem__("truncated", ["made_up"]),
        lambda d: d.__setitem__("skipped_reasons", {"other": 1}),
        lambda d: d.__setitem__("extra", 1),
        lambda d: d.pop("calls"),
        lambda d: d["functions"][0].__setitem__("code", "os.system(c)"),  # 本文を運ぶキー
        lambda d: d["sinks"][0].__setitem__("text", "os.system(c)"),
        lambda d: d["functions"][0].__setitem__("s", 0),
        lambda d: d["functions"][0].__setitem__("e", 10_000),
        lambda d: d["functions"][1].__setitem__("e", d["functions"][1]["s"] - 1),
        lambda d: d["functions"][1].__setitem__("parent", 5),
        lambda d: d["functions"][0].__setitem__("parent", 0),
        lambda d: d["sinks"][0].__setitem__("kind", "rce"),
        lambda d: d["sinks"][0].__setitem__("line", 3),  # 関数の外
        lambda d: d["sinks"][0].__setitem__("f", 99),
        lambda d: d["sinks"][0].__setitem__("s", 1),  # 関数内の危険な呼び出しに範囲は付かない
        lambda d: d["entries"][0].__setitem__("kind", "admin"),
        lambda d: d["entries"][0].__setitem__("how", "guess"),
        lambda d: d["entries"].append(dict(d["entries"][0])),
        lambda d: d["calls"][0].__setitem__("t", 99),
        lambda d: d["calls"][0].__setitem__("line", 10),  # 呼び出し元の外
        lambda d: d["calls"][0].__setitem__("how", "maybe"),
        lambda d: d["modules"].append(dict(d["modules"][0])),
        lambda d: d["modules"][0]["imports"].append(["x", "os", "star"]),
        lambda d: d["modules"][0].__setitem__("lines", 1),  # 関数が行数を超える
        lambda d: d.__setitem__("functions", {}),
    ],
)
def test_rejects_malformed_output(good: dict[str, Any], mutate: Any) -> None:
    data = copy.deepcopy(good)
    mutate(data)
    _reject(data)


def test_rejects_unparseable_and_oversized(monkeypatch: pytest.MonkeyPatch) -> None:
    for text in ("", "not json", "[]", "{" * 100_000):
        with pytest.raises(M.InvalidCodeMap):
            M.parse_codemap(text)
    monkeypatch.setattr(M, "MAX_OUTPUT_BYTES", 10)
    with pytest.raises(M.InvalidCodeMap):
        M.parse_codemap('{"format": 1, "padding": "....."}')


def test_rejects_too_many_entries(good: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(M, "MAX_SINKS", 0)
    _reject(good)


# --- 解析器（コンテナ内で動く部分） ------------------------------------------------------


def test_analyzer_does_not_follow_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret_mod.py").write_text("import os\nos.system('x')\n", encoding="utf-8")
    root = _snap(tmp_path)
    (root / "linked.py").symlink_to(outside / "secret_mod.py")
    (root / "linkdir").symlink_to(outside, target_is_directory=True)
    out = A.analyze(root)
    paths = {m["path"] for m in out["modules"]}
    assert paths == {"pkg/app.py"}


def test_analyzer_skips_unsupported_names_without_emitting_them(tmp_path: Path) -> None:
    root = _snap(
        tmp_path,
        {
            "pkg/app.py": APP,
            "pkg/café.py": "def f():\n    pass\n",
            "pkg/has space.py": "def g():\n    pass\n",
            "pkg/uni.py": "def été():\n    eval(x)\n\ndef ok():\n    pass\n",
            "pkg/broken.py": "def (:\n",
        },
    )
    out = A.analyze(root)
    cm = M.parse_codemap(json.dumps(out))  # 出力は厳格な検証を通る
    assert {m.path for m in cm.modules} == {"pkg/app.py", "pkg/uni.py"}
    assert cm.files_skipped == 3 and cm.names_skipped == 1
    assert dict(cm.skipped_reasons) == {"syntax_error": 1, "unsupported_path": 2}
    assert {f.qual for f in cm.functions if f.path == "pkg/uni.py"} == {"ok"}


def test_analyzer_limits_are_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _snap(
        tmp_path,
        {
            "pkg/app.py": APP,
            "pkg/huge.py": "x = 1\n" * 2_000,
            "pkg/deep.py": "x = " + "[" * 150 + "1" + "]" * 150 + "\n",
        },
    )
    monkeypatch.setattr(A, "MAX_FILE_BYTES", 5_000)
    monkeypatch.setattr(A, "MAX_AST_DEPTH", 100)
    cm = M.parse_codemap(json.dumps(A.analyze(root)))
    assert dict(cm.skipped_reasons) == {"file_too_large": 1, "too_deep": 1}
    monkeypatch.setattr(A, "MAX_FILES", 1)
    cm2 = M.parse_codemap(json.dumps(A.analyze(root)))
    assert "file_limit" in cm2.truncated
    cm3 = M.parse_codemap(json.dumps(A.analyze(root, time_limit=-1.0)))
    assert "time_limit" in cm3.truncated


def test_analyzer_never_imports_target_code(tmp_path: Path) -> None:
    marker = tmp_path / "executed"
    code = f"open({str(marker)!r}, 'w').write('x')\nimport os\nos.system('touch {marker}')\n"
    A.analyze(_snap(tmp_path, {"evil.py": code, "pkg/__init__.py": code}))
    assert not marker.exists()


# --- 実行（ランナー） --------------------------------------------------------------------


class FakeRunner:
    def __init__(self, stdout: str, returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[tuple[str, tuple[str, ...], list[tuple[Path, str]]]] = []

    def run(self, image: str, args: Any, *, mounts: Any) -> CompletedProcess[str]:
        self.calls.append((image, tuple(args), list(mounts)))
        return CompletedProcess(list(args), self.returncode, self.stdout, "")


def test_runner_uses_fixed_argv_and_pinned_image(tmp_path: Path, good: dict[str, Any]) -> None:
    fr = FakeRunner(json.dumps(good))
    snap = tmp_path / "snap"
    run = R.run_codemap(snap, fr)
    assert run.codemap is not None and run.complete and run.problems == ()
    image, args, mounts = fr.calls[0]
    assert image == R.IMAGE_REF and "@sha256:" in image
    assert args == ("python3", "-I", "-B", "/aegis/codemap_analyzer.py", "/input")
    assert mounts == [(snap, "/input"), (R.ANALYZER_FILE, "/aegis/codemap_analyzer.py")]


def test_runner_rejects_bad_output_and_flags_partial(good: dict[str, Any], tmp_path: Path) -> None:
    bad = copy.deepcopy(good)
    bad["sinks"][0]["path"] = "../x.py"
    for fr in (FakeRunner(json.dumps(bad)), FakeRunner("garbage"), FakeRunner("{}", 1)):
        run = R.run_codemap(tmp_path, fr)
        assert run.codemap is None and not run.complete and run.problems
    partial = copy.deepcopy(good)
    partial["truncated"] = ["time_limit"]
    run = R.run_codemap(tmp_path, FakeRunner(json.dumps(partial)))
    assert run.codemap is not None and not run.complete
    assert any("limit" in p for p in run.problems)
    skipped = copy.deepcopy(good)
    skipped["files_skipped"] = 1
    skipped["skipped_reasons"] = {"syntax_error": 1}
    assert not R.run_codemap(tmp_path, FakeRunner(json.dumps(skipped))).complete


def test_container_hardening_is_unchanged() -> None:
    from aegis_adapters import semgrep

    h = semgrep._HARDENING
    for flag, value in (
        ("--network", "none"),
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"),
        ("--user", "65534:65534"),
    ):
        assert h[h.index(flag) + 1] == value
    assert "--read-only" in h


# --- スパンの本文の読み出し --------------------------------------------------------------


def _slice(root: Path) -> Slice:
    cm = M.parse_codemap(json.dumps(A.analyze(root)))
    return next(s for s in build_slices(cm).slices if s.kind == "entry")


def test_read_slice_text_requires_redaction(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    sl = _slice(root)
    out = read_slice_text(root, sl, redact=lambda t: t.replace("os.system", "[REDACTED]"))
    assert [t.span.qual for t in out] == ["view", "helper"]
    assert "[REDACTED]" in out[1].text and "os.system" not in out[1].text
    assert out[0].text.startswith("@app.route")
    with pytest.raises(TypeError):
        read_slice_text(root, sl)  # type: ignore[call-arg]


def test_read_slice_text_refuses_links_and_escapes(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    sl = _slice(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app.py").write_text(APP, encoding="utf-8")
    os.replace(root / "pkg", tmp_path / "pkg-real")
    (root / "pkg").symlink_to(outside, target_is_directory=True)
    with pytest.raises(SpanReadError):
        read_slice_text(root, sl, redact=str)
    (root / "pkg").unlink()
    (root / "pkg").mkdir()
    (root / "pkg" / "app.py").symlink_to(outside / "app.py")
    with pytest.raises(SpanReadError):
        read_slice_text(root, sl, redact=str)
    for bad in ("../outside/app.py", "/etc/hosts.py"):
        evil = Span(bad, "view", 1, 2)
        with pytest.raises(M.InvalidCodeMap):
            content_digest(root, [evil])
    (root / "pkg" / "app.py").unlink()
    (root / "pkg" / "app.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(SpanReadError):  # スパンがファイルの外
        read_slice_text(root, sl, redact=str)


def test_content_digest_tracks_text_not_line_numbers(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    sl = _slice(root)
    d1 = content_digest(root, sl.spans)
    shifted = _snap(tmp_path / "b", {"pkg/app.py": "\n\n" + APP})
    sl2 = _slice(shifted)
    assert sl2.id != sl.id and sl2.path_key == sl.path_key
    assert content_digest(shifted, sl2.spans) == d1
    changed = _snap(tmp_path / "c", {"pkg/app.py": APP.replace("os.system(c)", "os.system(c )")})
    assert content_digest(changed, _slice(changed).spans) != d1


# --- 差分（gitsafe の読み取りだけ） ------------------------------------------------------


def test_changed_python_lines_uses_read_only_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis_api import codemap_diff, gitsafe

    repo = tmp_path / "repo"
    base = make_repo(repo, {"pkg/app.py": APP, "README.md": "x\n", "pkg/gone.py": "y = 1\n"})
    (repo / "pkg" / "app.py").write_text(APP.replace("os.system(c)", "os.popen(c)"), "utf-8")
    (repo / "pkg" / "new.py").write_text("a = 1\nb = 2\n", "utf-8")
    (repo / "pkg" / "gone.py").unlink()
    (repo / ".gitattributes").write_text("*.py diff=evil\n", "utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "change")
    head = git(repo, "rev-parse", "HEAD")
    used: list[str] = []
    real = gitsafe.run_git

    def spy(r: Path, *args: str, **kw: Any) -> bytes:
        used.append(args[0])
        return real(r, *args, **kw)

    monkeypatch.setattr(codemap_diff, "run_git", spy)
    monkeypatch.setattr("aegis_api.snapshot.run_git", spy)
    changes = codemap_diff.changed_python_lines(repo, base, head)
    assert changes == {"pkg/app.py": [(10, 10)], "pkg/new.py": [(1, 2)]}
    assert set(used) <= gitsafe.ALLOWED_SUBCOMMANDS
