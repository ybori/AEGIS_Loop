"""AL-074 / ADR-027（T02 T03, NFR01 NFR02）: 実際に動く部品の台帳と製品コードの照合。

- 権限表（``permissions.py``）は宣言であり、強制していないことが明記されている（T02-P6）。
- 製品コードの全起動箇所（``subprocess``・``os.exec*`` 等・``containers`` の起動補助・
  外向き HTTP の起点）を AST で数え上げ、台帳の ``call_sites`` と完全に一致すること（T02-P2）。
  台帳に無い起動箇所を足すと落ちる。数え上げ自体が植えた呼び出しを検出することも確かめる。
- 権限表と食い違う部品は根拠 ADR つきの例外を持つ（T02-P4）。
  外向き通信の例外は既定で無効（T02-P5）。
- 製品コードが組み立てる全ての ``docker run`` の引数が、台帳の網（``--network``）と一致し、
  ``--pull never`` をイメージ参照より前に持つ（T02-P3、ADR-027 Q5）。実際の組み立て関数を
  ``subprocess`` を差し替えて呼ぶ方法と、``docker run`` の固定テンプレートの静的な確認の両方で見る。
"""

from __future__ import annotations

import ast
import importlib
import re
import subprocess
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from aegis_core import permissions
from aegis_core.components import (
    BY_ID,
    COMPONENTS,
    EGRESS_REACHES,
    NETNS_OF_TARGET,
    CallSite,
    Component,
    NetworkReach,
    Placement,
    all_call_sites,
    requires_deviation,
)
from aegis_core.permissions import Capability

pytestmark = pytest.mark.safety

REPO = Path(__file__).resolve().parents[2]
PRODUCT_SRC_ROOTS = (
    REPO / "apps" / "api" / "src",
    REPO / "packages" / "core" / "src",
    REPO / "packages" / "adapters" / "src",
)

# 起動・外向き通信の起点として数える呼び出し先（完全名）。
WATCHED: frozenset[str] = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "os.system",
        "os.popen",
        "os.fork",
        "os.forkpty",
        "pty.spawn",
        "pty.fork",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
        "aegis_adapters.containers.run_container",
        "aegis_adapters.containers.stop_container",
        "urllib.request.urlopen",
        "urllib.request.build_opener",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
        "socket.create_connection",
        "socket.socket",
    }
)
WATCHED_PREFIXES: tuple[str, ...] = (
    "os.exec",
    "os.spawn",
    "os.posix_spawn",
    "multiprocessing.",
    "concurrent.futures.ProcessPoolExecutor",
)


def _watched(name: str) -> bool:
    return name in WATCHED or name.startswith(WATCHED_PREFIXES)


# --- 起動箇所の数え上げ（AST） -------------------------------------------------------------


def _module_name(path: Path, root: Path) -> str:
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _dotted(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = _dotted(node.value)
        return None if head is None else f"{head}.{node.attr}"
    return None


class _SiteScanner(ast.NodeVisitor):
    """関数の限定名つきで、監視対象の呼び出し（と、呼び出し以外での参照）を集める。"""

    def __init__(self, module: str, is_package: bool, tree: ast.Module) -> None:
        self.module = module
        self.package = module if is_package else module.rpartition(".")[0]
        self.aliases: dict[str, str] = {}
        self.top: set[str] = {
            n.name
            for n in tree.body
            if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.aliases[a.asname] = a.name
                    else:
                        head = a.name.split(".")[0]
                        self.aliases[head] = head
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    pkg = self.package.split(".")
                    pkg = pkg[: len(pkg) - (node.level - 1)]
                    base = ".".join([*pkg, base] if base else pkg)
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{base}.{a.name}"
        self.stack: list[str] = []
        self.sites: list[CallSite] = []
        self._seen: Counter[tuple[str, str]] = Counter()

    def _resolve(self, node: ast.expr) -> str | None:
        name = _dotted(node)
        if name is None:
            return None
        head, _, rest = name.partition(".")
        if head in self.aliases:
            full = self.aliases[head]
        elif head in self.top:
            full = f"{self.module}.{head}"
        else:
            full = head
        return f"{full}.{rest}" if rest else full

    def _record(self, callee: str) -> None:
        qual = ".".join(self.stack) or "<module>"
        n = self._seen[(qual, callee)]
        self._seen[(qual, callee)] += 1
        self.sites.append(CallSite(self.module, qual, callee, n))

    def _visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        for d in node.decorator_list:
            self.visit(d)
        self.stack.append(node.name)
        if isinstance(node, ast.ClassDef):
            for b in [*node.bases, *(k.value for k in node.keywords)]:
                self.visit(b)
        else:
            for default in [*node.args.defaults, *(d for d in node.args.kw_defaults if d)]:
                self.visit(default)
        for stmt in node.body:
            self.visit(stmt)
        self.stack.pop()

    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_ClassDef = _visit_scope

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        # 型注釈（subprocess.CompletedProcess 等）は起動ではない
        self.visit(node.target)
        if node.value is not None:
            self.visit(node.value)

    def visit_Call(self, node: ast.Call) -> None:
        callee = self._resolve(node.func)
        if callee is not None and _watched(callee):
            self._record(callee)
            for a in node.args:
                self.visit(a)
            for k in node.keywords:
                self.visit(k.value)
            return
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        # 呼び出し以外での参照（例: f = subprocess.run）も起動箇所として数える
        callee = self._resolve(node)
        if callee is not None and _watched(callee):
            self._record(callee + "#ref")
            return
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        callee = self._resolve(node)
        if callee is not None and _watched(callee) and callee != node.id:
            # 別名で取り込んだ呼び出し先の参照（定義自身の名前は数えない）
            self._record(callee + "#ref")


def scan_source(source: str, module: str, *, is_package: bool = False) -> list[CallSite]:
    tree = ast.parse(source)
    s = _SiteScanner(module, is_package, tree)
    for stmt in tree.body:
        s.visit(stmt)
    return s.sites


def product_call_sites() -> list[CallSite]:
    sites: list[CallSite] = []
    for root in PRODUCT_SRC_ROOTS:
        for path in sorted(root.rglob("*.py")):
            module = _module_name(path, root)
            sites += scan_source(
                path.read_text(encoding="utf-8"), module, is_package=path.name == "__init__.py"
            )
    return sites


def unregistered(found: list[CallSite], registered: frozenset[CallSite]) -> list[CallSite]:
    return [s for s in found if s not in registered]


def test_permissions_table_is_declared_not_enforced() -> None:
    # T02-P6: 宣言であることの明記と、守られていなかった約束の削除（表の値と既存試験は不変）
    doc = permissions.__doc__ or ""
    assert "宣言" in doc and "強制しない" in doc
    assert "表から実際に渡す資源を決め" not in doc
    assert permissions.ENFORCED_AT_RUNTIME is False
    assert permissions.holders(Capability.NETWORK_EGRESS) == frozenset()


def test_every_product_call_site_is_registered() -> None:
    found = product_call_sites()
    assert len(found) == len(set(found))  # 出現順で一意
    missing = unregistered(found, all_call_sites())
    assert not missing, "台帳（aegis_core.components）に無い起動箇所:\n" + "\n".join(
        map(str, missing)
    )
    stale = sorted(all_call_sites() - set(found), key=str)
    assert not stale, "製品コードに無い台帳の起動箇所:\n" + "\n".join(map(str, stale))


def test_no_reference_only_launchers() -> None:
    # 呼び出し以外での参照（関数を変数に入れて後で呼ぶ等）は数え上げを迂回しうるので使わない
    refs = [s for s in product_call_sites() if s.callee.endswith("#ref")]
    assert refs == []


_PLANTED = """
import os
import subprocess
import subprocess as sp
import urllib.request
from subprocess import Popen as P
from asyncio import create_subprocess_exec
from aegis_adapters.containers import run_container
from .containers import stop_container


def top():
    subprocess.check_output(["x"])
    sp.run(["y"])
    sp.run(["z"])


class K:
    def m(self):
        def inner():
            P(["a"])
        os.execv("/bin/true", ["true"])
        urllib.request.urlopen("http://127.0.0.1/")
        return inner


async def coro():
    await create_subprocess_exec("x")


def helpers():
    run_container(["docker", "run", "--name", "n"], "n", timeout=1)
    stop_container("docker", "n")
    f = subprocess.run
    os.system("true")
    return f
"""


def test_scanner_detects_planted_call_sites() -> None:
    got = scan_source(_PLANTED, "aegis_adapters.planted")
    m = "aegis_adapters.planted"
    assert got == [
        CallSite(m, "top", "subprocess.check_output", 0),
        CallSite(m, "top", "subprocess.run", 0),
        CallSite(m, "top", "subprocess.run", 1),
        CallSite(m, "K.m.inner", "subprocess.Popen", 0),
        CallSite(m, "K.m", "os.execv", 0),
        CallSite(m, "K.m", "urllib.request.urlopen", 0),
        CallSite(m, "coro", "asyncio.create_subprocess_exec", 0),
        CallSite(m, "helpers", "aegis_adapters.containers.run_container", 0),
        CallSite(m, "helpers", "aegis_adapters.containers.stop_container", 0),
        CallSite(m, "helpers", "subprocess.run#ref", 0),
        CallSite(m, "helpers", "os.system", 0),
    ]


def test_planted_unregistered_call_site_fails_the_check() -> None:
    # 実在のモジュールに 1 か所足した場合と同じ形: 台帳に無いので検出される
    src = (REPO / "apps/api/src/aegis_api/gitsafe.py").read_text(encoding="utf-8")
    planted = src + "\n\ndef _extra() -> None:\n    subprocess.run(['git', 'fetch'])\n"
    found = scan_source(planted, "aegis_api.gitsafe")
    assert unregistered(found, all_call_sites()) == [
        CallSite("aegis_api.gitsafe", "_extra", "subprocess.run", 0)
    ]
    # 同じ関数に 2 つ目を足しても検出される（出現順で区別）
    anchor = "        except subprocess.TimeoutExpired as e:"
    assert anchor in src
    twice = src.replace(anchor, "            subprocess.run(['git', 'fetch'])\n" + anchor, 1)
    found = scan_source(twice, "aegis_api.gitsafe")
    assert unregistered(found, all_call_sites()) == [
        CallSite("aegis_api.gitsafe", "run_git", "subprocess.run", 1)
    ]


# --- 台帳と権限表 ------------------------------------------------------------------------


def test_component_ids_unique() -> None:
    assert len(BY_ID) == len(COMPONENTS)


@pytest.mark.parametrize("c", COMPONENTS, ids=lambda c: c.id)
def test_deviation_iff_table_differs(c: Component) -> None:
    # T02-P4: 表と食い違う部品は例外を必ず持ち、食い違わない部品は例外を持たない
    problems = requires_deviation(c)
    if problems:
        assert c.deviation is not None, f"{c.id}: {problems}"
        assert c.deviation.adrs and c.deviation.reason
    else:
        assert c.deviation is None


def test_deviation_adrs_exist() -> None:
    index = (REPO / "docs/adr/README.md").read_text(encoding="utf-8")
    listed = set(re.findall(r"^\| \[?(ADR-\d{3})\b", index, flags=re.M))
    for c in COMPONENTS:
        if c.deviation is not None:
            for adr in c.deviation.adrs:
                assert adr in listed, f"{c.id}: {adr}"


@pytest.mark.parametrize("c", COMPONENTS, ids=lambda c: c.id)
def test_network_declaration_is_consistent(c: Component) -> None:
    # 外向き通信は NETWORK_EGRESS を使うと宣言し、逆も同じ
    assert (c.network in EGRESS_REACHES) == (Capability.NETWORK_EGRESS in c.uses)
    if c.network is NetworkReach.MODEL_ENDPOINT:
        assert Capability.EXTERNAL_AI_API in c.uses
    if c.placement is Placement.CONTAINER:
        assert c.call_sites and c.container_names
        expected = {
            NetworkReach.NONE: "none",
            NetworkReach.TARGET_NETNS: NETNS_OF_TARGET,
            NetworkReach.BRIDGE: "bridge",
        }
        assert c.docker_network == expected[c.network]
    else:
        assert c.docker_network is None and not c.container_names


def test_egress_deviations_disabled_by_default(tmp_path: Path) -> None:
    # T02-P5: 外向き通信（宛先を強制しないもの・モデル送信）を持つ部品は既定の設定で使われない
    from aegis_adapters.model_remote import ModelConfig
    from aegis_api.settings import Settings
    from aegis_api.test_runner import ContainerUnittestRunner, select_test_runner
    from aegis_core.safety import BoundaryStatus

    settings = Settings(data_dir=tmp_path)
    default_checks: dict[str, Callable[[], bool]] = {
        "dependency_installer": lambda: (
            settings.accept_test_dependency_install
            or not isinstance(
                select_test_runner(
                    static_boundary=BoundaryStatus.VERIFIED,
                    static_accepted=True,
                    test_execution_accepted=True,
                ),
                ContainerUnittestRunner,
            )
        ),
        "claude_code_cli": lambda: settings.model.provider == "claude_code_cli",
        "codex_cli_container": lambda: settings.model.provider == "codex_cli",
        "model_http": lambda: ModelConfig().provider in {"openai_compatible", "anthropic"},
        # 製品コードから呼ばれない（試験だけ）ことを数え上げで確かめる
        "trivy_db_fetch": lambda: _product_calls_named("fetch_db"),
    }
    # 起動箇所を持つ部品が対象（プロセス単位の項目は資源の重なりの記録で、別に有効化しない）
    egress = [
        c
        for c in COMPONENTS
        if c.call_sites
        and (c.network in EGRESS_REACHES or c.network is NetworkReach.MODEL_ENDPOINT)
    ]
    assert {c.id for c in egress} == set(default_checks)
    for c in egress:
        assert c.default_enabled is False and c.enabled_by, c.id
        assert default_checks[c.id]() is False, c.id


def _product_calls_named(name: str) -> bool:
    for root in PRODUCT_SRC_ROOTS:
        for path in root.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Call) and (_dotted(node.func) or "").endswith(name):
                    return True
    return False


# --- docker run の起動引数（実際の組み立て関数を呼んで確かめる） -------------------------


class _Stop(Exception):
    """差し替えた Popen が引数を記録したあとに送出する（実際には起動しない）。"""


_OK_MARKER = "AEGIS_OK_BOUNDARY_HELD"


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[list[str]]]:
    calls: list[list[str]] = []

    def fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        argv = [str(a) for a in (args[0] if args else kwargs["args"])]
        calls.append(argv)
        text = kwargs.get("text", False)
        out: Any = _OK_MARKER if text else _OK_MARKER.encode()
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="" if text else b"")

    def fake_popen(*args: Any, **kwargs: Any) -> Any:
        calls.append([str(a) for a in (args[0] if args else kwargs["args"])])
        raise _Stop

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    yield calls


_CODEX_IMAGE = "local/codex@sha256:" + "cd" * 32


def _launch_all(tmp: Path) -> list[list[str]]:
    """製品コードの全ての docker run の組み立て経路を呼ぶ。Codex の argv は戻り値で返す。"""

    from aegis_adapters import bandit, gitleaks, opengrep, semgrep, trivy
    from aegis_adapters.active_tester import ProbeSpec
    from aegis_adapters.codemap.runner import run_codemap
    from aegis_adapters.model_agent_cli import CodexCliModel
    from aegis_adapters.model_remote import ModelConfig
    from aegis_api import boundary_check, test_runner
    from aegis_api.active_netns import TESTER_IMAGE, run_active_probes_in_netns

    snap = tmp / "snap"
    snap.mkdir()
    m = [(snap, "/input")]
    semgrep.DockerRunner().run(semgrep.IMAGE_PIN.image_ref, ["--version"], mounts=m)
    run_codemap(snap)
    gitleaks.GitleaksDockerRunner().run(["version"], input_mount=str(snap))
    trivy.DockerTrivyRunner().run(snap, tmp / "cache")
    trivy.fetch_db(tmp / "db")
    bandit.BanditDockerRunner().run(bandit.IMAGE_PIN.image_ref, ["--version"], mounts=m)
    opengrep.OpengrepDockerRunner().run(opengrep.IMAGE_PIN.image_ref, ["--version"], mounts=m)
    boundary_check.check_static_container_boundary(
        boundary_check.DockerRunner(), host_ips=("172.17.0.1",)
    )
    with boundary_check.docker_container_lab():
        pass
    with boundary_check.docker_app_lab(TESTER_IMAGE, 8080, ready_timeout=1):
        pass
    with pytest.raises(_Stop):
        run_active_probes_in_netns(
            "aegis-app-target-" + "0" * 16, 8080, [ProbeSpec("/", "q", "reflected-xss")]
        )
    test_runner.ContainerUnittestRunner()._invoke(snap, test_runner._WRAPPER)
    # AL-073: ホスト判定の再現テストの実行器（仕様が正しいときだけコンテナを起動する）
    from tests.host_repro_support import FIXED, write_project

    test_runner.ContainerUnittestRunner().run_host_repro(write_project(tmp / "hr", FIXED))
    auth = tmp / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    cfg = ModelConfig(
        provider="codex_cli",
        container_runtime="/usr/bin/docker",
        container_image=_CODEX_IMAGE,
        codex_auth_file=str(auth),
    )
    argv, _, _ = CodexCliModel(cfg, environ={})._command("fixed", b"{}", {})
    return [argv]


def _known_images() -> frozenset[str]:
    from aegis_adapters import bandit, gitleaks, opengrep, semgrep, trivy
    from aegis_api import boundary_check, test_runner
    from aegis_api.active_netns import TESTER_IMAGE

    return frozenset(
        {
            semgrep.IMAGE_PIN.image_ref,
            bandit.IMAGE_PIN.image_ref,
            opengrep.IMAGE_PIN.image_ref,
            gitleaks.GITLEAKS_IMAGE,
            trivy.TRIVY_IMAGE,
            boundary_check.PROBE_IMAGE,
            test_runner.TEST_IMAGE,
            TESTER_IMAGE,
            _CODEX_IMAGE,
        }
    )


def _components_for(name: str) -> list[Component]:
    matches = [(p, c) for c in COMPONENTS for p in c.container_names if name.startswith(p)]
    assert matches, f"container {name} is not in the registry"
    longest = max(len(p) for p, _ in matches)
    return [c for p, c in matches if len(p) == longest]


_TARGET_NAME = re.compile(r"aegis-(?:lab|app)-target-[0-9a-f]{16}")


def _docker_runs(tmp_path: Path, captured: list[list[str]]) -> list[list[str]]:
    codex = _launch_all(tmp_path)
    return [a for a in [*captured, *codex] if len(a) > 1 and a[1] == "run"]


def test_every_container_component_is_launched_by_the_exercise(
    tmp_path: Path, captured: list[list[str]]
) -> None:
    runs = _docker_runs(tmp_path, captured)
    seen = {c.id for a in runs for c in _components_for(a[a.index("--name") + 1])}
    containers = {c.id for c in COMPONENTS if c.placement is Placement.CONTAINER}
    assert seen == containers


def test_container_argv_matches_registry_network_and_never_pulls(
    tmp_path: Path, captured: list[list[str]]
) -> None:
    runs = _docker_runs(tmp_path, captured)
    images = _known_images()
    assert len(runs) >= 15
    for argv in runs:
        name = argv[argv.index("--name") + 1]
        img_idx = next((i for i, a in enumerate(argv) if a in images), None)
        assert img_idx is not None, argv
        opts = argv[:img_idx]
        # Q5: イメージ参照より前（docker run のオプションとして効く位置）に --pull never が 1 つだけ
        assert opts.count("--pull") == 1 and opts[opts.index("--pull") + 1] == "never", argv
        assert opts.count("--network") == 1, argv
        network = opts[opts.index("--network") + 1]
        for c in _components_for(name):
            assert c.docker_network is not None
            if c.docker_network == NETNS_OF_TARGET:
                assert network.startswith(NETNS_OF_TARGET), (c.id, argv)
                assert _TARGET_NAME.fullmatch(network.removeprefix(NETNS_OF_TARGET)), argv
            else:
                assert network == c.docker_network, (c.id, argv)


# --- docker run の固定テンプレート（静的） ----------------------------------------------


def _run_templates() -> list[tuple[str, int, list[str]]]:
    """製品コードの ``[<runtime>, "run", ...]`` のリスト表示と、その定数。

    展開（``*_HARDENING`` 等）したモジュールの固定タプルの中身も含める。
    """

    out: list[tuple[str, int, list[str]]] = []
    for root in PRODUCT_SRC_ROOTS:
        for path in sorted(root.rglob("*.py")):
            module = _module_name(path, root)
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not (
                    isinstance(node, ast.List)
                    and len(node.elts) > 1
                    and isinstance(node.elts[1], ast.Constant)
                    and node.elts[1].value == "run"
                    and not isinstance(node.elts[0], ast.Constant)
                ):
                    continue
                mod = importlib.import_module(module)
                tokens: list[str] = []
                for e in node.elts:
                    if isinstance(e, ast.Constant) and isinstance(e.value, str):
                        tokens.append(e.value)
                    elif isinstance(e, ast.Starred) and isinstance(e.value, ast.Name):
                        value = getattr(mod, e.value.id, None)
                        if isinstance(value, tuple) and all(isinstance(v, str) for v in value):
                            tokens.extend(value)
                out.append((module, node.lineno, tokens))
    return out


def test_every_docker_run_template_has_pull_never_and_network() -> None:
    templates = _run_templates()
    # semgrep・gitleaks・trivy×2・bandit・opengrep・境界プローブ・ラボのプローブ・固定の対象・
    # 利用者の対象・検査器・テスト実行・ホスト判定の再現テストの実行器（AL-073）・Codex
    assert len(templates) == 14, [(m, n) for m, n, _ in templates]
    for module, lineno, tokens in templates:
        where = f"{module}:{lineno}"
        pulls = [i for i, t in enumerate(tokens) if t == "--pull"]
        assert len(pulls) == 1 and tokens[pulls[0] + 1] == "never", where
        assert tokens.count("--network") == 1, where
