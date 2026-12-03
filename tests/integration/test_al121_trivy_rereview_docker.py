"""AL-121 再々レビュー（2026-12-03）N1〜N3・N7: 実 Trivy 0.76.2 で確かめる。

固定イメージを使い、取得しない。

safety の試験（AL-115）。固定イメージと空の DB（tests/trivy_fake_db.py）だけを使い、
``--network none`` でネットワークに出ない。Docker か固定イメージが無いときの skip は、safety の
SKIP として関門で不合格になる（検査不能を合格にしない）。判定の論理は
tests/contract/test_al121_trivy_rereview.py が Docker なしでも保証する。

各試験は、(1) 製品の引数に ``--list-all-pkgs`` だけを足した実 Trivy が、どの依存を版つきで
読んだか（照合の対象になったか）と、(2) 製品のアダプター（DockerTrivyRunner、固定の引数）の
status と欠けを確かめる。

合成のフィクスチャだけを使う（実在しないプロジェクト。版は公開の版番号の形だけ）。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_adapters import trivy
from aegis_adapters.containers import container_name, run_container
from aegis_core.states import ScannerRunStatus
from tests.contract.test_al121_trivy_rereview import (
    CONDA,
    CONDA_NO_DEPENDENCIES,
    GO_LOCAL_REPLACE,
    GO_PLAIN,
    NOT_READ_MANIFESTS,
    PIP_OVERCOUNTED,
    PIP_SPLITS,
    POM_PLAIN,
    POM_UNVERIFIED,
    UV_COVERING,
    UV_NOT_COVERING,
)
from tests.integration.test_gitleaks_trivy_gaps_docker import _trivy, _write, needs_trivy
from tests.trivy_fake_db import write_empty_db

pytestmark = pytest.mark.safety

# 実 Trivy 0.76.2 が conda の依存を脆弱性と照合しないときの記録（実測）
CONDA_NOT_SCANNED = "Conda package is supported for SBOM, not for vulnerability scanning"


def _run(tmp_path: Path, root: Path, args: list[str]) -> tuple[str, str]:
    cache = write_empty_db(tmp_path / "raw-cache")
    name = container_name("trivy")
    cmd = ["docker", "run", "--rm", "--name", name, *trivy._HARDENING]
    cmd += ["-v", f"{root}:/input:ro", "-v", f"{cache}:/cache:ro", trivy.TRIVY_IMAGE, *args]
    proc = run_container(cmd, name, timeout=300)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout, proc.stderr


def _packages(tmp_path: Path, root: Path) -> dict[str, list[str]]:
    """製品の引数に --list-all-pkgs だけを足す。版の無いものは ``名前==None``。"""

    args = [*trivy._TRIVY_ARGS[:-1], "--list-all-pkgs", trivy._TRIVY_ARGS[-1]]
    stdout, _ = _run(tmp_path, root, args)
    return {
        res["Target"]: sorted(f"{p.get('Name')}=={p.get('Version')}" for p in res["Packages"])
        for res in json.loads(stdout).get("Results", [])
        if res.get("Packages")
    }


def _log(tmp_path: Path, root: Path) -> str:
    """製品の引数から --quiet だけを外し、Trivy の記録（標準エラー）を返す。"""

    _, stderr = _run(tmp_path, root, [a for a in trivy._TRIVY_ARGS if a != "--quiet"])
    return stderr


# --- N1: conda --------------------------------------------------------------------------------


@needs_trivy
def test_real_trivy_reads_conda_environment_but_never_matches_it(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", CONDA)
    packages = _packages(tmp_path, root)
    # 読める形は読み、版を固定した依存には版が付く（照合の対象になりうる見た目）
    assert packages["pinned/environment.yml"] == ["flask==1.0", "numpy==1.21.0"]
    assert "django==None" in packages["unpinned/environment.yml"]
    assert "broken/environment.yml" not in packages  # 壊れたものは黙って飛ばす
    # しかし conda の依存は、版があっても脆弱性と照合しない（実測の記録）
    assert CONDA_NOT_SCANNED in _log(tmp_path, root)
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("sbom_only", len(CONDA)),)


@needs_trivy
def test_real_trivy_ignores_conda_files_without_dependencies(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", CONDA_NO_DEPENDENCIES)
    assert _packages(tmp_path, root) == {}
    assert CONDA_NOT_SCANNED not in _log(tmp_path, root)
    r = _trivy(tmp_path, root)
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


# --- N2: requirements.txt の行の区切り --------------------------------------------------------


@needs_trivy
def test_real_trivy_splits_requirements_only_on_newline(tmp_path: Path) -> None:
    """Trivy は gunicorn だけを照合する（pip は django==1.11.0 も入れる）。アダプターは欠け。"""

    measured = [k for k in PIP_SPLITS if not k.startswith(("utf16", "utf32", "invalid"))]
    files = {f"v-{k}/requirements.txt": PIP_SPLITS[k] for k in measured}
    over = {f"o-{k}/requirements.txt": v for k, v in PIP_OVERCOUNTED.items()}
    root = _write(tmp_path / "snap", {**files, **over})
    packages = _packages(tmp_path, root)
    assert {rel: packages[rel] for rel in files} == {rel: ["gunicorn==21.2.0"] for rel in files}
    # 数えすぎの形: 実 Trivy は django も照合する（アダプターは確かめずに欠けにする）
    assert all("django==1.11.0" in packages[rel] for rel in over)
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("unverified_manifest", len(files) + len(over)),)


# --- N3: pom.xml・go.mod・Trivy が読まない定義 --------------------------------------------------


@needs_trivy
def test_real_trivy_pom_variants(tmp_path: Path) -> None:
    files = {f"u-{k}/pom.xml": v for k, v in POM_UNVERIFIED.items()}
    files.update({f"p-{k}/pom.xml": v for k, v in POM_PLAIN.items()})
    files["broken/pom.xml"] = b"<project><dependencies><dependency>\n"
    root = _write(tmp_path / "snap", files)
    packages = _packages(tmp_path, root)
    # アダプターが照合済みとみなす形は、全て実 Trivy が版つきで読む
    for key in POM_PLAIN:
        assert all(not p.endswith("==None") for p in packages[f"p-{key}/pom.xml"]), key
    assert "org.apache.logging.log4j:log4j-core==2.14.0" in packages["p-plain/pom.xml"]
    # 版の無い・変数の版の依存は照合されず、test・provided の依存は出ない（実測）
    assert "com.example:lib==None" in packages["u-property_version/pom.xml"]
    assert "a:b==None" in packages["u-no_version/pom.xml"]
    assert packages["u-test_scope/pom.xml"] == ["x:x==1"]
    assert packages["u-provided_scope/pom.xml"] == ["x:x==1"]
    assert "broken/pom.xml" not in packages
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    unread = sum(1 for k in POM_UNVERIFIED if f"u-{k}/pom.xml" not in packages)
    assert r.coverage_gaps == (
        ("not_parsed", 1 + unread),
        ("unverified_manifest", len(POM_UNVERIFIED) - unread),
    )


@needs_trivy
def test_real_trivy_go_mod_local_replace(tmp_path: Path) -> None:
    files = {
        "local/go.mod": GO_LOCAL_REPLACE["single"],
        "local/third_party/text/go.mod": b"module golang.org/x/text\n\ngo 1.21\n",
        "remote/go.mod": GO_PLAIN["remote_replace"],
        "plain/go.mod": GO_PLAIN["plain"],
    }
    root = _write(tmp_path / "snap", files)
    packages = _packages(tmp_path, root)
    # ローカルに置き換えた依存は照合されない。遠くの置き換えは版つきで読まれる（実測）
    assert not any(p.startswith("golang.org/x/text==v") for p in packages["local/go.mod"])
    assert "example.com/fork/text==v0.3.5" in packages["remote/go.mod"]
    assert "golang.org/x/text==v0.3.0" in packages["plain/go.mod"]
    r = _trivy(tmp_path, root)
    assert (r.status, r.coverage_gaps) == (
        ScannerRunStatus.PARTIAL,
        (("unverified_manifest", 1),),
    )


@needs_trivy
def test_real_trivy_does_not_read_gradle_dotnet_or_gemspec(tmp_path: Path) -> None:
    files = dict(NOT_READ_MANIFESTS)
    files["nuget/packages.config"] = b"<packages><package\n"  # 壊れたもの
    root = _write(tmp_path / "snap", files)
    assert _packages(tmp_path, root) == {}
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("not_parsed", 1), ("no_lockfile", len(NOT_READ_MANIFESTS)))


@needs_trivy
def test_real_trivy_reads_packages_config(tmp_path: Path) -> None:
    content = (
        b'<?xml version="1.0"?><packages>'
        b'<package id="Newtonsoft.Json" version="12.0.1" /></packages>\n'
    )
    root = _write(tmp_path / "snap", {"packages.config": content})
    assert _packages(tmp_path, root) == {"packages.config": ["Newtonsoft.Json==12.0.1"]}
    r = _trivy(tmp_path, root)
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


# --- N7: uv.lock の root から辿れない依存 --------------------------------------------------------


@needs_trivy
def test_real_trivy_matches_only_uv_packages_reachable_from_root(tmp_path: Path) -> None:
    pyproject = (
        b'[project]\nname="x"\nversion="0.1.0"\ndependencies=["django>=1.11","requests>=2"]\n'
    )
    files: dict[str, bytes] = {}
    for key, lock in {**UV_NOT_COVERING, **UV_COVERING}.items():
        files[f"{key}/pyproject.toml"] = pyproject
        files[f"{key}/uv.lock"] = lock
    root = _write(tmp_path / "snap", files)
    packages = _packages(tmp_path, root)
    for key in UV_COVERING:
        assert "django==1.11.0" in packages[f"{key}/uv.lock"], key
    assert packages["unreachable/uv.lock"] == ["requests==2.19.0", "x==0.1.0"]
    assert "django==1.11.0" not in packages.get("dev_only_edge/uv.lock", [])
    # root が 1 つに決まらないものは読まない（実測）
    assert "no_root/uv.lock" not in packages
    assert "two_roots/uv.lock" not in packages
    r = _trivy(tmp_path, root)
    unread = sum(1 for k in UV_NOT_COVERING if f"{k}/uv.lock" not in packages)
    # 読まなかった場所は not_parsed（同じ場所の定義は重ねて数えない）、読んだ場所は no_lockfile
    assert r.coverage_gaps == (
        ("not_parsed", unread),
        ("no_lockfile", len(UV_NOT_COVERING) - unread),
    )
