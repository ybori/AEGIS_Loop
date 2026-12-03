"""AL-121 3 回目の再レビュー（2026-12-03。ADR-034 条件 4）の low R3-N1・N2・N3・N5。

FR05 NFR12 / T05 T16。

Docker 非依存。差し替えランナーと tmp_path の合成スナップショットだけを使う。

- R3-N1: 別名の conda の環境ファイル（``conda.yaml``・``environment-dev.yml`` 等）は、
  Trivy も読まない（実測）。依存を定義していると言い切れなければ ``sbom_only``（照合されない）。
- R3-N2: ``pom.xml`` の ``<optional>true</optional>`` の依存は、実 Trivy が出さない（照合しない）。
  → ``unverified_manifest``。
- R3-N3: Trivy が単独では読まない他の生態系の定義（``pubspec.yaml``・``Podfile``・``mix.exs``・
  ``Package.swift``・``conanfile.txt``・``build.sbt`` 等）は ``no_lockfile``。
- R3-N5: ``pom_unverifiable`` は入力の長さに比例する時間で終わる（以前は二乗。128 KB で 21.8 秒）。
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from aegis_adapters import trivy_deps
from aegis_core.states import ScannerRunStatus
from tests.contract.test_al121_scanner_gaps import _tv, _write

pytestmark = pytest.mark.safety

CONDA_DEPS = b"name: x\ndependencies:\n  - pip:\n    - django==1.11.0\n"


@pytest.mark.parametrize(
    "rel",
    [
        "conda.yaml",
        "conda.yml",
        "a/environment-dev.yml",
        "b/environment_test.yaml",
        "c/environment.yml.example",
        "d/Environment.yml",
        "e/Conda.YAML",
        "f/conda-lock.yml",
    ],
)
def test_r3_n1_conda_variant_names_are_sbom_only(tmp_path: Path, rel: str) -> None:
    root = _write(tmp_path / "snap", {rel: CONDA_DEPS, "app/main.py": b"x = 1\n"})
    r = _tv(tmp_path, root, [])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("sbom_only", 1),)


@pytest.mark.parametrize("rel", ["environments.py", "app/conda_utils.py", "docs/environment.md"])
def test_r3_n1_unrelated_names_are_not_counted(tmp_path: Path, rel: str) -> None:
    root = _write(tmp_path / "snap", {rel: b"dependencies = []\n"})
    r = _tv(tmp_path, root, [])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


POM_HEAD = (
    b'<?xml version="1.0"?>\n<project><modelVersion>4.0.0</modelVersion>'
    b"<groupId>x</groupId><artifactId>x</artifactId><version>1</version>"
)


def _pom_dep(extra: bytes = b"") -> bytes:
    return (
        POM_HEAD
        + b"<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
        + b"<version>1.0</version>"
        + extra
        + b"</dependency></dependencies></project>\n"
    )


def test_r3_n2_optional_dependency_is_unverifiable() -> None:
    assert trivy_deps.pom_unverifiable(_pom_dep(b"<optional>true</optional>"))
    assert trivy_deps.pom_unverifiable(_pom_dep(b"<optional> TRUE </optional>"))
    # optional の値が読めない形も確かめられない側
    assert trivy_deps.pom_unverifiable(_pom_dep(b"<optional/>"))


def test_r3_n2_plain_and_optional_false_stay_verifiable() -> None:
    assert not trivy_deps.pom_unverifiable(_pom_dep())
    assert not trivy_deps.pom_unverifiable(_pom_dep(b"<optional>false</optional>"))


@pytest.mark.parametrize(
    "rel",
    [
        "pubspec.yaml",
        "ios/Podfile",
        "mix.exs",
        "Package.swift",
        "conanfile.txt",
        "conanfile.py",
        "build.sbt",
        "Project.toml",
        "cpanfile",
    ],
)
def test_r3_n3_other_ecosystem_manifests_are_no_lockfile(tmp_path: Path, rel: str) -> None:
    root = _write(tmp_path / "snap", {rel: b"dependency x 1.0\n", "app/main.py": b"x = 1\n"})
    r = _tv(tmp_path, root, [])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)


# R3-N5: 以前は二乗の時間（CDATA の中の `<!--` ×32,000 で 21.8 秒、処理命令の中の
# `<dependency>` ×16,000 で 16.8 秒）。長さに比例する処理なら、どれも十分に短い
POM_DOS = {
    "cdata_comment_open": POM_HEAD
    + b"<description><![CDATA["
    + b"<!--" * 64_000
    + b"]]></description></project>\n",
    "pi_dependency_open": POM_HEAD + b"<?x " + b"<dependency>" * 32_000 + b"?></project>\n",
    "unclosed_comments": POM_HEAD + b"<!--" * 64_000 + b"</project>\n",
    "unclosed_dependencies": POM_HEAD
    + b"<dependencies>"
    + b"<dependency>" * 32_000
    + b"</dependencies></project>\n",
    "comment_close_only": POM_HEAD + b"<!-- x " + b"-- " * 64_000 + b"--></project>\n",
}
# 閉じたコメントだけ（依存なし）は確かめられる形のまま。他は確かめられない形（数えすぎの側）
POM_DOS_EXPECTED = {name: name != "comment_close_only" for name in POM_DOS}


@pytest.mark.parametrize("name", sorted(POM_DOS))
def test_r3_n5_pom_check_is_linear_and_conservative(name: str) -> None:
    data = POM_DOS[name]
    t0 = time.process_time()
    result = trivy_deps.pom_unverifiable(data)
    elapsed = time.process_time() - t0
    assert elapsed < 1.0, (name, elapsed)
    assert result is POM_DOS_EXPECTED[name]


def test_r3_n5_large_pom_is_unverifiable_without_parsing() -> None:
    big = _pom_dep() + b" " * (2 * 1024 * 1024)
    t0 = time.process_time()
    assert trivy_deps.pom_unverifiable(big)
    assert time.process_time() - t0 < 1.0
