"""AL-121 再々レビュー（2026-12-03。ADR-034 条件 4）N1〜N7 / FR05 NFR12 / T05 T16。

Trivy が読まない・読んでも照合しない・照合したかを確かめられない依存を、success にせず欠けにする
（検査不能を合格にしない）。Docker 非依存。Trivy が読んだファイル（Results[].Target）を返す差し替え
ランナーと、tmp_path に作る合成スナップショットだけを使う。実ツールでの確認は
tests/integration/test_al121_trivy_rereview_docker.py（固定イメージ・空の DB・ネットワークなし）。

- N1（medium）: conda の ``environment.yml``・``environment.yaml``。実 Trivy 0.76.2 は読むが
  「Conda package is supported for SBOM, not for vulnerability scanning」と記録して、版を固定した
  依存も含めて脆弱性と照合しない（実測）。依存を定義していると言い切れないものは ``sbom_only``。
- N2（low）: pip が行の区切りとみなす文字（CR・VT・FF・FS・GS・RS・NEL・LS・PS）・utf-8 以外の
  符号化の宣言・UTF-16/32 の BOM・UTF-8 として読めないバイトのある requirements.txt は、Trivy と
  pip で依存の行がずれる → ``unverified_manifest``（ファイルの数）。ロックファイルとしても使わない。
- N3（low）: ``pom.xml``（変数の版・版の無い依存・test 等の scope・親の POM 等）と、
  ローカルの ``replace`` のある ``go.mod`` は ``unverified_manifest``。読めない ``pom.xml``・
  ``packages.config`` は ``not_parsed``。Trivy が読まない ``build.gradle``・``*.csproj``・
  ``*.gemspec`` 等は ``no_lockfile``。
- N5（info）: 入れ子の深い package-lock.json の ``RecursionError`` はアダプターの外に出さず欠け。
- N6（low）: 単純な ``setup(...)`` の呼び出し 1 つ以外の setup.py（おとりの setup・別名・
  getattr・``__dict__``・ASCII 以外の識別子・許可していないモジュールの import 等）は、名前を
  取り出せない → 欠け。
- N7（low）: uv.lock は root のパッケージから辿れる依存だけを Trivy が照合する（実測）。辿れない・
  root が 1 つに決まらないものは照合済みにしない。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_adapters import coverage, trivy_deps
from aegis_api.reporting import _SCANNER_GAP_LABELS
from aegis_core.redaction import redact_text
from aegis_core.states import ScannerRunStatus
from tests.contract.test_al121_scanner_gaps import _tv, _write

pytestmark = pytest.mark.safety

ANCHOR = b"gunicorn==21.2.0\n"


# --- 理由と表示 --------------------------------------------------------------------------------


def test_new_reasons_are_fixed_words_after_existing_ones() -> None:
    assert coverage.REASON_SBOM_ONLY == "sbom_only"
    assert coverage.REASON_UNVERIFIED_MANIFEST == "unverified_manifest"
    # 既存の理由の順は変えない（新しい理由は最後）
    assert coverage.REASONS[-3:] == ("dev_dependency", "sbom_only", "unverified_manifest")
    for reason in ("sbom_only", "unverified_manifest"):
        assert reason in _SCANNER_GAP_LABELS
        assert redact_text(f"trivy:{reason}:3") == f"trivy:{reason}:3"
    assert "environment.yml" in _SCANNER_GAP_LABELS["sbom_only"]
    assert "照合しない" in _SCANNER_GAP_LABELS["sbom_only"]
    assert "確かめられない" in _SCANNER_GAP_LABELS["unverified_manifest"]
    for name in ("build.gradle", "csproj", "gemspec"):
        assert name in _SCANNER_GAP_LABELS["no_lockfile"]


# --- N1: conda の environment.yml ---------------------------------------------------------------

# 再々レビューの探り（harness の fixtures.py）と同じ合成の中身
CONDA = {
    "unpinned/environment.yml": (
        b"name: x\ndependencies:\n  - python=3.11\n  - django>=4\n  - pip\n  - pip:\n    - flask\n"
    ),
    "mixed/environment.yml": (
        b"name: x\ndependencies:\n  - numpy=1.21.0\n  - django\n  - pip:\n    - flask>=1\n"
    ),
    # 版を固定していても、Trivy は conda の依存を脆弱性と照合しない（実測）
    "pinned/environment.yml": (
        b"name: x\ndependencies:\n  - numpy=1.21.0\n  - pip:\n    - flask==1.0\n"
    ),
    "only_pinned/environment.yml": b"name: x\ndependencies:\n  - numpy=1.21.0\n",
    "yaml_name/environment.yaml": b"name: x\ndependencies:\n  - numpy=1.21.0\n  - django\n",
    "envs/dev/environment.yml": b"dependencies:\n  - django\n  - numpy=1.21.0\n",
    "broken/environment.yml": b"name: x\ndependencies: [\n  - django=1.11\n",  # Trivy は飛ばす
    "flow/environment.yml": b"name: x\ndependencies: [numpy=1.21.0, django]\n",
    "quoted_key/environment.yml": b'"dependencies":\n  - django\n',
    # 依存の語を書かない形（YAML のエスケープ・タグ）も、無いと言い切れないので数える
    "escaped_key/environment.yml": b'"depend\\x65ncies":\n  - django\n',
    "tagged_key/environment.yml": b"!!str dependencies:\n  - django\n",
    "utf16/environment.yml": "dependencies:\n  - django\n".encode("utf-16"),
}


@pytest.mark.parametrize("rel", sorted(CONDA))
@pytest.mark.parametrize("reported", [False, True])
def test_conda_environment_with_dependencies_is_gap(
    tmp_path: Path, rel: str, reported: bool
) -> None:
    """N1 そのもの: 以前は（読んだと報告されても、されなくても）success・欠けなし。"""

    root = _write(tmp_path / "snap", {rel: CONDA[rel], "app/main.py": b"x = 1\n"})
    r = _tv(tmp_path, root, [rel] if reported else [])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("sbom_only", 1),)
    assert r.notes == ("1 target files were not scanned by trivy (sbom_only=1)",)


def test_each_conda_environment_is_counted(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", CONDA)
    r = _tv(tmp_path, root, sorted(CONDA))
    assert r.coverage_gaps == (("sbom_only", len(CONDA)),)


# 依存を定義していないと言い切れるもの（Trivy も Results に出さない。実測）
CONDA_NO_DEPENDENCIES = {
    "environment.yml": b"name: x\n",
    "a/environment.yml": b"name: x\nchannels:\n  - defaults\n",
    "b/environment.yaml": b"foo: bar\nbaz:\n  - 1\n",  # conda 以外の設定（同じ名前）
    "c/environment.yml": b"",  # 中身が無い
}


def test_conda_environment_without_dependencies_is_not_counted(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", CONDA_NO_DEPENDENCIES)
    r = _tv(tmp_path, root, [])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


def test_conda_environment_is_not_a_python_lockfile(tmp_path: Path) -> None:
    """environment.yml の隣の pyproject.toml は、従来どおりロックファイルの無い定義。"""

    files = {
        "pyproject.toml": b'[project]\nname="x"\nversion="0.1"\ndependencies=["django>=1.11"]\n',
        "environment.yml": b"dependencies:\n  - django=1.11.0\n",
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["environment.yml"])
    assert r.coverage_gaps == (("no_lockfile", 1), ("sbom_only", 1))


def test_conda_declares_nothing_is_conservative() -> None:
    assert trivy_deps.conda_env_declares_nothing(b"name: x\n")
    assert not trivy_deps.conda_env_declares_nothing(b"name: x\ndependencies: []\n")
    assert not trivy_deps.conda_env_declares_nothing(b"name: x\n\xff\n")  # UTF-8 でない
    assert not trivy_deps.conda_env_declares_nothing(b'"a\\x20": 1\n')  # エスケープ
    assert not trivy_deps.conda_env_declares_nothing(b"a: !!binary eA==\n")  # タグ


# --- N2: pip と Trivy で行がずれる requirements.txt -----------------------------------------------

# 再々レビューで pip 24.0 が django==1.11.0 も入れる（Trivy は gunicorn だけを照合する）と確かめた形
PIP_SPLITS = {
    "cr_in_comment": b"gunicorn==21.2.0 # web\rdjango==1.11.0\n",
    "cr_in_marker": b'gunicorn==21.2.0 ; python_version > "0"\rdjango==1.11.0\n',
    "vt_in_marker": b'gunicorn==21.2.0 ; python_version > "0"\x0bdjango==1.11.0\n',
    "ff_in_comment": b"gunicorn==21.2.0 # x\x0cdjango==1.11.0\n",
    "nel_in_comment": b"gunicorn==21.2.0 # x\xc2\x85django==1.11.0\n",
    "ls_in_comment": b"gunicorn==21.2.0 # x\xe2\x80\xa8django==1.11.0\n",
    "utf7_coding": b"# -*- coding: utf-7 -*-\n" + ANCHOR + b"#+AAo-django+AD0APQ-1.11.0\n",
    # 同じ種類の他の形
    "ps_in_comment": b"gunicorn==21.2.0 # x\xe2\x80\xa9django==1.11.0\n",
    "fs_in_comment": b"gunicorn==21.2.0 # x\x1cdjango==1.11.0\n",
    "gs_in_comment": b"gunicorn==21.2.0 # x\x1ddjango==1.11.0\n",
    "rs_in_comment": b"gunicorn==21.2.0 # x\x1edjango==1.11.0\n",
    "latin1_coding": b"# coding: latin-1\n" + ANCHOR + b"# x\x85django==1.11.0\n",
    "coding_second_line": b"#!x\n# vim: set fileencoding=cp1252 :\n" + ANCHOR,
    "unknown_coding": b"# coding: no-such-codec\n" + ANCHOR,
    "utf16_bom": "gunicorn==21.2.0\ndjango==1.11.0\n".encode("utf-16"),
    "utf32_bom": "gunicorn==21.2.0\ndjango==1.11.0\n".encode("utf-32"),
    "utf16_be_bom": b"\xfe\xff" + "gunicorn==21.2.0\n".encode("utf-16-be"),
    "invalid_utf8": ANCHOR + b"# \xff\xfe\n",
}


@pytest.mark.parametrize("key", sorted(PIP_SPLITS))
def test_requirements_whose_lines_pip_splits_differently_is_gap(tmp_path: Path, key: str) -> None:
    """N2 そのもの: 以前は success・欠けなし（pip は django==1.11.0 も入れる）。"""

    root = _write(tmp_path / "snap", {"requirements.txt": PIP_SPLITS[key]})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.status is ScannerRunStatus.PARTIAL
    # ファイルごと 1 件。Trivy の行で照合されない行（UTF-16 等）は unpinned_dependency にも数える
    assert r.coverage_gaps[-1] == ("unverified_manifest", 1)
    assert {reason for reason, _ in r.coverage_gaps[:-1]} <= {"unpinned_dependency"}
    assert trivy_deps.requirements_unverifiable(PIP_SPLITS[key])


PIP_SAME_LINES = {
    "lf": ANCHOR + b"django==1.11.0\n",
    "crlf": b"gunicorn==21.2.0\r\ndjango==1.11.0\r\n",
    "utf8_coding": b"# -*- coding: utf-8 -*-\n" + ANCHOR,
    "utf8_coding_underscore": b"# coding=UTF_8\n" + ANCHOR,
    "coding_third_line": b"#\n#\n# coding: utf-7\n" + ANCHOR,  # pip は先頭 2 行だけを見る
    "coding_not_comment": b"gunicorn==21.2.0  # coding: utf-7\n",  # 行頭が # でない
    "non_ascii_comment": ANCHOR + "# ü\n".encode(),
}


# 実 Trivy も django を照合するが、アダプターは確かめずに欠けにする形（数えすぎ。実測）
PIP_OVERCOUNTED = {"cr_cr_lf": b"gunicorn==21.2.0 # x\r\r\ndjango==1.11.0\n"}


def test_lone_cr_before_crlf_is_counted_conservatively(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": PIP_OVERCOUNTED["cr_cr_lf"]})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == (("unverified_manifest", 1),)


@pytest.mark.parametrize("key", sorted(PIP_SAME_LINES))
def test_requirements_with_the_same_lines_for_pip_is_unchanged(tmp_path: Path, key: str) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": PIP_SAME_LINES[key]})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())
    assert not trivy_deps.requirements_unverifiable(PIP_SAME_LINES[key])


def test_unverifiable_requirements_counts_trivy_lines_and_the_file(tmp_path: Path) -> None:
    # Trivy には 1 行（照合されない）。pip には 3 行。行は Trivy の見方で、ファイルは 1 件で数える
    text = b"django>=4\rflask\x0bgunicorn==21.2.0\n"
    root = _write(tmp_path / "snap", {"requirements.txt": text})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == (("unpinned_dependency", 1), ("unverified_manifest", 1))


def test_unverifiable_requirements_does_not_cover_a_manifest(tmp_path: Path) -> None:
    files = {
        "pyproject.toml": b'[project]\nname="a"\nversion="1"\ndependencies=["django"]\n',
        "requirements.txt": b"django==1.11.0 # x\x0cflask==1.0\n",
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == (("no_lockfile", 1), ("unverified_manifest", 1))


def test_unverifiable_requirements_in_is_gap_even_with_lock(tmp_path: Path) -> None:
    files = {
        "requirements.in": b"django # x\rflask\n",
        "requirements.txt": b"django==1.11.0\nflask==1.0\n",
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == (("no_lockfile", 1),)


def test_unread_requirements_stays_not_parsed(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": PIP_SPLITS["cr_in_comment"]})
    r = _tv(tmp_path, root, [])
    assert r.coverage_gaps == (("not_parsed", 1),)


# --- N3: 他の生態系 -----------------------------------------------------------------------------

_POM_HEAD = (
    b'<?xml version="1.0"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
    b"  <modelVersion>4.0.0</modelVersion>\n"
    b"  <groupId>x</groupId><artifactId>x</artifactId><version>1</version>\n"
)


def _pom(deps: bytes, extra: bytes = b"") -> bytes:
    return _POM_HEAD + extra + b"  <dependencies>\n" + deps + b"  </dependencies>\n</project>\n"


_LOG4J = (
    b"    <dependency><groupId>org.apache.logging.log4j</groupId>"
    b"<artifactId>log4j-core</artifactId><version>2.14.0</version></dependency>\n"
)

POM_UNVERIFIED = {
    "property_version": _pom(
        _LOG4J + b"    <dependency><groupId>com.example</groupId><artifactId>lib</artifactId>"
        b"<version>${lib.version}</version></dependency>\n"
    ),
    "no_version": _pom(
        b"    <dependency><groupId>a</groupId><artifactId>b</artifactId></dependency>\n"
    ),
    "test_scope": _pom(
        b"    <dependency><groupId>junit</groupId><artifactId>junit</artifactId>"
        b"<version>4.12</version><scope>test</scope></dependency>\n"
    ),
    "provided_scope": _pom(
        b"    <dependency><groupId>a</groupId><artifactId>b</artifactId>"
        b"<version>1.0</version><scope>provided</scope></dependency>\n"
    ),
    "range_version": _pom(
        b"    <dependency><groupId>a</groupId><artifactId>b</artifactId>"
        b"<version>[1.0,2.0)</version></dependency>\n"
    ),
    "parent": _pom(_LOG4J, b"  <parent><groupId>p</groupId><artifactId>p</artifactId></parent>\n"),
    "dependency_management": _pom(
        _LOG4J, b"  <dependencyManagement><dependencies></dependencies></dependencyManagement>\n"
    ),
    "profiles": _pom(_LOG4J, b"  <profiles><profile><id>a</id></profile></profiles>\n"),
    "prefixed_element": _pom(
        b"    <m:dependency xmlns:m='http://maven.apache.org/POM/4.0.0'><m:groupId>a</m:groupId>"
        b"<m:artifactId>b</m:artifactId></m:dependency>\n"
    ),
    "entity": b'<!DOCTYPE project [<!ENTITY v "1.0">]>\n' + _pom(_LOG4J),
    "cdata": _pom(b"    <dependency><![CDATA[x]]></dependency>\n"),
    "char_ref_version": _pom(
        b"    <dependency><groupId>a</groupId><artifactId>b</artifactId>"
        b"<version>1.&#48;</version></dependency>\n"
    ),
    "unclosed_comment": _pom(_LOG4J) + b"<!-- \n",
    "not_utf8": _pom(_LOG4J).replace(b"<project", b"<!-- \xff -->\n<project", 1),
    "no_project": b"{broken\n",
}


@pytest.mark.parametrize("key", sorted(POM_UNVERIFIED))
def test_pom_whose_dependencies_may_not_be_matched_is_gap(tmp_path: Path, key: str) -> None:
    """N3: 実 Trivy は ${...}・版の無い依存を照合せず、test・provided の依存を出さない（実測）。"""

    root = _write(tmp_path / "snap", {"java/pom.xml": POM_UNVERIFIED[key]})
    r = _tv(tmp_path, root, ["java/pom.xml"])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("unverified_manifest", 1),)


POM_PLAIN = {
    "plain": _pom(_LOG4J),
    "compile_scope": _pom(_LOG4J.replace(b"</version>", b"</version><scope>compile</scope>")),
    "runtime_scope": _pom(_LOG4J.replace(b"</version>", b"</version><scope>runtime</scope>")),
    "commented": _pom(_LOG4J).replace(b"<project", b"<!-- <parent> ${x} -->\n<project", 1),
    "no_dependencies": _POM_HEAD + b"</project>\n",
}


@pytest.mark.parametrize("key", sorted(POM_PLAIN))
def test_plain_pom_is_unchanged(tmp_path: Path, key: str) -> None:
    root = _write(tmp_path / "snap", {"pom.xml": POM_PLAIN[key]})
    r = _tv(tmp_path, root, ["pom.xml"])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


@pytest.mark.parametrize("rel", ["pom.xml", "dotnet/packages.config"])
def test_unread_pom_and_packages_config_are_not_parsed(tmp_path: Path, rel: str) -> None:
    """N3: 実 Trivy は壊れた pom.xml・packages.config を黙って飛ばす（実測）。"""

    root = _write(tmp_path / "snap", {rel: b"<project><dependencies><dependency>\n"})
    r = _tv(tmp_path, root, [])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("not_parsed", 1),)


def test_read_packages_config_is_unchanged(tmp_path: Path) -> None:
    content = (
        b'<?xml version="1.0"?><packages>'
        b'<package id="Newtonsoft.Json" version="12.0.1" /></packages>\n'
    )
    root = _write(tmp_path / "snap", {"packages.config": content})
    r = _tv(tmp_path, root, ["packages.config"])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


_GO_HEAD = b"module example.com/x\n\ngo 1.21\n\n"
GO_LOCAL_REPLACE = {
    "single": _GO_HEAD + b"require golang.org/x/text v0.3.0\n\n"
    b"replace golang.org/x/text => ./third_party/text\n",
    "block": _GO_HEAD + b"require golang.org/x/text v0.3.0\n\n"
    b"replace (\n\tgolang.org/x/text v0.3.0 => ../text // local\n)\n",
    "absolute": _GO_HEAD + b"replace golang.org/x/text => /src/text\n",
    "quoted": _GO_HEAD + b'replace golang.org/x/text => "./third party"\n',
    "cr_only": _GO_HEAD + b"require golang.org/x/text v0.3.0\rreplace x => ./y\n",
    "malformed": _GO_HEAD + b"replace golang.org/x/text\n",
}


@pytest.mark.parametrize("key", sorted(GO_LOCAL_REPLACE))
def test_go_mod_with_local_replace_is_gap(tmp_path: Path, key: str) -> None:
    """N3: 実 Trivy はローカルのディレクトリに置き換えた依存を照合しない（実測）。"""

    root = _write(tmp_path / "snap", {"go.mod": GO_LOCAL_REPLACE[key]})
    r = _tv(tmp_path, root, ["go.mod"])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("unverified_manifest", 1),)


GO_PLAIN = {
    "plain": _GO_HEAD + b"require golang.org/x/text v0.3.0\n",
    "remote_replace": _GO_HEAD + b"require golang.org/x/text v0.3.0\n\n"
    b"replace golang.org/x/text => example.com/fork/text v0.3.5 // fork\n",
    "remote_replace_block": _GO_HEAD + b"replace (\n\tgolang.org/x/text v0.3.0 => "
    b"example.com/fork/text v0.3.5\n)\n",
    "comment_mentions_replace": _GO_HEAD + b"// replace x => ./y\nrequire a.example/b v1.0.0\n",
}


@pytest.mark.parametrize("key", sorted(GO_PLAIN))
def test_go_mod_without_local_replace_is_unchanged(tmp_path: Path, key: str) -> None:
    root = _write(tmp_path / "snap", {"go.mod": GO_PLAIN[key]})
    r = _tv(tmp_path, root, ["go.mod"])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


# 実 Trivy 0.76.2（固定の引数）が単独では読まない定義（実測: Results に出ない）
NOT_READ_MANIFESTS = {
    "build.gradle": (
        b"dependencies { implementation 'org.apache.logging.log4j:log4j-core:2.14.0' }\n"
    ),
    "kts/build.gradle.kts": b'dependencies { implementation("a:b:1.0") }\n',
    "app.csproj": (
        b'<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
        b'<PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>\n'
    ),
    "f/app.fsproj": b'<Project><ItemGroup><PackageReference Include="a" Version="1" />'
    b"</ItemGroup></Project>\n",
    "v/app.vbproj": b'<Project><ItemGroup><PackageReference Include="a" Version="1" />'
    b"</ItemGroup></Project>\n",
    "x.gemspec": b"Gem::Specification.new do |s|\n  s.add_dependency 'rack', '2.0.1'\nend\n",
}


@pytest.mark.parametrize("rel", sorted(NOT_READ_MANIFESTS))
def test_manifests_trivy_does_not_read_are_no_lockfile(tmp_path: Path, rel: str) -> None:
    root = _write(tmp_path / "snap", {rel: NOT_READ_MANIFESTS[rel]})
    r = _tv(tmp_path, root, [])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)


def test_manifests_trivy_does_not_read_are_gaps_even_next_to_a_lockfile(tmp_path: Path) -> None:
    """名前を取り出さない（照合を確かめられない）ので、隣のロックファイルでも照合済みにしない。"""

    files = {
        "x.gemspec": NOT_READ_MANIFESTS["x.gemspec"],
        "Gemfile.lock": b"GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.1)\n",
        "dotnet/app.csproj": NOT_READ_MANIFESTS["app.csproj"],
        "dotnet/packages.config": (
            b'<packages><package id="Newtonsoft.Json" version="12.0.1" /></packages>\n'
        ),
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["Gemfile.lock", "dotnet/packages.config"])
    assert r.coverage_gaps == (("no_lockfile", 2),)


# --- N5: 入れ子の深い package-lock.json -----------------------------------------------------------

_DEPTH = 3000  # Python の既定の再帰の上限（1,000）を超える
DEEP_LOCK_V1 = (
    b'{"lockfileVersion":1,"dependencies":'
    + b'{"a":{"version":"1.0.0","dependencies":' * _DEPTH
    + b"{}"
    + b"}}" * _DEPTH
    + b"}"
)


def test_deeply_nested_package_lock_is_gap_not_exception(tmp_path: Path) -> None:
    files = {"package.json": b'{"dependencies":{"a":"1"}}', "package-lock.json": DEEP_LOCK_V1}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["package-lock.json"])  # 例外がアダプターの外に出ない
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)
    assert trivy_deps.lock_names("package-lock.json", DEEP_LOCK_V1) is None


def test_recursion_in_any_parser_is_a_gap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object) -> object:
        raise RecursionError

    monkeypatch.setattr(trivy_deps, "pyproject_names", boom)
    from aegis_adapters import trivy

    monkeypatch.setitem(
        trivy._MANIFESTS, "pyproject.toml", (trivy._PY_LOCK_NAMES, trivy_deps.pyproject_names)
    )
    files = {
        "pyproject.toml": b'[project]\nname="a"\ndependencies=["django"]\n',
        "requirements.txt": b"django==1.0\n",
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == (("no_lockfile", 1),)


# --- N6: 単純でない setup.py ----------------------------------------------------------------------

SETUP_NOT_SIMPLE = {
    # 再々レビューの探り（p2_parsers.py）で success・欠けなしになった 2 つの形
    "decoy_alias_fullwidth": (
        "import setuptools\nf = setuptools.setup\n"
        "def setup():\n    pass\nsetup()\n"
        "f(name='x', ｉnstall_ｒequires=['django==1.11'])\n"
    ).encode(),
    "decoy_getattr": (
        b"import setuptools\nsetup = lambda **k: None\nsetup(name='x')\n"
        b"k = 'install_' + 'req' + 'uires'\n"
        b"setuptools.__dict__['set' + 'up'](name='x', **{k: ['django==1.11']})\n"
    ),
    # 同じ種類の他の形
    "two_setup_calls": b"from setuptools import setup\nsetup()\nsetup(name='x')\n",
    "attribute_alias": b"import setuptools\nf = setuptools.setup\nsetup = None\nsetup\nf()\n",
    "name_alias": b"from setuptools import setup\ns = setup\nsetup()\ns(name='x')\n",
    "getattr_call": b"import setuptools\nsetup()\ngetattr(setuptools, 'set' + 'up')()\n",
    "vars_call": b"import setuptools\nsetup()\nvars(setuptools)['setup']()\n",
    "dunder_attr": b"import setuptools\nsetup()\nsetuptools.__getattribute__('setup')()\n",
    "exec_call": b"from setuptools import setup\nsetup()\nexec('setup(install_requires=[1])')\n",
    "eval_call": b"from setuptools import setup\nsetup()\neval('1')\n",
    "import_other": b"from setuptools import setup\nimport helper\nsetup()\nhelper.run()\n",
    "import_from_other": b"from setuptools import setup\nfrom inspect import getmembers\nsetup()\n",
    "relative_import": b"from setuptools import setup\nfrom . import helper\nsetup()\n",
    "importlib": b"from setuptools import setup\nimport importlib\nsetup()\n",
    "match_capture": (
        b"import setuptools\nfrom setuptools import setup\nsetup()\n"
        b"match setuptools:\n    case object(setup=f):\n        f()\n"
    ),
    "def_setup": b"def setup(**k):\n    pass\nsetup()\n",
    "class_setup": b"from setuptools import setup\nclass setup:\n    pass\nsetup()\n",
    "decorator": b"import setuptools\n@setuptools.setup\ndef f():\n    pass\nsetup()\n",
    "walrus": b"import setuptools\nsetup()\n(f := setuptools.setup)\n",
    "non_ascii_identifier": "from setuptools import setup\nsetup()\nｘ = 1\n".encode(),
    "non_ascii_keyword": (
        "from setuptools import setup\nsetup(ｉnstall_ｒequires=['django'])\n".encode()
    ),
    "utf7_cookie": b"# coding: utf-7\nfrom setuptools import setup\nsetup()\n",
    "latin1_cookie": b"# -*- coding: latin-1 -*-\nfrom setuptools import setup\nsetup()\n",
    "not_utf8": b"from setuptools import setup\nsetup()\n# \xff\n",
    "os_system": b"import os\nfrom setuptools import setup\nsetup()\nos.system('python x.py')\n",
    "builtins": b"from setuptools import setup\nsetup()\n__builtins__.getattr\n",
    "subscript_call": b"from setuptools import setup\nsetup()\n[print][0]()\n",
}


@pytest.mark.parametrize("key", sorted(SETUP_NOT_SIMPLE))
def test_setup_py_that_is_not_a_simple_setup_call_is_gap(tmp_path: Path, key: str) -> None:
    """N6: 以前はおとりの setup() があれば「依存を定義していない」とみなし success・欠けなし。"""

    assert trivy_deps.setup_py_names(SETUP_NOT_SIMPLE[key]) is None
    root = _write(tmp_path / "snap", {"setup.py": SETUP_NOT_SIMPLE[key]})
    r = _tv(tmp_path, root, [])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)


def test_setup_py_not_simple_is_gap_even_next_to_a_lockfile(tmp_path: Path) -> None:
    files = {"setup.py": SETUP_NOT_SIMPLE["decoy_getattr"], "requirements.txt": b"django==1.11\n"}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == (("no_lockfile", 1),)


SETUP_SIMPLE = {
    "bare": (b"from setuptools import setup\nsetup()\n", frozenset()),
    "typical": (
        b"import io\nimport os\nfrom setuptools import find_packages, setup\n\n"
        b"here = os.path.abspath(os.path.dirname(__file__))\n"
        b"with io.open(os.path.join(here, 'README.md'), encoding='utf-8') as f:\n"
        b"    long_description = f.read()\n\n"
        b"setup(\n    name='x',\n    version='1.0',\n    long_description=long_description,\n"
        b"    packages=find_packages(exclude=['tests']),\n"
        b"    install_requires=['Django>=4', 'requests'],\n"
        b"    extras_require={'t': ['pytest']},\n)\n",
        frozenset({"django", "requests", "pytest"}),
    ),
    "attribute_call": (
        b"import setuptools\nsetuptools.setup(name='x', install_requires=['flask'])\n",
        frozenset({"flask"}),
    ),
    "distutils": (
        b"from distutils.core import setup\nsetup(name='x', py_modules=['a'])\n",
        frozenset(),
    ),
    "version_dunder": (
        b"from setuptools import setup\n__version__ = '1.0'\n"
        b"setup(version=__version__, install_requires=['flask'])\n",
        frozenset({"flask"}),
    ),
    "main_guard": (
        b"from setuptools import setup\nif __name__ == '__main__':\n"
        b"    setup(install_requires=['flask'])\n",
        frozenset({"flask"}),
    ),
    "utf8_cookie": (
        "# -*- coding: utf-8 -*-\nfrom setuptools import setup\n"
        "setup(author='José', install_requires=['flask'])\n".encode(),
        frozenset({"flask"}),
    ),
}


@pytest.mark.parametrize("key", sorted(SETUP_SIMPLE))
def test_simple_setup_py_names_are_still_read(key: str) -> None:
    data, names = SETUP_SIMPLE[key]
    declared = trivy_deps.setup_py_names(data)
    assert declared is not None and declared.names == names


# --- N7: uv.lock の root から辿れない依存 ---------------------------------------------------------

_UV_ROOT = (
    b'version = 1\nrequires-python = ">=3.10"\n\n[[package]]\nname = "x"\nversion = "0.1.0"\n'
    b'source = { virtual = "." }\n'
)
_UV_DJANGO = b'\n[[package]]\nname = "django"\nversion = "1.11.0"\nsource = { registry = "r" }\n'
_UV_REQUESTS = (
    b'\n[[package]]\nname = "requests"\nversion = "2.19.0"\nsource = { registry = "r" }\n'
)
_UV_PYPROJECT = (
    b'[project]\nname="x"\nversion="0.1.0"\ndependencies=["django>=1.11","requests>=2"]\n'
)

UV_NOT_COVERING = {
    # 再々レビューの uv_unreachable（実 Trivy は requests・x だけを照合した）
    "unreachable": _UV_ROOT
    + b'dependencies = [{ name = "requests" }]\n'
    + _UV_DJANGO
    + _UV_REQUESTS,
    "no_root": b"version = 1\n" + _UV_DJANGO + _UV_REQUESTS,
    "two_roots": _UV_ROOT
    + b'dependencies = [{ name = "requests" }, { name = "django" }]\n'
    + b'\n[[package]]\nname = "y"\nversion = "0.1.0"\nsource = { editable = "." }\n'
    + _UV_DJANGO
    + _UV_REQUESTS,
    "dev_only_edge": _UV_ROOT
    + b'dependencies = [{ name = "requests" }]\n\n[package.dev-dependencies]\n'
    + b'dev = [{ name = "django" }]\n'
    + _UV_DJANGO
    + _UV_REQUESTS,
    # Trivy は辺の名前を正規化せずに引く（実測: Django → django は辿らない）
    "case_mismatch_edge": _UV_ROOT
    + b'dependencies = [{ name = "requests" }, { name = "Django" }]\n'
    + _UV_DJANGO
    + _UV_REQUESTS,
    "odd_dependency_entry": _UV_ROOT
    + b'dependencies = ["requests", { name = "django" }]\n'
    + _UV_DJANGO
    + _UV_REQUESTS,
}


@pytest.mark.parametrize("key", sorted(UV_NOT_COVERING))
def test_uv_lock_dependency_not_reachable_from_root_is_gap(tmp_path: Path, key: str) -> None:
    files = {"pyproject.toml": _UV_PYPROJECT, "uv.lock": UV_NOT_COVERING[key]}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["uv.lock"])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)


UV_COVERING = {
    "direct": _UV_ROOT
    + b'dependencies = [{ name = "requests" }, { name = "django" }]\n'
    + _UV_DJANGO
    + _UV_REQUESTS,
    "editable_root": _UV_ROOT.replace(b"virtual", b"editable")
    + b'dependencies = [{ name = "requests" }, { name = "django" }]\n'
    + _UV_DJANGO
    + _UV_REQUESTS,
    "transitive": _UV_ROOT
    + b'dependencies = [{ name = "requests" }]\n'
    + _UV_DJANGO
    + _UV_REQUESTS.replace(
        b'source = { registry = "r" }\n',
        b'source = { registry = "r" }\ndependencies = [{ name = "django" }]\n',
    ),
    "optional": _UV_ROOT
    + b'dependencies = [{ name = "requests" }]\n\n[package.optional-dependencies]\n'
    + b'web = [{ name = "django" }]\n'
    + _UV_DJANGO
    + _UV_REQUESTS,
}


@pytest.mark.parametrize("key", sorted(UV_COVERING))
def test_uv_lock_dependency_reachable_from_root_is_matched(tmp_path: Path, key: str) -> None:
    files = {"pyproject.toml": _UV_PYPROJECT, "uv.lock": UV_COVERING[key]}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["uv.lock"])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


def test_former_rootless_uv_lock_fixture_no_longer_covers(tmp_path: Path) -> None:
    """以前の固定試験の入力（root の無い uv.lock）は、実 Trivy では読まれない（実測）。"""

    files = {
        "pyproject.toml": b'[project]\nname="a"\nversion="1"\ndependencies=["django==1.0"]\n',
        "uv.lock": b'version = 1\n[[package]]\nname = "django"\nversion = "1.0"\n',
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["uv.lock"])
    assert r.coverage_gaps == (("no_lockfile", 1),)


def test_uv_lock_reachability_names() -> None:
    found = trivy_deps.lock_names("uv.lock", UV_NOT_COVERING["unreachable"])
    assert found is not None
    names, runtime = found
    assert {"django", "requests"} <= names
    assert "requests" in runtime and "django" not in runtime


def test_result_has_no_target_strings(tmp_path: Path) -> None:
    files = {
        "secret-name/environment.yml": b"dependencies:\n  - secretpkg=1.0\n",
        "requirements.txt": b"secretdep==1.0 # x\rother==1\n",
        "go.mod": GO_LOCAL_REPLACE["single"],
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["requirements.txt", "go.mod"])
    text = json.dumps([r.notes, r.coverage_gaps])
    for word in ("secret", "third_party", "golang"):
        assert word not in text
