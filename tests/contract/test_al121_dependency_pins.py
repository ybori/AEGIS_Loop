"""AL-121 再レビュー（2026-12-03）R4-N2 / T05 T16: Trivy が版と照合しない依存を欠けにする。

Docker 非依存。Trivy が読んだファイル（Results[].Target）を返す差し替えランナーと、tmp_path に作る
合成スナップショットだけを使う。各行の形が実 Trivy 0.76.2 で照合されるかは固定イメージで実測した
（docs/evidence/AL-121-scanner-gaps.md §9。実ツールでの確認は
tests/integration/test_al121_gaps_docker.py）。

- (a) 一部の行だけ版を固定した requirements.txt: Trivy はファイルを Results に出すが、固定の無い行は
  照合しない → ``unpinned_dependency``（行の数）。
- (b) 依存を定義した pyproject.toml の隣に、別物を固定した requirements.txt: 定義の依存は
  照合されない → ``no_lockfile``。他の生態系のロックファイルも、定義の依存の名前が全て中に
  あるときだけ照合済み。
- 名前を取り出せない定義（動的・setup(**kw)・gemspec 等）・読めないロックファイルは欠け。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_adapters import coverage
from aegis_api.reporting import _SCANNER_GAP_LABELS
from aegis_core.states import ScannerRunStatus
from tests.contract.test_al121_scanner_gaps import (
    COVERED,
    LOCKS_WITH_DEPENDENCY,
    MANIFEST_ONLY,
    _tv,
    _write,
)

pytestmark = pytest.mark.safety

ANCHOR = b"gunicorn==21.2.0\n"


# --- (a) requirements.txt の版を固定していない行 ---------------------------------------------


def test_partially_pinned_requirements_is_gap(tmp_path: Path) -> None:
    """R4-N2 (a) そのもの: django>=4.2 は照合されないのに、以前は success・欠けなし。"""

    root = _write(tmp_path / "snap", {"requirements.txt": b"django>=4.2\n" + ANCHOR})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("unpinned_dependency", 1),)
    assert r.notes == ("1 target files were not scanned by trivy (unpinned_dependency=1)",)
    assert "django" not in repr((r.notes, r.coverage_gaps))


# 実 Trivy 0.76.2 が照合しなかった形（実測。§9）。後半は照合しない側に倒して数える形
UNMATCHED_LINES = {
    "ge": b"django>=4.2",
    "range": b"django>=4.2,<5",
    "compat": b"django~=4.2.0",
    "bare": b"django",
    "eq3": b"django===4.2.0",
    "wildcard": b"django==4.2.*",
    "ne": b"django!=4.2.0",
    "le": b"django<=4.2.0",
    "url": b"django @ https://example.invalid/django-4.2.0.tar.gz",
    "vcs": b"git+https://example.invalid/django.git@4.2.0#egg=django",
    "editable": b"-e git+https://example.invalid/django.git#egg=django",
    "editable_long": b"--editable=./vendor/django",
    "editable_local": b"-e .",
    "path": b"./vendor/django",
    "wheel": b"https://example.invalid/django-4.2.0-py3-none-any.whl",
    "tabs": b"django\t==\t4.2.0",
    "lead_tab": b"\tdjango==4.2.0",
    "no_version": b"django==",
    "word_version": b"django==abc",
    "trailing_dot": b"django==4.2.",
    "underscore_version": b"django==4_2_0",
    "plus_only": b"django==4.2.0+",
    "continued_name": b"django\\\n==4.2.0",
    "eq_in_marker_only": b"django>=4.2; python_version == '3.8'",
    "hash_first": b"--hash=sha256:00 django==4.2.0",
    "unknown_option": b"--some-future-option django",
    "vertical_tab": b"django==4.2.0\x0bflask",
    "nul": b"django==4.2.0\x00",
    "bom_inside": b"\xef\xbb\xbfdjango==4.2.0",
    "invalid": b"{broken",
    # 実 Trivy は照合したが、ここでは照合しない側に倒すもの（数えすぎ。実測。
    # tests/integration/test_al121_gaps_docker.py の OVERCOUNTED）
    "v_prefix": b"django==v4.2.0",
    "upper_rc": b"django==4.2.0RC1",
    "dash_rc": b"django==4.2.0-rc1",
    "space_before_extras": b"django [argon2]==4.2.0",
    "comment_no_space": b"django==4.2.0#c",
    "continued_marker": b"django==4.2.0 \\\n; python_version >= '3.8'",
    "local_with_dash": b"django==4.2.0+ubuntu-1",
}


# pip だけが行の区切りとみなす文字を含む形（AL-121 再々レビュー N2）
PIP_SPLITS_LINE = frozenset({"vertical_tab"})


@pytest.mark.parametrize("key", sorted(UNMATCHED_LINES))
def test_unmatched_requirement_forms_are_counted(tmp_path: Path, key: str) -> None:
    body = ANCHOR + UNMATCHED_LINES[key] + b"\n"
    root = _write(tmp_path / "snap", {"requirements.txt": body})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.status is ScannerRunStatus.PARTIAL
    expected: tuple[tuple[str, int], ...] = (("unpinned_dependency", 1),)
    if key in PIP_SPLITS_LINE:
        # AL-121 再々レビュー N2（厳しくする向きの変更）: pip は VT 等でも行を分けるので、Trivy と
        # 依存の行がずれうる。行の数え方は変えず、ファイルも unverified_manifest に数える
        expected += (("unverified_manifest", 1),)
    assert r.coverage_gaps == expected


# 実 Trivy 0.76.2 が照合した形（実測。§9）
MATCHED_LINES = {
    "eq": b"django==4.2.0",
    "two_segments": b"django==4.2",
    "spaces": b"django == 4.2.0",
    "more_spaces": b"django  ==  4.2.0",
    "leading_spaces": b"   django==4.2.0",
    "trailing_spaces": b"django==4.2.0   ",
    "extras": b"django[argon2]==4.2.0",
    "marker": b'django==4.2.0; python_version >= "3.8"',
    "marker_nospace": b'django==4.2.0;python_version>="3.8"',
    "marker_spaced": b"django==4.2.0 ; python_version >= '3.8'",
    "hash": b"django==4.2.0 --hash=sha256:" + b"0" * 64,
    "hash_continued": b"django==4.2.0 \\\n    --hash=sha256:" + b"0" * 64,
    "comment": b"django==4.2.0  # pinned",
    "comment_tab": b"django==4.2.0\t# pinned",
    "crlf": b"django==4.2.0\r",
    "local": b"django==4.2.0+local.1",
    "alpha": b"django==4.2.0a1",
    "beta": b"django==4.2.0b1",
    "rc": b"django==4.2.0rc1",
    "post": b"django==4.2.0.post1",
    "dev": b"django==4.2.0.dev3",
    "epoch": b"django==1!4.2.0",
    "upper_name": b"Django==4.2.0",
    "underscore_name": b"zope_interface==6.0",
    "dot_name": b"zope.interface==6.0",
    "digit_name": b"3to2==1.0",
    "extras_two": b"django[argon2,bcrypt]==4.2.0",
    "extras_two_spaced": b"django[argon2, bcrypt]==4.2.0",
    "extras_empty": b"django[]==4.2.0",
    "two_hashes": b"django==4.2.0 --hash=sha256:aa --hash=sha256:bb",
    "marker_hash": b'django==4.2.0;python_version>"3.8" --hash=sha256:aa',
    "empty_marker": b"django==4.2.0;",
    "many_segments": b"django==10.20.30.40",
}


@pytest.mark.parametrize("key", sorted(MATCHED_LINES))
def test_matched_requirement_forms_are_not_counted(tmp_path: Path, key: str) -> None:
    body = ANCHOR + MATCHED_LINES[key] + b"\n"
    root = _write(tmp_path / "snap", {"requirements.txt": body})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


def test_each_unpinned_line_is_counted(tmp_path: Path) -> None:
    body = b"django>=4.2\nflask\n# comment\n\n" + ANCHOR + b"-e .\nrequests~=2.0\n"
    root = _write(tmp_path / "snap", {"requirements.txt": body, "sub/requirements.txt": body})
    r = _tv(tmp_path, root, ["requirements.txt", "sub/requirements.txt"])
    assert r.coverage_gaps == (("unpinned_dependency", 8),)


def test_options_comments_and_includes_are_not_dependencies(tmp_path: Path) -> None:
    body = (
        b"# a comment \\\n"  # コメントの行は続けない（pip と同じ）
        b"--index-url https://example.invalid/simple\n"
        b"-i https://example.invalid/simple\n"
        b"--extra-index-url=https://example.invalid/extra\n"
        b"--find-links ./wheels\n"
        b"--trusted-host example.invalid\n"
        b"--pre\n--prefer-binary\n--require-hashes\n--no-index\n"
        b"--only-binary :all:\n--no-binary django\n--use-feature=truststore\n"
        b"   \n\n" + ANCHOR
    )
    root = _write(tmp_path / "snap", {"requirements.txt": body})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


def test_includes_are_counted_once_as_include_not_followed(tmp_path: Path) -> None:
    files = {
        "requirements.txt": b"-r base.txt\n-c constraints.txt\n" + ANCHOR,
        "base.txt": b"flask>=1\n",
        "constraints.txt": b"flask<3\n",
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["requirements.txt"])
    # 先のファイルの中の未固定の行は、そのファイルごと include_not_followed（重ねて数えない）
    assert r.coverage_gaps == (("include_not_followed", 2),)


def test_unread_and_unsupported_files_are_not_counted_twice(tmp_path: Path) -> None:
    files = {
        "requirements.txt": b"django>=4.2\n",  # 全行が未固定: Trivy は Results に出さない
        "requirements-dev.txt": b"pytest>=7\n",  # Trivy が読まない名前
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, [])
    assert r.coverage_gaps == (("unsupported_name", 1), ("not_parsed", 1))


# --- (b) 定義の依存がロックファイルの中に無い ------------------------------------------------

PYPROJECT = b'[project]\nname="app"\nversion="1"\ndependencies=["Django>=4.2", "requests"]\n'


def test_pyproject_next_to_unrelated_requirements_is_gap(tmp_path: Path) -> None:
    """R4-N2 (b) そのもの: 別物を固定した requirements.txt では照合済みにしない。"""

    files = {"pyproject.toml": PYPROJECT, "requirements.txt": b"pytest==8.0\n"}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)


@pytest.mark.parametrize(
    ("lock", "expected"),
    [
        (b"django==4.2.0\nrequests==2.31.0\n", ()),
        # 名前の正規化（PEP 503）
        (b"DJANGO==4.2.0\nRequests==2.31.0\n", ()),
        # 一部だけ
        (b"django==4.2.0\n", (("no_lockfile", 1),)),
        # 名前はあるが未固定の行は unpinned_dependency で数える（定義の側では重ねない）
        (b"django>=4.2\nrequests==2.31.0\n", (("unpinned_dependency", 1),)),
    ],
)
def test_pyproject_is_checked_by_name_against_requirements(
    tmp_path: Path, lock: bytes, expected: tuple[tuple[str, int], ...]
) -> None:
    root = _write(tmp_path / "snap", {"pyproject.toml": PYPROJECT, "requirements.txt": lock})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == expected


# 同じ形で、別のパッケージだけを持つもの
LOCKS_WITHOUT_DEPENDENCY: dict[str, bytes] = {
    "requirements.txt": b"pytest==8.0\n",
    "poetry.lock": b'[[package]]\nname = "pytest"\nversion = "8.0"\n',
    "uv.lock": b'version = 1\n[[package]]\nname = "pytest"\nversion = "8.0"\n',
    "pylock.toml": b'lock-version = "1.0"\n[[packages]]\nname = "pytest"\nversion = "8.0"\n',
    "pylock.dev.toml": b'lock-version = "1.0"\n[[packages]]\nname = "pytest"\nversion = "8.0"\n',
    "Pipfile.lock": b'{"_meta": {}, "default": {"pytest": {"version": "==8.0"}}, "develop": {}}',
    "package-lock.json": (
        b'{"lockfileVersion": 3, "packages": {"": {}, "node_modules/jest": {"version": "29.0.0"}}}'
    ),
    "yarn.lock": b'# yarn lockfile v1\n\n\njest@29.0.0:\n  version "29.0.0"\n',
    "pnpm-lock.yaml": (
        b"lockfileVersion: '9.0'\n\npackages:\n\n  jest@29.0.0:\n    resolution: {integrity: x}\n"
    ),
    "bun.lock": b'{"lockfileVersion": 1, "packages": {"jest": ["jest@29.0.0", "", {}, "x"],},}',
    "Cargo.lock": b'version = 3\n[[package]]\nname = "serde"\nversion = "1.0.0"\n',
    "Gemfile.lock": b"GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.0)\n",
    "composer.lock": b'{"packages": [{"name": "monolog/monolog", "version": "3.0.0"}]}',
}


def _pair(manifest: str) -> tuple[str, bytes, str]:
    lock = COVERED[manifest]
    return lock, MANIFEST_ONLY[manifest.rsplit("/", 1)[-1]], lock.rsplit("/", 1)[-1]


@pytest.mark.parametrize("manifest", sorted(COVERED))
def test_lockfile_listing_the_dependencies_covers(tmp_path: Path, manifest: str) -> None:
    lock, content, lock_name = _pair(manifest)
    files = {manifest: content, lock: LOCKS_WITH_DEPENDENCY[lock_name]}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, [lock])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


@pytest.mark.parametrize("manifest", sorted(COVERED))
def test_lockfile_of_other_packages_does_not_cover(tmp_path: Path, manifest: str) -> None:
    lock, content, lock_name = _pair(manifest)
    files = {manifest: content, lock: LOCKS_WITHOUT_DEPENDENCY[lock_name]}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, [lock])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)


@pytest.mark.parametrize("manifest", sorted(COVERED))
def test_former_unrelated_lock_fixture_no_longer_covers(tmp_path: Path, manifest: str) -> None:
    """8bf62f8 までの固定試験の入力（どのロックファイルも中身 ``x==1``）は、照合済みにしない。"""

    lock, content, _ = _pair(manifest)
    root = _write(tmp_path / "snap", {manifest: content, lock: b"x==1\n"})
    r = _tv(tmp_path, root, [lock])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)


UNREADABLE_LOCKS = {
    "py/poetry.lock": b"[[\n",  # Trivy が読んだと報告しても、名前を確かめられない
    "uv/uv.lock": b'version = 1\npackage = "x"\n',
    "pipenv/Pipfile.lock": b'{"default": []}',
    "npm/package-lock.json": b"[1]",
    "bun/bun.lock": b"{",
    "php/composer.lock": b"{",
    "yarn/yarn.lock": b"# yarn lockfile v1\n",  # 項目が無い
    "pnpm/pnpm-lock.yaml": b"lockfileVersion: '9.0'\n",
    "ruby/Gemfile.lock": b"GEM\n",
    "rust/Cargo.lock": b"[[",
}


@pytest.mark.parametrize("lock", sorted(UNREADABLE_LOCKS))
def test_unreadable_or_empty_lockfile_does_not_cover(tmp_path: Path, lock: str) -> None:
    manifest = next(m for m, lk in COVERED.items() if lk.split("/")[0] == lock.split("/")[0])
    lock_name = lock.rsplit("/", 1)[-1]
    target = manifest.rsplit("/", 1)[0] + "/" + lock_name
    files = {manifest: MANIFEST_ONLY[manifest.rsplit("/", 1)[-1]], target: UNREADABLE_LOCKS[lock]}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, [target])
    assert r.coverage_gaps == (("no_lockfile", 1),)


# 依存の名前を取り出せない定義: 同じ場所に（何を固定していても）ロックファイルがあっても欠け
NAMES_UNKNOWN = {
    "pyproject.toml": b'[project]\nname="a"\ndynamic=["dependencies"]\n',
    "a/pyproject.toml": b'[project]\nname="a"\ndependencies="django"\n',
    "b/pyproject.toml": b'[project]\nname="a"\ndynamic=["optional-dependencies"]\n',
    "c/pyproject.toml": (
        b'[project]\nname="a"\ndynamic=["dependencies"]\n'
        b'[tool.setuptools.dynamic]\ndependencies={file=["requirements-base.txt"]}\n'
    ),
    "setup.py": b'import json\nfrom setuptools import setup\nsetup(**json.load(open("m.json")))\n',
    "d/setup.py": (
        b"from setuptools import setup\nREQS = ['django']\nsetup(install_requires=REQS)\n"
    ),
    "e/setup.py": (
        b"from setuptools import setup\n"
        b"setup(install_requires=open('requirements.txt').read().splitlines())\n"
    ),
    "f/setup.py": b"from setuptools import setup as s\ns(install_requires=['django'])\n",
    "g/setup.py": b"def broken(:\n",
    "h/setup.py": b"from setuptools import setup\nsetup()  # requires: see docs\n",
    "setup.cfg": b"[options]\ninstall_requires = file: reqs.txt\n",
    "i/setup.cfg": b"[options]\ninstall_requires = attr: pkg.REQS\n",
    "requirements.in": b"-r base.in\n",
    "j/requirements.in": b"-e .\n",
    "k/requirements.in": b"https://example.invalid/x.whl\n",
    "Gemfile": b"source 'https://rubygems.org'\ngemspec\n",
    "l/Gemfile": b"source 'https://rubygems.org'\ngem NAME\n",
    "m/Gemfile": b"eval_gemfile 'other.rb'\n",
    "package.json": b'{"dependencies": ["lodash"]}',
    "composer.json": b'{"require": ["guzzlehttp/guzzle"]}',
    "n/Pipfile": b'packages = ["django"]\n',
}
_LOCK_FOR = {
    "pyproject.toml": "requirements.txt",
    "setup.py": "requirements.txt",
    "setup.cfg": "requirements.txt",
    "requirements.in": "requirements.txt",
    "Pipfile": "requirements.txt",
    "Gemfile": "Gemfile.lock",
    "package.json": "package-lock.json",
    "composer.json": "composer.lock",
}


@pytest.mark.parametrize("rel", sorted(NAMES_UNKNOWN))
def test_manifest_whose_dependencies_cannot_be_read_is_gap(tmp_path: Path, rel: str) -> None:
    directory, _, name = rel.rpartition("/")
    lock_name = _LOCK_FOR[name]
    lock = f"{directory}/{lock_name}" if directory else lock_name
    files = {rel: NAMES_UNKNOWN[rel], lock: LOCKS_WITH_DEPENDENCY[lock_name]}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, [lock])
    assert r.coverage_gaps == (("no_lockfile", 1),)


def test_setuptools_dynamic_dependencies_from_requirements_txt(tmp_path: Path) -> None:
    """動的な依存が同じ場所の requirements.txt（Trivy が読む）なら、その行で照合する。"""

    pyproject = (
        b'[project]\nname="a"\ndynamic=["dependencies"]\n'
        b'[tool.setuptools.dynamic]\ndependencies={file=["requirements.txt"]}\n'
    )
    root = _write(tmp_path / "snap", {"pyproject.toml": pyproject, "requirements.txt": ANCHOR})
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())
    root2 = _write(
        tmp_path / "snap2", {"pyproject.toml": pyproject, "requirements.txt": b"django>=4\n"}
    )
    r2 = _tv(tmp_path, root2, ["requirements.txt"])
    assert r2.coverage_gaps == (("unpinned_dependency", 1),)


# 以前は依存の定義として数えなかった書き方（R4 の (c)）
MORE_DECLARATIONS = {
    "pyproject.toml": b'[project]\nname="a"\n[tool.uv]\ndev-dependencies=["pytest==8.0"]\n',
    "a/pyproject.toml": b'[project]\nname="a"\n[tool.pdm.dev-dependencies]\ndev=["pytest==8.0"]\n',
    "b/pyproject.toml": (
        b'[project]\nname="a"\n[tool.hatch.envs.default]\ndependencies=["pytest==8.0"]\n'
    ),
    "c/pyproject.toml": b'[project]\nname="a"\n[project.optional-dependencies]\nx="pytest"\n',
    "setup.py": b'import json\nfrom setuptools import setup\nsetup(**json.load(open("m.json")))\n',
    "requirements-dev.in": b"pytest==8.0\n",
    "requirements/test.in": b"pytest==8.0\n",
    "d/dev-requirements.in": b"pytest==8.0\n",
}


def test_more_declaration_forms_without_lockfile_are_gaps(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", MORE_DECLARATIONS)
    r = _tv(tmp_path, root, [])
    assert r.coverage_gaps == (("no_lockfile", len(MORE_DECLARATIONS)),)


def test_more_declaration_forms_covered_by_name(tmp_path: Path) -> None:
    files = {
        "pyproject.toml": MORE_DECLARATIONS["b/pyproject.toml"],  # hatch の環境
        "requirements.txt": b"pytest==8.0\n",
        "r/requirements-dev.in": b"pytest\n",
        "r/requirements.txt": b"pytest==8.0\n",
        "s/setup.py": (
            b"from setuptools import setup\n"
            b"setup(install_requires=['Django>=4'], extras_require={'t': ['pytest']},\n"
            b"      tests_require='pytest\\nflask', setup_requires=[])\n"
        ),
        "s/requirements.txt": b"django==4.2.0\npytest==8.0\nflask==3.0.0\n",
        "t/setup.cfg": (
            b"[options]\ninstall_requires =\n    django>=4\n"
            b"[options.extras_require]\nt =\n    pytest\n"
        ),
        "t/requirements.txt": b"django==4.2.0\npytest==8.0\n",
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(
        tmp_path,
        root,
        ["requirements.txt", "r/requirements.txt", "s/requirements.txt", "t/requirements.txt"],
    )
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


def test_node_lockfile_variants_are_read(tmp_path: Path) -> None:
    # optionalDependencies は Trivy が照合する（実測）。devDependencies は別の試験
    pkg = b'{"dependencies": {"@scope/a": "1", "b": "1"}, "optionalDependencies": {"c": "1"}}'
    files = {
        "v1/package.json": pkg,
        "v1/package-lock.json": (
            b'{"lockfileVersion": 1, "dependencies": {"@scope/a": {"version": "1.0.0"},'
            b' "b": {"version": "1.0.0", "dependencies": {"c": {"version": "1.0.0"}}}}}'
        ),
        "v3/package.json": pkg,
        "v3/package-lock.json": (
            b'{"lockfileVersion": 3, "packages": {"": {},'
            b' "node_modules/@scope/a": {"version": "1.0.0"},'
            b' "node_modules/b": {"version": "1.0.0"},'
            b' "node_modules/b/node_modules/c": {"version": "1.0.0"}}}'
        ),
        "yarn1/package.json": pkg,
        "yarn1/yarn.lock": (
            b'"@scope/a@^1", "@scope/a@^1.0.0":\n  version "1.0.0"\n\n'
            b'b@1:\n  version "1.0.0"\n\nc@npm:^1:\n  version "1.0.0"\n'
        ),
        "berry/package.json": pkg,
        "berry/yarn.lock": (
            b'__metadata:\n  version: 6\n\n"@scope/a@npm:1":\n  version: 1.0.0\n\n'
            b'"b@npm:1, b@npm:^1":\n  version: 1.0.0\n\n"c@npm:1":\n  version: 1.0.0\n'
        ),
        "pnpm6/package.json": pkg,
        "pnpm6/pnpm-lock.yaml": (
            b"lockfileVersion: '6.0'\n\npackages:\n\n  /@scope/a@1.0.0:\n    resolution: {}\n"
            b"  /b@1.0.0(react@18.0.0):\n    resolution: {}\n  /c@1.0.0:\n    dev: true\n"
        ),
        "pnpm5/package.json": pkg,
        "pnpm5/pnpm-lock.yaml": (
            b"lockfileVersion: 5.4\n\npackages:\n\n  /@scope/a/1.0.0:\n    resolution: {}\n"
            b"  /b/1.0.0:\n    resolution: {}\n  /c/1.0.0:\n    dev: true\n"
        ),
    }
    root = _write(tmp_path / "snap", files)
    locks = [rel for rel in files if not rel.endswith("package.json")]
    r = _tv(tmp_path, root, locks)
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())
    # 1 つ欠けたロックファイルは照合済みにしない
    missing = dict(files)
    missing["v3/package-lock.json"] = files["v3/package-lock.json"].replace(
        b"@scope/a", b"@other/a"
    )
    root2 = _write(tmp_path / "snap2", missing)
    assert _tv(tmp_path, root2, locks).coverage_gaps == (("no_lockfile", 1),)


def test_other_ecosystems_by_name(tmp_path: Path) -> None:
    files = {
        "rust/Cargo.toml": (
            b'[package]\nname="a"\n[dependencies]\nserde_json="1"\n'
            b'renamed={package="smallvec", version="1"}\n'
        ),
        "rust/Cargo.lock": (
            b'[[package]]\nname = "serde-json"\nversion = "1.0.0"\n'
            b'[[package]]\nname = "smallvec"\nversion = "1.6.0"\n'
        ),
        "ruby/Gemfile": b"source 'https://rubygems.org'\ngem 'rack'\ngem(\"Rails\", '7.0')\n",
        "ruby/Gemfile.lock": (
            b"GEM\n  specs:\n    rack (2.0.1)\n    rails (7.0.0)\n      rack (>= 2)\n"
        ),
        "php/composer.json": (
            b'{"require": {"php": ">=8", "ext-json": "*", "Guzzlehttp/Guzzle": "6",'
            b' "phpunit/phpunit": "9", "composer-plugin-api": "^2"}}'
        ),
        "php/composer.lock": (
            b'{"packages": [{"name": "guzzlehttp/guzzle", "version": "6.0.0"},'
            b' {"name": "phpunit/phpunit", "version": "9.0.0"}],'
            b' "platform-dev": {"composer-plugin-api": "^2"}}'
        ),
        "pipenv/Pipfile": b'[packages]\ndjango = "*"\npytest = "*"\n',
        "pipenv/Pipfile.lock": (
            b'{"_meta": {}, "default": {"django": {"version": "==4.2.0"},'
            b' "pytest": {"version": "==8.0"}}}'
        ),
    }
    root = _write(tmp_path / "snap", files)
    locks = ["rust/Cargo.lock", "ruby/Gemfile.lock", "php/composer.lock", "pipenv/Pipfile.lock"]
    r = _tv(tmp_path, root, locks)
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


def test_pipfile_lock_entry_without_pinned_version_does_not_cover(tmp_path: Path) -> None:
    files = {
        "Pipfile": b'[packages]\ndjango = {git = "https://example.invalid/django.git"}\n',
        "Pipfile.lock": b'{"default": {"django": {"git": "https://example.invalid/d.git"}}}',
    }
    root = _write(tmp_path / "snap", files)
    assert _tv(tmp_path, root, ["Pipfile.lock"]).coverage_gaps == (("no_lockfile", 1),)


def test_lockfile_in_another_directory_still_does_not_cover(tmp_path: Path) -> None:
    files = {"app/pyproject.toml": PYPROJECT, "requirements.txt": b"django==4.2.0\nrequests==2\n"}
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == (("no_lockfile", 1),)


def test_reasons_and_report_label() -> None:
    assert coverage.REASON_UNPINNED_DEPENDENCY == "unpinned_dependency"
    assert coverage.REASON_DEV_DEPENDENCY == "dev_dependency"
    # 既存の理由の順は変えない（新しい理由は最後。AL-121 再々レビューで後ろに 2 つ足したので、
    # 位置で確かめる）
    assert coverage.REASONS[14:16] == ("unpinned_dependency", "dev_dependency")
    assert coverage.REASONS[16:] == ("sbom_only", "unverified_manifest")
    assert "== で固定していない" in _SCANNER_GAP_LABELS["unpinned_dependency"]
    assert "照合しない" in _SCANNER_GAP_LABELS["dev_dependency"]
    assert "ロックファイルに無い" in _SCANNER_GAP_LABELS["no_lockfile"]


def test_analysis_does_not_execute_or_import(tmp_path: Path) -> None:
    """setup.py は実行しない（構文解析とリテラルの評価だけ）。"""

    from aegis_adapters import trivy_deps  # 収集の段階では新しいモジュールに依らない

    marker = tmp_path / "executed"
    src = f"open({str(marker)!r}, 'w').write('x')\nfrom setuptools import setup\nsetup()\n"
    declared = trivy_deps.setup_py_names(src.encode())
    assert declared is not None and declared.names == frozenset()
    hostile = f"from setuptools import setup\nsetup(install_requires=[open({str(marker)!r})])\n"
    assert trivy_deps.setup_py_names(hostile.encode()) is None
    assert not marker.exists()


# --- 開発用等の依存（Trivy は固定の引数でロックファイルの中でも照合しない。実測 §9.3） ----------

DEV_ONLY = {
    "npm/package.json": b'{"dependencies": {"lodash": "4"}, "devDependencies": {"jest": "29"}}',
    "npm/package-lock.json": (
        b'{"lockfileVersion": 3, "packages": {"": {},'
        b' "node_modules/lodash": {"version": "4.17.4"},'
        b' "node_modules/jest": {"version": "29.0.0", "dev": true}}}'
    ),
    "yarn/package.json": b'{"dependencies": {"lodash": "4"}, "devDependencies": {"jest": "29"}}',
    "yarn/yarn.lock": b'lodash@4:\n  version "4.17.4"\n\njest@29:\n  version "29.0.0"\n',
    "php/composer.json": b'{"require": {"a/b": "1"}, "require-dev": {"phpunit/phpunit": "9"}}',
    "php/composer.lock": (
        b'{"packages": [{"name": "a/b", "version": "1.0.0"}],'
        b' "packages-dev": [{"name": "phpunit/phpunit", "version": "9.0.0"}]}'
    ),
    "pipenv/Pipfile": b'[packages]\nrequests = "*"\n[dev-packages]\npytest = "*"\n',
    "pipenv/Pipfile.lock": (
        b'{"default": {"requests": {"version": "==2.19.0"}},'
        b' "develop": {"pytest": {"version": "==7.0.0"}}}'
    ),
    "docs/Pipfile": b'[packages]\nrequests = "*"\n[docs]\nsphinx = "*"\n',
    "docs/Pipfile.lock": (
        b'{"default": {"requests": {"version": "==2.19.0"}},'
        b' "docs": {"sphinx": {"version": "==5.0.0"}}}'
    ),
    "poetry/pyproject.toml": (
        b'[tool.poetry.dependencies]\npython="^3.8"\nrequests="*"\n'
        b'[tool.poetry.group.docs.dependencies]\nsphinx="*"\n'
    ),
    "poetry/poetry.lock": (
        b'[[package]]\nname = "requests"\nversion = "2.19.0"\n'
        b'[[package]]\nname = "sphinx"\nversion = "5.0.0"\n'
    ),
    "uv/pyproject.toml": (
        b'[project]\nname="app"\nversion="1"\ndependencies=["requests"]\n'
        b'[dependency-groups]\ndev=["pytest"]\n'
    ),
    # AL-121 再々レビュー N7: Trivy は root（source が virtual = "."）の無い uv.lock を読まない
    # （実測）ので、root と辺のある正しい形にした（期待は同じ）
    "uv/uv.lock": (
        b'version = 1\n[[package]]\nname = "app"\nversion = "1"\nsource = { virtual = "." }\n'
        b'dependencies = [{ name = "requests" }]\n'
        b'[package.dev-dependencies]\ndev = [{ name = "pytest" }]\n'
        b'[[package]]\nname = "requests"\nversion = "2.19.0"\n'
        b'[[package]]\nname = "pytest"\nversion = "7.0.0"\n'
    ),
    "uvdev/pyproject.toml": b'[project]\nname="a"\n[tool.uv]\ndev-dependencies=["pytest==8.0"]\n',
    "uvdev/uv.lock": (
        b'version = 1\n[[package]]\nname = "a"\nversion = "0"\nsource = { virtual = "." }\n'
        b'[package.dev-dependencies]\ndev = [{ name = "pytest" }]\n'
        b'[[package]]\nname = "pytest"\nversion = "8.0"\n'
    ),
    "rust/Cargo.toml": (
        b'[package]\nname="a"\n[dependencies]\nsmallvec="1"\n'
        b'[dev-dependencies]\nserde="1"\n[build-dependencies]\ncc="1"\n'
    ),
    "rust/Cargo.lock": (
        b'[[package]]\nname = "smallvec"\nversion = "1.6.0"\n'
        b'[[package]]\nname = "serde"\nversion = "1.0.0"\n'
        b'[[package]]\nname = "cc"\nversion = "1.0.0"\n'
    ),
}


def test_dev_only_dependencies_in_lockfile_are_gaps(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", DEV_ONLY)
    locks = [rel for rel in DEV_ONLY if not rel.endswith((".json", ".toml", "Pipfile"))]
    locks += ["npm/package-lock.json", "php/composer.lock"]
    r = _tv(tmp_path, root, locks)
    manifests = len(DEV_ONLY) // 2
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("dev_dependency", manifests),)


def test_dev_dependencies_also_declared_as_runtime_or_in_requirements_are_matched(
    tmp_path: Path,
) -> None:
    files = {
        # 実行時の依存にもある名前は照合される
        "npm/package.json": b'{"dependencies": {"jest": "29"}, "devDependencies": {"jest": "29"}}',
        "npm/package-lock.json": (
            b'{"lockfileVersion": 3, "packages": {"node_modules/jest": {"version": "29.0.0"}}}'
        ),
        # requirements.txt は全ての行を照合する（開発用の別が無い）
        "py/pyproject.toml": b'[project]\nname="a"\n[dependency-groups]\ndev=["pytest"]\n',
        "py/requirements.txt": b"pytest==8.0\n",
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["npm/package-lock.json", "py/requirements.txt"])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


def test_missing_runtime_dependency_is_counted_once_as_no_lockfile(tmp_path: Path) -> None:
    files = {
        "package.json": b'{"dependencies": {"lodash": "4"}, "devDependencies": {"jest": "29"}}',
        "package-lock.json": (
            b'{"lockfileVersion": 3, "packages": {"node_modules/jest": {"version": "29.0.0"}}}'
        ),
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, ["package-lock.json"])
    assert r.coverage_gaps == (("no_lockfile", 1),)


STALE_DEV_MARKED = {
    # 実行時の依存なのに、ロックファイルでは開発用の印がある（古いロックファイル等）。Trivy は
    # 印のある項目を照合しない（実測）ので、名前があっても照合済みにしない
    "npm": {
        "package.json": b'{"dependencies": {"jest": "29"}}',
        "package-lock.json": (
            b'{"lockfileVersion": 3, "packages":'
            b' {"node_modules/jest": {"version": "29.0.0", "dev": true}}}'
        ),
    },
    "pipenv": {
        "Pipfile": b'[packages]\npytest = "*"\n',
        "Pipfile.lock": b'{"default": {}, "develop": {"pytest": {"version": "==7.0.0"}}}',
    },
    "composer": {
        "composer.json": b'{"require": {"phpunit/phpunit": "9"}}',
        "composer.lock": (
            b'{"packages": [], "packages-dev": [{"name": "phpunit/phpunit", "version": "9.0.0"}]}'
        ),
    },
    "poetry": {
        "pyproject.toml": b'[tool.poetry.dependencies]\npython="^3.8"\npytest="*"\n',
        "poetry.lock": b'[[package]]\nname = "pytest"\nversion = "7.0.0"\ngroups = ["dev"]\n',
    },
    "poetry1": {
        "pyproject.toml": b'[tool.poetry.dependencies]\npython="^3.8"\npytest="*"\n',
        "poetry.lock": b'[[package]]\nname = "pytest"\nversion = "7.0.0"\ncategory = "dev"\n',
    },
}


@pytest.mark.parametrize("case", sorted(STALE_DEV_MARKED))
def test_runtime_dependency_marked_dev_in_lockfile_does_not_cover(
    tmp_path: Path, case: str
) -> None:
    files = STALE_DEV_MARKED[case]
    root = _write(tmp_path / "snap", files)
    lock = next(n for n in files if n.endswith((".lock", "-lock.json")))
    r = _tv(tmp_path, root, [lock])
    assert r.coverage_gaps == (("no_lockfile", 1),)
    # 対照: 印が無ければ照合済み
    fixed = {
        n: c.replace(b', "dev": true', b"")
        .replace(b'"develop"', b'"x"')
        .replace(b'"default": {}, "x"', b'"default"')
        .replace(b'"packages": [], "packages-dev"', b'"packages"')
        .replace(b'groups = ["dev"]', b'groups = ["main"]')
        .replace(b'category = "dev"', b'category = "main"')
        for n, c in files.items()
    }
    root2 = _write(tmp_path / "snap2", fixed)
    assert _tv(tmp_path, root2, [lock]).coverage_gaps == ()
