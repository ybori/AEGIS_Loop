"""AL-121: 実 Gitleaks 8.30.1・実 Trivy 0.76.2 で確かめる（固定イメージ。取得しない）。

safety の試験（AL-115）。固定イメージと空の DB だけを使い、ネットワークに出ない。
Docker か固定イメージが無いときの skip は、safety の SKIP として関門で不合格になる
（検査不能を合格にしない）。
判定の論理は tests/contract/test_al121_scanner_gaps.py と
tests/integration/test_al121_withheld_control_files.py が Docker なしでも保証する。

- G6-F2: 検査コンテナ（uid 65534）がマウントを読めないとき、実 Gitleaks は rc 0・``[]`` を返す
  （以前のアダプターは success・指摘 0）。アダプターは読んだバイト数の記録から error にする。
  読めるときの記録は、アダプターの下限（expected_scanned_bytes）以上であること。
- G6-F3: 実 Trivy は依存の定義だけ（ロックファイルなし）を読まない。アダプターは no_lockfile の
  欠けにする。
- 再レビュー R4-N2: 実 Trivy は requirements.txt の版を固定していない行を照合しない（ファイルは
  Results に出る）。アダプターが照合済みとみなす形は全て実 Trivy が照合する（見落とさない向き）。
  定義の隣の、別物を固定したロックファイルは定義の依存を照合させない（no_lockfile）。

秘密値は断片から合成した実在しない値（ADR-009）。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_adapters import gitleaks_skips, trivy
from aegis_adapters.gitleaks import (
    _GITLEAKS_ARGS,
    GitleaksDockerRunner,
    GitleaksScanner,
    scanned_bytes,
)
from aegis_core.states import ScannerRunStatus
from tests.contract.test_al121_dependency_pins import (
    ANCHOR,
    MATCHED_LINES,
    PIP_SPLITS_LINE,
    UNMATCHED_LINES,
)
from tests.contract.test_al121_scanner_gaps import MANIFEST_ONLY
from tests.contract.test_gitleaks_trivy_gaps import TOKEN_LINE
from tests.integration.test_al099_gaps_docker import _trivy_packages
from tests.integration.test_gitleaks_trivy_gaps_docker import (
    BUN,
    CARGO,
    COMPOSER,
    GEM,
    NPM,
    PIPFILE,
    PNPM,
    POETRY,
    UV,
    YARN,
    _req,
    _trivy,
    _write,
    needs_gitleaks,
    needs_trivy,
)

pytestmark = pytest.mark.safety


@needs_gitleaks
def test_real_gitleaks_unreadable_mount_is_error_not_clean(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/cfg.py": TOKEN_LINE})
    root.chmod(0o700)  # 検査コンテナ（別ユーザー）から読めない
    proc = GitleaksDockerRunner().run(list(_GITLEAKS_ARGS), input_mount=str(root))
    # 実ツールの振る舞い（G6-F2 の前提）: 失敗せず、指摘なしの配列と 0 バイトの記録
    assert (proc.returncode, proc.stdout.strip()) == (0, "[]")
    assert scanned_bytes(proc.stderr) == 0
    r = GitleaksScanner().scan(_req(root))
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "incomplete_read")


@needs_gitleaks
def test_real_gitleaks_recorded_bytes_cover_the_expected_minimum(tmp_path: Path) -> None:
    wide = "secret value here, not ascii-detectable\n".encode("utf-16")
    files = {
        "app/cfg.py": TOKEN_LINE,
        "app/crlf.py": b"x = 1\r\ny = 2\r\n",
        "app/nonl.txt": b"abc",
        "app/u16.txt": wide,
        "app/long.txt": b"a" * 150_000,
        "app/backup.zip": TOKEN_LINE,
        "docs/m.pdf": b"%PDF-1.4\n" + TOKEN_LINE,
        "app/empty.txt": b"",
    }
    root = _write(tmp_path / "snap", files)
    proc = GitleaksDockerRunner().run(list(_GITLEAKS_ARGS), input_mount=str(root))
    recorded = scanned_bytes(proc.stderr)
    expected = gitleaks_skips.expected_scanned_bytes(root, gitleaks_skips.classify(root))
    assert recorded is not None and recorded >= expected  # 実測では一致する
    r = GitleaksScanner().scan(_req(root))
    assert r.status is ScannerRunStatus.PARTIAL and r.error_code is None
    assert {o.relative_path for o in r.observations} == {"app/cfg.py"}


@needs_trivy
def test_real_trivy_ignores_manifests_without_lockfile_and_adapter_records_gap(
    tmp_path: Path,
) -> None:
    root = _write(tmp_path / "snap", MANIFEST_ONLY)
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", len(MANIFEST_ONLY)),)
    assert r.error_code is None


# --- 再レビュー（2026-12-03）R4-N2: 版と照合されない依存 --------------------------------------


def _variant_root(tmp_path: Path, lines: dict[str, bytes]) -> Path:
    # 各形を別のディレクトリの requirements.txt に、照合される行（ANCHOR）と一緒に置く。
    # 最上位の dev・proc・sys は Trivy が読まない（実測）ので、名前に接頭辞を付ける
    return _write(
        tmp_path / "snap", {f"v-{k}/requirements.txt": ANCHOR + v + b"\n" for k, v in lines.items()}
    )


def _matched_names(packages: dict[str, list[str]]) -> dict[str, list[str]]:
    return {
        target.split("/")[0][2:]: [p for p in pkgs if not p.startswith("gunicorn==")]
        for target, pkgs in packages.items()
    }


# 実 Trivy は照合するが、アダプターは照合しない側に倒して数える形（数えすぎ。実測）
OVERCOUNTED = {
    "v_prefix",
    "upper_rc",
    "dash_rc",
    "comment_no_space",
    "continued_marker",
    "space_before_extras",
    "local_with_dash",
}


@needs_trivy
def test_real_trivy_matches_only_pinned_lines_and_adapter_never_undercounts(
    tmp_path: Path,
) -> None:
    lines = {**MATCHED_LINES, **UNMATCHED_LINES}
    root = _variant_root(tmp_path, lines)
    matched = _matched_names(_trivy_packages(tmp_path, root))
    # どのファイルも ANCHOR があるので Results に出る（ファイル単位の欠け not_parsed にはならない）
    assert set(matched) == set(lines)
    # アダプターが照合済みとみなす形は、全て実 Trivy が照合している（見落とさない向き）
    assert {k for k in MATCHED_LINES if not matched[k]} == set()
    # 照合しないとみなす形のうち、実 Trivy が照合したのは記録した数えすぎの分だけ
    assert {k for k in UNMATCHED_LINES if matched[k]} == OVERCOUNTED
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    # AL-121 再々レビュー N2（厳しくする向き）: VT の形のファイルは pip と行がずれうるので、
    # ファイルも unverified_manifest に数える（行の数え方は変えない）
    assert r.coverage_gaps == (
        ("unpinned_dependency", len(UNMATCHED_LINES)),
        ("unverified_manifest", len(PIP_SPLITS_LINE)),
    )


@needs_trivy
def test_real_trivy_partially_pinned_requirements_is_gap(tmp_path: Path) -> None:
    """R4-N2 (a): 実 Trivy は django>=4.2 を照合しない（ファイルは Results に出る）。"""

    root = _write(tmp_path / "snap", {"requirements.txt": b"django>=4.2\n" + ANCHOR})
    assert _trivy_packages(tmp_path, root) == {"requirements.txt": ["gunicorn==21.2.0"]}
    r = _trivy(tmp_path, root)
    assert (r.status, r.coverage_gaps) == (
        ScannerRunStatus.PARTIAL,
        (("unpinned_dependency", 1),),
    )


@needs_trivy
def test_real_trivy_does_not_read_pyproject_next_to_unrelated_lockfiles(tmp_path: Path) -> None:
    """R4-N2 (b): 定義の隣の、別物を固定したロックファイルは定義の依存を照合させない。"""

    files = {
        "py/pyproject.toml": b'[project]\nname="a"\nversion="1"\ndependencies=["django==1.0"]\n',
        "py/requirements.txt": b"pytest==8.0\n",
        "poetry/pyproject.toml": MANIFEST_ONLY["poetry/pyproject.toml"],
        "poetry/poetry.lock": POETRY,  # requests だけ
        "npm/package.json": b'{"name":"a","version":"1.0.0","dependencies":{"jest":"29.0.0"}}',
        "npm/package-lock.json": NPM,  # lodash だけ
    }
    root = _write(tmp_path / "snap", files)
    packages = _trivy_packages(tmp_path, root)
    # poetry.lock は、pyproject.toml から辿れるパッケージが無いと Results に出ない（実測）
    assert packages == {
        "py/requirements.txt": ["pytest==8.0"],
        "npm/package-lock.json": ["lodash==4.17.4"],
    }
    r = _trivy(tmp_path, root)
    # poetry の側は not_parsed で数え、同じ場所の定義は重ねて数えない
    assert (r.status, r.coverage_gaps) == (
        ScannerRunStatus.PARTIAL,
        (("not_parsed", 1), ("no_lockfile", 2)),
    )


@needs_trivy
def test_real_trivy_lockfiles_listing_the_dependencies_are_unchanged(tmp_path: Path) -> None:
    """対照: 定義の依存が同じ場所のロックファイルに全てあれば success・欠けなし。"""

    files = {
        "py/pyproject.toml": b'[project]\nname="a"\nversion="1"\ndependencies=["requests>=2"]\n',
        "py/requirements.txt": b"requests==2.19.0\n",
        "poetry/pyproject.toml": b'[tool.poetry.dependencies]\npython="^3.8"\nrequests="*"\n',
        "poetry/poetry.lock": POETRY,
        "uv/pyproject.toml": b'[project]\nname="app"\nversion="0.1.0"\ndependencies=["requests"]\n',
        "uv/uv.lock": UV,
        "pipenv/Pipfile": b'[packages]\nrequests = "*"\n',
        "pipenv/Pipfile.lock": PIPFILE,
        "npm/package.json": b'{"dependencies":{"lodash":"4.17.4"}}',
        "npm/package-lock.json": NPM,
        "yarn/package.json": b'{"dependencies":{"lodash":"4.17.4"}}',
        "yarn/yarn.lock": YARN,
        "pnpm/package.json": b'{"dependencies":{"lodash":"4.17.4"}}',
        "pnpm/pnpm-lock.yaml": PNPM,
        "bun/package.json": b'{"dependencies":{"lodash":"4.17.4"}}',
        "bun/bun.lock": BUN,
        "rust/Cargo.toml": b'[package]\nname="a"\nversion="0.1.0"\n[dependencies]\nsmallvec="1"\n',
        "rust/Cargo.lock": CARGO,
        "ruby/Gemfile": b"source 'https://rubygems.org'\ngem 'rack'\n",
        "ruby/Gemfile.lock": GEM,
        "php/composer.json": b'{"require":{"guzzlehttp/guzzle":"6.0.0"}}',
        "php/composer.lock": COMPOSER,
    }
    root = _write(tmp_path / "snap", files)
    r = _trivy(tmp_path, root)
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


_JEST_PKG = (
    b'{"name":"a","version":"1.0.0","dependencies":{"lodash":"4.17.4"},'
    b'"devDependencies":{"jest":"29.0.0"}}'
)
# 開発用等の依存をロックファイルにも書いた、正しい形の合成の定義とロックファイル
DEV_FIXTURES = {
    "npm/package.json": _JEST_PKG,
    "npm/package-lock.json": json.dumps(
        {
            "name": "a",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": True,
            "packages": {
                "": {
                    "name": "a",
                    "version": "1.0.0",
                    "dependencies": {"lodash": "4.17.4"},
                    "devDependencies": {"jest": "29.0.0"},
                },
                "node_modules/lodash": {"version": "4.17.4"},
                "node_modules/jest": {"version": "29.0.0", "dev": True},
            },
        }
    ).encode(),
    "yarn/package.json": _JEST_PKG,
    "yarn/yarn.lock": YARN + b'\njest@29.0.0:\n  version "29.0.0"\n',
    "pnpm/package.json": _JEST_PKG,
    "pnpm/pnpm-lock.yaml": (
        b"lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n"
        b"        specifier: 4.17.4\n        version: 4.17.4\n    devDependencies:\n      jest:\n"
        b"        specifier: 29.0.0\n        version: 29.0.0\n\npackages:\n  lodash@4.17.4:\n"
        b"    resolution: {integrity: sha512-AAAA}\n  jest@29.0.0:\n"
        b"    resolution: {integrity: sha512-AAAA}\n\nsnapshots:\n  lodash@4.17.4: {}\n"
        b"  jest@29.0.0: {}\n"
    ),
    "pipenv/Pipfile": b'[packages]\nrequests = "*"\n[dev-packages]\npytest = "*"\n',
    "pipenv/Pipfile.lock": json.dumps(
        {
            "_meta": {"hash": {"sha256": "0"}},
            "default": {"requests": {"version": "==2.19.0"}},
            "develop": {"pytest": {"version": "==7.0.0"}},
        }
    ).encode(),
    "poetry/pyproject.toml": (
        b'[tool.poetry]\nname="a"\nversion="1"\n[tool.poetry.dependencies]\npython="^3.8"\n'
        b'requests="*"\n[tool.poetry.group.dev.dependencies]\npytest="*"\n'
    ),
    "poetry/poetry.lock": (
        b'[[package]]\nname = "requests"\nversion = "2.19.0"\ndescription = ""\n'
        b'optional = false\npython-versions = "*"\ngroups = ["main"]\n\n'
        b'[[package]]\nname = "pytest"\nversion = "7.0.0"\ndescription = ""\n'
        b'optional = false\npython-versions = "*"\ngroups = ["dev"]\n\n'
        b'[metadata]\nlock-version = "2.1"\npython-versions = "^3.8"\ncontent-hash = "0"\n'
    ),
    "uv/pyproject.toml": (
        b'[project]\nname="app"\nversion="0.1.0"\ndependencies=["requests"]\n'
        b'[dependency-groups]\ndev=["pytest"]\n'
    ),
    "uv/uv.lock": UV.replace(
        b'dependencies = [{ name = "requests" }]\n',
        b'dependencies = [{ name = "requests" }]\n\n[package.dev-dependencies]\n'
        b'dev = [{ name = "pytest" }]\n',
    )
    + b'\n[[package]]\nname = "pytest"\nversion = "7.0.0"\n'
    b'source = { registry = "https://pypi.org/simple" }\n',
    "php/composer.json": (
        b'{"require":{"guzzlehttp/guzzle":"6.0.0"},"require-dev":{"phpunit/phpunit":"9.0.0"}}'
    ),
    "php/composer.lock": json.dumps(
        {
            "packages": [{"name": "guzzlehttp/guzzle", "version": "6.0.0"}],
            "packages-dev": [{"name": "phpunit/phpunit", "version": "9.0.0"}],
        }
    ).encode(),
    "rust/Cargo.toml": (
        b'[package]\nname="a"\nversion="0.1.0"\n[dependencies]\nsmallvec="1"\n'
        b'[dev-dependencies]\nserde="1"\n'
    ),
    "rust/Cargo.lock": (
        b'version = 3\n\n[[package]]\nname = "a"\nversion = "0.1.0"\n'
        b'dependencies = ["smallvec", "serde"]\n\n'
        + CARGO.split(b"\n\n", 1)[1]
        + b'\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
        b'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    ),
    # 対照: Bundler のグループは Trivy が照合する（実測）
    "ruby/Gemfile": (
        b"source 'https://rubygems.org'\ngem 'rack'\ngroup :test do\n  gem 'rspec'\nend\n"
    ),
    "ruby/Gemfile.lock": GEM.replace(
        b"    rack (2.0.1)\n", b"    rack (2.0.1)\n    rspec (3.0.0)\n"
    ).replace(b"  rack\n", b"  rack\n  rspec\n"),
}
DEV_NAMES = {"jest", "pytest", "phpunit/phpunit", "serde"}


@needs_trivy
def test_real_trivy_ignores_dev_dependencies_and_adapter_records_gap(tmp_path: Path) -> None:
    """固定の引数の Trivy は、ロックファイルにある開発用等の依存を照合しない（実測）。"""

    root = _write(tmp_path / "snap", DEV_FIXTURES)
    packages = _trivy_packages(tmp_path, root)
    locks = {rel for rel in DEV_FIXTURES if rel.rsplit("/", 1)[-1] in trivy.TRIVY_LOCKFILE_NAMES}
    assert set(packages) == locks  # どのロックファイルも読まれている
    names = {p.split("==")[0] for pkgs in packages.values() for p in pkgs}
    assert names & DEV_NAMES == set()
    assert {"lodash", "requests", "guzzlehttp/guzzle", "smallvec", "rack", "rspec"} <= names
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("dev_dependency", len(locks) - 1),)  # Bundler の分を除く
