"""AL-121 / T05 T06 T16: 検査器の欠けの残り（G6-F1・F2・F3・F6・F9、G7-F7）の契約テスト。

Docker 非依存。固定の合成 JSON・固定の標準エラー（固定イメージで実測した書式をそのまま写した
文字列）を返すランナーと、tmp_path に作る合成スナップショットだけを使う。秘密値は断片から合成する
（ADR-009）。実測の記録は docs/evidence/AL-121-scanner-gaps.md。

- G6-F2: Gitleaks の空・空白・null の出力、読んだバイト数の記録が無い・足りない出力は error。
- G6-F1・G7-F7: 書き出さなかった制御ファイル（ScanRequest.withheld_control_files）は
  Gitleaks の欠け（withheld_control_file）。
- G6-F3: ロックファイルの無い依存の定義は Trivy の欠け（no_lockfile）。
- G6-F9: 運用の構成では、脆弱性 DB の本体が空・ほぼ空なら Trivy は partial。
- G6-F6: Semgrep の想定外の終了コードは、JSON が読めても error。
"""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegis_adapters import coverage, gitleaks_skips
from aegis_adapters.base import ScanRequest
from aegis_adapters.gitleaks import GitleaksScanner, scanned_bytes
from aegis_adapters.semgrep import SemgrepScanner
from aegis_adapters.trivy import TRIVY_DB_MIN_BYTES, TrivyScanner
from aegis_api.reporting import _SCANNER_GAP_LABELS
from aegis_api.scan_worker import scanners_for_profile
from aegis_core.states import ScannerRunStatus
from tests.contract.test_semgrep_adapter import FakeRunner as SemgrepFakeRunner
from tests.contract.test_semgrep_adapter import _semgrep_json
from tests.gitleaks_support import stats_stderr
from tests.trivy_fake_db import empty_bolt

pytestmark = pytest.mark.safety

TOKEN_LINE = (
    'TOKEN = "' + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8" + '"\n'
).encode()


def _write(root: Path, files: dict[str, bytes]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


# --- Gitleaks: 読んだバイト数の記録（G6-F2） -------------------------------------------------

# 固定イメージ（Gitleaks 8.30.1）で実測した標準エラー（2026-12-03。時刻だけの違いは無関係）
_REAL_CLEAN = (
    "\x1b[90m3:33AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mscanned ~6 bytes (6 bytes) in 4.57ms"
    "\x1b[0m\n\x1b[90m3:33AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mno leaks found\x1b[0m\n"
)
_REAL_EMPTY = (
    "\x1b[90m3:33AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mscanned ~0 bytes (0) in 2.46ms\x1b[0m\n"
    "\x1b[90m3:33AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mno leaks found\x1b[0m\n"
)
# 検査コンテナ（uid 65534）がマウントを読めないとき: rc 0・標準出力 "[]"・0 バイト
_REAL_UNREADABLE = (
    "\x1b[90m3:33AM\x1b[0m \x1b[33mWRN\x1b[0m \x1b[1mskipping directory\x1b[0m "
    '\x1b[36merror=\x1b[0m\x1b[31m\x1b[1m"permission denied"\x1b[0m\x1b[0m '
    "\x1b[36mpath=\x1b[0m/input\n" + _REAL_EMPTY.replace("2.46ms", "1.78ms")
)
_REAL_LARGE = (
    "\x1b[90m3:33AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mscanned ~400090 bytes (400.09 KB) in 408ms"
    "\x1b[0m\n"
)


def test_scanned_bytes_reads_the_recorded_format() -> None:
    assert scanned_bytes(_REAL_CLEAN) == 6
    assert scanned_bytes(_REAL_EMPTY) == 0
    assert scanned_bytes(_REAL_UNREADABLE) == 0
    assert scanned_bytes(_REAL_LARGE) == 400090
    assert scanned_bytes(stats_stderr(1234)) == 1234


@pytest.mark.parametrize(
    "stderr",
    [
        "",
        "\x1b[90m3:33AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mno leaks found\x1b[0m\n",
        _REAL_CLEAN + _REAL_CLEAN,  # 2 行は信用しない
        # 対象由来の値（パス）に記録に似た文字列があっても数えない（行全体が一致しない）
        '3:33AM WRN skipping file path="scanned ~99999 bytes (1) in 1ms"\n',
        "3:33AM DBG scanned ~99999 bytes (99.9 KB) in 1ms\n",
        "3:33AM INF scanned ~-1 bytes (0) in 1ms\n",
        "3:33AM INF scanned ~12 bytes in 1ms\n",
    ],
)
def test_scanned_bytes_rejects_missing_repeated_or_other_lines(stderr: str) -> None:
    assert scanned_bytes(stderr) is None


class StatsRunner:
    """固定の標準出力と標準エラーを返すランナー。"""

    def __init__(self, stdout: str, stderr: str, returncode: int = 0) -> None:
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["docker"], returncode=self.returncode, stdout=self.stdout, stderr=self.stderr
        )


def _gl(root: Path, stdout: str, stderr: str, withheld: tuple[str, ...] = ()):  # type: ignore[no-untyped-def]
    req = ScanRequest(root, "python-static-v1", "p", withheld_control_files=withheld)
    return GitleaksScanner(runner=StatsRunner(stdout, stderr)).scan(req)


_LEAK = json.dumps(
    [{"RuleID": "github-pat", "File": "/input/app/a.py", "StartLine": 1, "Secret": "REDACTED"}]
)


@pytest.mark.parametrize("stdout", ["", "   ", "\n", "null", " null \n"])
def test_gitleaks_blank_or_null_output_is_error_even_with_stats(
    tmp_path: Path, stdout: str
) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    r = _gl(root, stdout, stats_stderr(len(TOKEN_LINE)))
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "parse_error")
    assert not r.is_usable()


@pytest.mark.parametrize("stdout", ["[]\n", _LEAK])
def test_gitleaks_without_scan_stats_is_error(tmp_path: Path, stdout: str) -> None:
    """記録が無ければ、指摘があっても無くても検査した証拠にならない。"""

    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    r = _gl(root, stdout, "")
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "no_scan_stats")
    assert r.observations == ()


def test_gitleaks_unreadable_mount_is_error_not_clean(tmp_path: Path) -> None:
    """G6-F2 の筋書き（実測）: 読めないマウントでも rc 0・[]。0 バイトなら検査不能。"""

    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    r = _gl(root, "[]\n", _REAL_UNREADABLE)
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "incomplete_read")
    assert not r.is_usable()


def test_gitleaks_fewer_bytes_than_expected_is_error(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE, "app/b.py": b"x = 1\n"})
    total = len(TOKEN_LINE) + 6
    r = _gl(root, "[]\n", stats_stderr(total - 1))
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "incomplete_read")
    ok = _gl(root, "[]\n", stats_stderr(total))
    assert (ok.status, ok.error_code, ok.coverage_gaps) == (ScannerRunStatus.SUCCESS, None, ())


def test_gitleaks_expected_bytes_skip_archives_and_binaries_but_count_read_gaps(
    tmp_path: Path,
) -> None:
    """下限は、Gitleaks が開かない圧縮ファイル・binary を除き、読み込みはする欠け
    （wide_encoding・long_line）を含む（実測: Gitleaks の記録と一致）。"""

    wide = "secret value here, not ascii-detectable\n".encode("utf-16")
    long_line = b"a" * 150_000 + b"\n"
    files = {
        "app/a.py": TOKEN_LINE,
        "app/backup.zip": TOKEN_LINE,  # archive
        "docs/m.pdf": b"%PDF-1.4\n" + TOKEN_LINE,  # binary
        "app/u16.txt": wide,  # wide_encoding（読む）
        "app/long.txt": long_line,  # long_line（読む）
        "app/empty.txt": b"",
    }
    root = _write(tmp_path / "snap", files)
    classified = gitleaks_skips.classify(root)
    expected = len(TOKEN_LINE) + len(wide) + len(long_line)
    assert gitleaks_skips.expected_scanned_bytes(root, classified) == expected
    r = _gl(root, "[]\n", stats_stderr(expected))
    assert r.status is ScannerRunStatus.PARTIAL  # 欠けはあるが、検査不能ではない
    assert dict(r.coverage_gaps) == {"archive": 1, "binary": 1, "wide_encoding": 1, "long_line": 1}
    assert _gl(root, "[]\n", stats_stderr(expected - 1)).error_code == "incomplete_read"


def test_gitleaks_empty_snapshot_with_zero_bytes_is_success(tmp_path: Path) -> None:
    """対照: 読むものが無いスナップショット（空のファイルだけ）で 0 バイトは正しい。"""

    root = _write(tmp_path / "snap", {"app/empty.py": b""})
    r = _gl(root, "[]\n", _REAL_EMPTY)
    assert (r.status, r.error_code, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, None, ())


def test_gitleaks_nonzero_exit_stays_error(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    req = ScanRequest(root, "python-static-v1", "p")
    r = GitleaksScanner(runner=StatsRunner("[]", stats_stderr(10**6), returncode=1)).scan(req)
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "nonzero_exit:1")


# --- Gitleaks: 書き出さなかった制御ファイル（G6-F1・G7-F7） -------------------------------


def test_gitleaks_withheld_control_files_are_gaps(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    withheld = ("deploy/trivy.yaml", ".gitleaks.toml", "config/.gitleaksignore ")
    r = _gl(root, _LEAK, stats_stderr(len(TOKEN_LINE)), withheld)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("withheld_control_file", 3),)
    assert r.notes == ("3 target files were not scanned by gitleaks (withheld_control_file=3)",)
    assert [o.rule_id for o in r.observations] == ["github-pat"]  # 検査できた分は捨てない
    dumped = json.dumps([r.notes, r.coverage_gaps])
    for name in ("trivy", "gitleaks.toml", "gitleaksignore", "deploy"):
        assert name not in dumped  # パスは残さない（理由と件数だけ）


def test_gitleaks_without_withheld_files_is_unchanged(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    r = _gl(root, _LEAK, stats_stderr(len(TOKEN_LINE)))
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


def test_scan_request_defaults_to_no_withheld_files(tmp_path: Path) -> None:
    assert ScanRequest(tmp_path, "p", "x").withheld_control_files == ()


def test_new_reasons_are_fixed_words_with_labels() -> None:
    for reason in ("withheld_control_file", "no_lockfile"):
        assert reason in coverage.REASONS
        assert reason in _SCANNER_GAP_LABELS


# --- Trivy: ロックファイルの無い依存の定義（G6-F3） -------------------------------------------

_NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
_FRESH = {"Version": 2, "UpdatedAt": "2026-11-30T06:00:00Z", "NextUpdate": "2026-12-01T06:00:00Z"}


class TargetsRunner:
    def __init__(self, targets: list[str]) -> None:
        results = [{"Target": t, "Class": "lang-pkgs", "Type": "x"} for t in targets]
        self.stdout = json.dumps({"SchemaVersion": 2, "Results": results})

    def run(self, snapshot_dir: Path, cache_dir: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["trivy"], returncode=0, stdout=self.stdout)


def _cache(tmp_path: Path, db: bytes | None = None) -> Path:
    cache = tmp_path / "cache"
    (cache / "db").mkdir(parents=True, exist_ok=True)
    (cache / "db" / "metadata.json").write_text(json.dumps(_FRESH), encoding="utf-8")
    if db is not None:
        (cache / "db" / "trivy.db").write_bytes(db)
    return cache


def _tv(tmp_path: Path, root: Path, targets: list[str], **kw: object):  # type: ignore[no-untyped-def]
    scanner = TrivyScanner(
        db_cache_dir=kw.pop("cache", None) or _cache(tmp_path),  # type: ignore[arg-type]
        runner=TargetsRunner(targets),
        now=lambda: _NOW,
        **kw,  # type: ignore[arg-type]
    )
    return scanner.scan(ScanRequest(root, "deps-v1", "p"))


# 実 Trivy 0.76.2（固定イメージ・中身の無い DB）で、どれも Results の Target にならなかったもの
MANIFEST_ONLY = {
    "pyproject.toml": b'[project]\nname="a"\nversion="1"\ndependencies=["django==1.0"]\n',
    "poetry/pyproject.toml": (
        b'[tool.poetry]\nname="a"\n[tool.poetry.dependencies]\npython="^3.8"\ndjango="1.0"\n'
    ),
    "setup.py": (
        b'from setuptools import setup\nsetup(name="a", install_requires=["django==1.0"])\n'
    ),
    "setup.cfg": b"[metadata]\nname = a\n[options]\ninstall_requires =\n    django==1.0\n",
    "Pipfile": b'[packages]\ndjango = "==1.0"\n',
    "requirements.in": b"django==1.0\n",
    "package.json": b'{"name":"a","version":"1.0.0","dependencies":{"lodash":"4.17.4"}}',
    "Cargo.toml": b'[package]\nname="a"\nversion="0.1.0"\n[dependencies]\nsmallvec="=1.6.0"\n',
    "Gemfile": b"source 'https://rubygems.org'\ngem 'rack', '2.0.1'\n",
    "composer.json": b'{"require":{"guzzlehttp/guzzle":"6.0.0"}}',
    # 他の書き方
    "opt/pyproject.toml": b'[project]\nname="a"\n[project.optional-dependencies]\nx=["a==1"]\n',
    "dyn/pyproject.toml": b'[project]\nname="a"\ndynamic=["dependencies"]\n',
    "groups/pyproject.toml": b'[dependency-groups]\ndev=["pytest==7.0"]\n',
    "pgroup/pyproject.toml": b'[tool.poetry.group.dev.dependencies]\npytest="7.0"\n',
    "extras/setup.cfg": b"[options.extras_require]\ndev =\n    pytest==7.0\n",
    "dev/Pipfile": b'[dev-packages]\npytest = "==7.0"\n',
    "devdeps/package.json": b'{"devDependencies":{"jest":"29.0.0"}}',
    "ws/Cargo.toml": b'[workspace]\nmembers=["a"]\n[workspace.dependencies]\nserde="1"\n',
    "tgt/Cargo.toml": b'[package]\nname="a"\n[target.\'cfg(unix)\'.dependencies]\nlibc="0.2"\n',
    "spec/Gemfile": b"source 'https://rubygems.org'\ngemspec\n",
    "dev/composer.json": b'{"require":{"php":">=8"},"require-dev":{"phpunit/phpunit":"9"}}',
}


@pytest.mark.parametrize("rel", sorted(MANIFEST_ONLY))
def test_trivy_manifest_without_lockfile_is_gap(tmp_path: Path, rel: str) -> None:
    root = _write(tmp_path / "snap", {rel: MANIFEST_ONLY[rel], "app/main.py": b"x = 1\n"})
    r = _tv(tmp_path, root, [])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", 1),)
    assert r.notes == ("1 target files were not scanned by trivy (no_lockfile=1)",)


def test_trivy_all_manifests_only_are_counted(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", MANIFEST_ONLY)
    r = _tv(tmp_path, root, [])
    assert r.coverage_gaps == (("no_lockfile", len(MANIFEST_ONLY)),)


COVERED = {
    "py/pyproject.toml": "py/poetry.lock",
    "uv/pyproject.toml": "uv/uv.lock",
    "pyl/pyproject.toml": "pyl/pylock.toml",
    "pyl2/pyproject.toml": "pyl2/pylock.dev.toml",
    "setup.py": "requirements.txt",
    "cfg/setup.cfg": "cfg/requirements.txt",
    "pipenv/Pipfile": "pipenv/Pipfile.lock",
    "pipin/requirements.in": "pipin/requirements.txt",
    "npm/package.json": "npm/package-lock.json",
    "yarn/package.json": "yarn/yarn.lock",
    "pnpm/package.json": "pnpm/pnpm-lock.yaml",
    "bun/package.json": "bun/bun.lock",
    "rust/Cargo.toml": "rust/Cargo.lock",
    "ruby/Gemfile": "ruby/Gemfile.lock",
    "php/composer.json": "php/composer.lock",
}


# AL-121 再レビュー（R4-N2）: ロックファイルは定義の依存の名前を全て含むときだけ照合済み。以前の入力
# （どのロックファイルも中身 x==1）は照合済みにしない（tests/contract/test_al121_dependency_pins.py
# ::test_former_unrelated_lock_fixture_no_longer_covers）。
# 定義（MANIFEST_ONLY の中身）の依存を含む、正しい形の合成のロックファイル
LOCKS_WITH_DEPENDENCY: dict[str, bytes] = {
    "requirements.txt": b"django==1.0\n",
    "poetry.lock": b'[[package]]\nname = "Django"\nversion = "1.0"\n',
    # AL-121 再々レビュー N7: root（source が virtual = "."）から辿れる形。root の無い以前の入力は
    # 実 Trivy が読まない（test_al121_trivy_rereview.py の
    # test_former_rootless_uv_lock_fixture_no_longer_covers）
    "uv.lock": (
        b'version = 1\n[[package]]\nname = "a"\nversion = "1"\nsource = { virtual = "." }\n'
        b'dependencies = [{ name = "django" }]\n[[package]]\nname = "django"\nversion = "1.0"\n'
    ),
    "pylock.toml": b'lock-version = "1.0"\n[[packages]]\nname = "django"\nversion = "1.0"\n',
    "pylock.dev.toml": b'lock-version = "1.0"\n[[packages]]\nname = "django"\nversion = "1.0"\n',
    "Pipfile.lock": b'{"_meta": {}, "default": {"django": {"version": "==1.0"}}, "develop": {}}',
    "package-lock.json": (
        b'{"lockfileVersion": 3, "packages": {"": {},'
        b' "node_modules/lodash": {"version": "4.17.4"}}}'
    ),
    "yarn.lock": b'# yarn lockfile v1\n\n\nlodash@4.17.4:\n  version "4.17.4"\n',
    "pnpm-lock.yaml": (
        b"lockfileVersion: '9.0'\n\npackages:\n\n  lodash@4.17.4:\n    resolution: {integrity: x}\n"
    ),
    "bun.lock": (
        b'{\n  "lockfileVersion": 1,\n  "packages": {\n'
        b'    "lodash": ["lodash@4.17.4", "", {}, "sha512-x"],\n  },\n}\n'
    ),
    "Cargo.lock": b'version = 3\n[[package]]\nname = "smallvec"\nversion = "1.6.0"\n',
    "Gemfile.lock": b"GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.1)\n",
    "composer.lock": b'{"packages": [{"name": "guzzlehttp/guzzle", "version": "6.0.0"}]}',
}


@pytest.mark.parametrize("manifest", sorted(COVERED))
def test_trivy_manifest_with_lockfile_in_same_dir_is_unchanged(
    tmp_path: Path, manifest: str
) -> None:
    lock = COVERED[manifest]
    content = MANIFEST_ONLY[manifest.rsplit("/", 1)[-1]]
    lock_content = LOCKS_WITH_DEPENDENCY[lock.rsplit("/", 1)[-1]]
    root = _write(tmp_path / "snap", {manifest: content, lock: lock_content})
    r = _tv(tmp_path, root, [lock])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


def test_trivy_lockfile_in_another_dir_does_not_cover(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {
            "poetry.lock": b"x",
            "sub/pyproject.toml": MANIFEST_ONLY["pyproject.toml"],
            "package-lock.json": b"x",
            "web/package.json": MANIFEST_ONLY["package.json"],
            "py/package-lock.json": b"x",  # 別の生態系のロックファイルは照合に数えない
            "py/pyproject.toml": MANIFEST_ONLY["pyproject.toml"],
        },
    )
    r = _tv(tmp_path, root, ["poetry.lock", "package-lock.json", "py/package-lock.json"])
    assert r.coverage_gaps == (("no_lockfile", 3),)


def test_trivy_empty_lockfile_does_not_cover(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {"requirements.txt": b"", "pyproject.toml": MANIFEST_ONLY["pyproject.toml"]},
    )
    r = _tv(tmp_path, root, [])
    assert r.coverage_gaps == (("no_lockfile", 1),)


NO_DEPENDENCIES = {
    "pyproject.toml": b"[project]\nname = 'x'\n",
    "a/pyproject.toml": b'[project]\nname="x"\ndependencies=[]\n[tool.ruff]\nline-length=100\n',
    "b/pyproject.toml": b'[tool.poetry.dependencies]\npython="^3.8"\n',
    "setup.py": b"from setuptools import setup\nsetup()\n",
    "setup.cfg": b"[metadata]\nname = a\n[options]\npackages = find:\n",
    "Pipfile": (
        b'[[source]]\nurl = "https://pypi.org/simple"\n[requires]\npython_version = "3.12"\n'
    ),
    "requirements.in": b"# only comments\n\n",
    "package.json": b"{}",
    "c/package.json": b'{"name":"x","dependencies":{},"scripts":{"t":"x"}}',
    "Cargo.toml": b'[package]\nname="a"\nversion="0.1.0"\n',
    "Gemfile": b"source 'https://rubygems.org'\n# gem 'rack'\n",
    "composer.json": b'{"require":{"php":">=8","ext-json":"*","lib-pcre":"*"}}',
    "e/pyproject.toml": b"",  # 中身が無い
    # 入った後のパッケージの定義（ロックファイルと同じ扱い）
    "node_modules/x/package.json": MANIFEST_ONLY["package.json"],
    "vendor/y/composer.json": MANIFEST_ONLY["composer.json"],
}


def test_trivy_manifests_without_dependencies_are_not_counted(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", NO_DEPENDENCIES)
    r = _tv(tmp_path, root, [])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


UNPARSEABLE = {
    "pyproject.toml": b"[[\n",
    "Pipfile": b"[packages\n",
    "package.json": b"{",
    "a/package.json": b"[1, 2]",  # 配列は package.json ではない
    "Cargo.toml": b"[[",
    "composer.json": b"{",
    "setup.cfg": b"[options\ninstall_requires = x\n",
    "b/pyproject.toml": b"\xff\xfe[project]\n",
}


def test_trivy_unparseable_manifests_count_as_declaring(tmp_path: Path) -> None:
    """解析できない定義は、依存を定義しているとみなす（検査不能を合格にしない）。"""

    root = _write(tmp_path / "snap", UNPARSEABLE)
    r = _tv(tmp_path, root, [])
    assert r.coverage_gaps == (("no_lockfile", len(UNPARSEABLE)),)


def test_trivy_no_lockfile_is_listed_after_existing_reasons(tmp_path: Path) -> None:
    files = {
        "requirements-dev.txt": b"a==1\n",
        "poetry.lock": b"x",
        # 同じ場所の poetry.lock で照合する（poetry.lock の解析の失敗は not_parsed に数える）
        "Pipfile": b"[packages]\na='*'\n",
        "sub/Pipfile": b"[packages]\na='*'\n",
    }
    root = _write(tmp_path / "snap", files)
    r = _tv(tmp_path, root, [])
    assert r.coverage_gaps == (("unsupported_name", 1), ("not_parsed", 1), ("no_lockfile", 1))


# --- Trivy: 脆弱性 DB の本体（G6-F9） ------------------------------------------------------


def test_trivy_empty_db_body_is_partial_in_product_configuration(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": b"a==1\n"})
    cache = _cache(tmp_path, empty_bolt())  # 実 Trivy が開ける、中身の無い DB（16,384 バイト）
    r = _tv(tmp_path, root, ["requirements.txt"], cache=cache, min_db_bytes=TRIVY_DB_MIN_BYTES)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.error_code is None and r.coverage_gaps == ()
    (note,) = r.notes
    assert "小さすぎる" in note and "16384" in note


def test_trivy_missing_db_body_is_partial_in_product_configuration(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": b"a==1\n"})
    r = _tv(tmp_path, root, ["requirements.txt"], min_db_bytes=TRIVY_DB_MIN_BYTES)
    assert r.status is ScannerRunStatus.PARTIAL
    (note,) = r.notes
    assert "trivy.db" in note


def test_trivy_db_body_at_minimum_is_success(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": b"a==1\n"})
    cache = _cache(tmp_path)
    with (cache / "db" / "trivy.db").open("wb") as f:
        f.truncate(TRIVY_DB_MIN_BYTES)  # 大きさだけの判定（疎なファイルで足りる）
    r = _tv(tmp_path, root, ["requirements.txt"], cache=cache, min_db_bytes=TRIVY_DB_MIN_BYTES)
    assert (r.status, r.notes) == (ScannerRunStatus.SUCCESS, ())


def test_trivy_db_body_check_is_off_by_default(tmp_path: Path) -> None:
    """既定（min_db_bytes=0）は従来どおり（metadata の鮮度だけ）。運用の構成は下限を渡す。"""

    root = _write(tmp_path / "snap", {"requirements.txt": b"a==1\n"})
    r = _tv(tmp_path, root, ["requirements.txt"], cache=_cache(tmp_path, empty_bolt()))
    assert (r.status, r.notes) == (ScannerRunStatus.SUCCESS, ())


def test_product_trivy_uses_the_db_minimum(tmp_path: Path) -> None:
    assert len(empty_bolt()) < TRIVY_DB_MIN_BYTES
    (tv,) = [
        s
        for s in scanners_for_profile("python-static-v1", trivy_db_dir=tmp_path)
        if s.name == "trivy"
    ]
    assert isinstance(tv, TrivyScanner)
    assert tv.min_db_bytes == TRIVY_DB_MIN_BYTES


# --- Semgrep: 終了コード（G6-F6） ---------------------------------------------------------


@pytest.mark.parametrize("rc", [2, 3, 4, 5, 7, 8, 13, 14, 137, -9])
def test_semgrep_unexpected_exit_code_with_valid_json_is_error(tmp_path: Path, rc: int) -> None:
    req = ScanRequest(tmp_path, "python-static-v1", "p")
    r = SemgrepScanner(SemgrepFakeRunner(stdout=_semgrep_json(), returncode=rc)).scan(req)
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, f"nonzero_exit:{rc}")
    assert r.observations == () and not r.is_usable()


@pytest.mark.parametrize("rc", [0, 1])
def test_semgrep_documented_exit_codes_are_unchanged(tmp_path: Path, rc: int) -> None:
    req = ScanRequest(tmp_path, "python-static-v1", "p")
    r = SemgrepScanner(SemgrepFakeRunner(stdout=_semgrep_json(), returncode=rc)).scan(req)
    assert (r.status, r.error_code) == (ScannerRunStatus.SUCCESS, None)
    assert len(r.observations) == 2


def test_semgrep_unparseable_output_keeps_its_error_code(tmp_path: Path) -> None:
    req = ScanRequest(tmp_path, "python-static-v1", "p")
    r = SemgrepScanner(SemgrepFakeRunner(stdout="", returncode=2)).scan(req)
    assert r.error_code == "unparseable_output"
