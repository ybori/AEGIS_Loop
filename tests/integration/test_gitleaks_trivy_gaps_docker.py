"""AL-092: 実 Gitleaks 8.30.1・実 Trivy 0.76.2（固定イメージ、取得しない）で欠けの記録を確かめる。

Docker か固定イメージが無ければ skip する（safety 付き（AL-115、SKIP 不可）。判定の論理は
tests/contract/test_gitleaks_trivy_gaps.py が Docker なし・safety で保証する）。

- Gitleaks: 既定の許可リストを外した固定設定で、以前は黙って飛ばされた場所の秘密値が指摘されること。
  契約試験の表（名前で圧縮ファイルと見なされるもの・先頭で binary と見なされるもの・
  検査されるもの）が実ツールの振る舞いと一致すること。最上位の .gitleaksignore・
  .gitleaks.toml の扱い。既存のフィクスチャの指摘が、旧設定（``[extend] useDefault = true``）と
  変わらないこと。
- Trivy: 脆弱性 DB の取得がこの環境では失敗するため、中身の無い合成 DB（tests/trivy_fake_db.py）で
  脆弱性モードを動かし、Results[].Target（どの依存ファイルを読んだか）だけを確かめる。
  脆弱性の検出は確かめていない。

秘密値は断片から合成した実在しない値（ADR-009）。
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters import gitleaks
from aegis_adapters.base import ScanRequest
from aegis_adapters.containers import container_name, run_container
from aegis_adapters.gitleaks import GitleaksDockerRunner, GitleaksScanner
from aegis_adapters.trivy import TRIVY_IMAGE, DockerTrivyRunner, TrivyScanner
from aegis_core.states import ScannerRunStatus
from tests.contract.test_gitleaks_trivy_gaps import (
    ARCHIVE_NAMES,
    BINARY_HEADS,
    LATE_CHUNKS,
    TEXT_HEADS,
    TOKEN_LINE,
)
from tests.trivy_fake_db import empty_bolt, write_empty_db

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

DOCKER = shutil.which("docker")
LEGACY_CONFIG = "[extend]\nuseDefault = true\n"  # AL-092 より前の固定設定


def _image_present(image: str) -> bool:
    if DOCKER is None:
        return False
    try:
        info = subprocess.run(  # noqa: S603
            [DOCKER, "info"], capture_output=True, timeout=20, check=False
        )
        if info.returncode != 0:
            return False
        return (
            subprocess.run(  # noqa: S603
                [DOCKER, "image", "inspect", image], capture_output=True, timeout=30, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


needs_gitleaks = pytest.mark.skipif(
    not _image_present(gitleaks.GITLEAKS_IMAGE),
    reason="docker or pinned gitleaks image unavailable",
)
needs_trivy = pytest.mark.skipif(
    not _image_present(TRIVY_IMAGE), reason="docker or pinned trivy image unavailable"
)


def _write(root: Path, files: dict[str, bytes]) -> Path:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    _readable(root)
    return root


def _readable(root: Path) -> None:
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)


def _req(root: Path) -> ScanRequest:
    return ScanRequest(snapshot_dir=root, profile="python-static-v1", project_id="p")


def _found(result: object) -> set[str]:
    return {o.relative_path for o in result.observations}  # type: ignore[attr-defined]


def test_fake_db_matches_bbolt_reference() -> None:
    """空の DB は go.etcd.io/bbolt v1.5.0 が新規に作るファイルとバイト単位で同じ（AL-092）。"""

    assert (
        hashlib.sha256(empty_bolt()).hexdigest()
        == "f80ea184425737cdc7de57b1c8d4797e8a57ccee797991395e3800cd4ed0ac1e"
    )


# --- Gitleaks --------------------------------------------------------------------

FORMERLY_ALLOWLISTED = [
    "node_modules/x/n.js",
    "bower_components/b.js",
    "package-lock.json",
    "yarn.lock",
    "go.sum",
    "go.mod",
    "poetry.lock",
    "Pipfile.lock",
    "app/jquery-3.1.min.js",
    "app/textdoc.pdf",  # 中身はテキスト（拡張子だけで飛ばされていた）
    "app/pic.png",
    "vendor/modules.txt",
    "gradlew",
    "venv/lib/python3.12/site-packages/s.py",
    "app/gitleaks.toml",
]


@needs_gitleaks
def test_real_gitleaks_scans_formerly_allowlisted_paths(tmp_path: Path) -> None:
    files = {rel: TOKEN_LINE for rel in FORMERLY_ALLOWLISTED}
    files["app/pic.png"] = TEXT_HEADS["png"]
    files["app/plain.py"] = TOKEN_LINE
    root = _write(tmp_path / "snap", files)
    r = GitleaksScanner().scan(_req(root))
    assert r.status is ScannerRunStatus.SUCCESS, r.notes
    assert (r.coverage_gaps, r.notes) == ((), ())
    assert _found(r) == set(files)
    # 旧設定では plain.py 以外は指摘されなかった（AL-085 §4 の実測の再現）
    raw = LegacyRunner().run(list(gitleaks._GITLEAKS_ARGS), input_mount=str(root))
    legacy_files = {gitleaks._relative_path(str(leak["File"])) for leak in json.loads(raw.stdout)}
    assert legacy_files == {"app/plain.py"}
    # AL-121（G6-F2）: 旧設定の許可リストで読まれなかった分は、読んだバイト数の記録が下限に
    # 届かないので、今のアダプターは旧設定の結果を合格にしない（以前は success・指摘 1 件）
    legacy = GitleaksScanner(runner=LegacyRunner()).scan(_req(root))
    assert (legacy.status, legacy.error_code) == (ScannerRunStatus.ERROR, "incomplete_read")


class LegacyRunner:
    """AL-092 より前の固定設定で、同じ固定引数・隔離条件のまま実行する（比較用）。"""

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        assert input_mount is not None
        name = container_name("gitleaks")
        cmd = ["docker", "run", "--rm", "--name", name, *gitleaks._HARDENING]
        cmd += ["-e", f"GITLEAKS_CONFIG_TOML={LEGACY_CONFIG}"]
        cmd += ["-v", f"{input_mount}:/input:ro", gitleaks.GITLEAKS_IMAGE, *args]
        return run_container(cmd, name, timeout=300)


@needs_gitleaks
def test_real_gitleaks_skips_match_the_recorded_table(tmp_path: Path) -> None:
    """契約試験の表のとおりに実 Gitleaks が飛ばし／検査し、飛ばした分は欠けとして数えられる。"""

    files: dict[str, bytes] = {}
    for i, name in enumerate(ARCHIVE_NAMES):
        files[f"arch{i}/{name}"] = TOKEN_LINE
    for kind, head in BINARY_HEADS.items():
        files[f"bin/{kind}.dat"] = head + TOKEN_LINE
    scanned = {f"text/{kind}.dat": head for kind, head in TEXT_HEADS.items() if TOKEN_LINE in head}
    files.update(scanned)
    files["notes.lzx"] = TOKEN_LINE
    late_skipped = 0
    for kind, (data, skipped) in LATE_CHUNKS.items():
        files[f"late/{kind}.txt"] = data
        if skipped:
            late_skipped += 1
        elif TOKEN_LINE in data:
            scanned[f"late/{kind}.txt"] = data
    root = _write(tmp_path / "snap", files)

    r = GitleaksScanner().scan(_req(root))
    assert r.status is ScannerRunStatus.PARTIAL
    assert _found(r) == {*scanned, "notes.lzx"}
    n_bin = len(BINARY_HEADS) + late_skipped
    assert r.coverage_gaps == (
        ("archive", len(ARCHIVE_NAMES)),
        ("binary", n_bin),
        ("long_line", 4),
    )
    assert r.notes == (
        f"{len(ARCHIVE_NAMES) + n_bin + 4} target files were not scanned by gitleaks "
        f"(archive={len(ARCHIVE_NAMES)}, binary={n_bin}, long_line=4)",
    )


@needs_gitleaks
def test_real_gitleaks_root_control_files_are_gaps(tmp_path: Path) -> None:
    """スナップショットの最上位の .gitleaksignore は Gitleaks が必ず読む（--gitleaks-ignore-path に
    依らない。実測）。.gitleaks.toml は設定の場所とみなされ検査されない。書き出しでは除外されるが、
    多重防御として、置かれていれば検査を完全とみなさない。"""

    root = _write(
        tmp_path / "snap",
        {
            "app/cfg.py": TOKEN_LINE,
            ".gitleaksignore": b"/input/app/cfg.py:github-pat:1\n",
            ".gitleaks.toml": TOKEN_LINE,
        },
    )
    r = GitleaksScanner().scan(_req(root))
    assert _found(r) == set()  # 指摘は消された（Gitleaks の振る舞い）
    assert r.status is ScannerRunStatus.PARTIAL  # しかし合格にはならない
    assert r.coverage_gaps == (("control_file", 2),)


def _fixture_dirs(repo_root: Path) -> list[Path]:
    return sorted(p for p in (repo_root / "fixtures").iterdir() if p.is_dir())


@needs_gitleaks
def test_real_gitleaks_existing_fixture_findings_are_unchanged(
    tmp_path: Path, repo_root: Path
) -> None:
    for src in _fixture_dirs(repo_root):
        root = tmp_path / src.name
        shutil.copytree(src, root)
        _readable(root)
        new = GitleaksScanner().scan(_req(root))
        old = GitleaksScanner(runner=LegacyRunner()).scan(_req(root))
        assert new.status is ScannerRunStatus.SUCCESS, (src.name, new.notes)
        assert old.status is ScannerRunStatus.SUCCESS
        key = sorted((o.rule_id, o.relative_path, o.line) for o in new.observations)
        assert key == sorted((o.rule_id, o.relative_path, o.line) for o in old.observations)


# --- Trivy（中身の無い合成 DB） -----------------------------------------------------

POETRY = b"""[[package]]
name = "requests"
version = "2.19.0"
description = ""
optional = false
python-versions = "*"

[metadata]
lock-version = "2.0"
python-versions = "^3.8"
content-hash = "0"
"""
PIPFILE = json.dumps(
    {"_meta": {"hash": {"sha256": "0"}}, "default": {"requests": {"version": "==2.19.0"}}}
).encode()
UV = b"""version = 1
requires-python = ">=3.8"

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "requests" }]

[[package]]
name = "requests"
version = "2.19.0"
source = { registry = "https://pypi.org/simple" }
"""
PYLOCK = (
    b'lock-version = "1.0"\ncreated-by = "x"\n\n'
    b'[[packages]]\nname = "requests"\nversion = "2.19.0"\n'
)
NPM = json.dumps(
    {
        "name": "app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {"name": "app", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"}},
            "node_modules/lodash": {"version": "4.17.4"},
        },
    }
).encode()
YARN = b"""# yarn lockfile v1


lodash@4.17.4:
  version "4.17.4"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.4.tgz"
"""
PNPM = b"""lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:
  .:
    dependencies:
      lodash:
        specifier: 4.17.4
        version: 4.17.4

packages:
  lodash@4.17.4:
    resolution: {integrity: sha512-AAAA}

snapshots:
  lodash@4.17.4: {}
"""
BUN = b"""{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": { "lodash": "4.17.4" },
    },
  },
  "packages": {
    "lodash": ["lodash@4.17.4", "", {}, "sha512-AAAA"],
  }
}
"""
GOMOD = b"module example.com/app\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.0\n"
CARGO = (
    b'version = 3\n\n[[package]]\nname = "smallvec"\nversion = "1.6.0"\n'
    b'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
)
GEM = (
    b"GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.1)\n\nPLATFORMS\n  ruby\n\n"
    b"DEPENDENCIES\n  rack\n\nBUNDLED WITH\n   2.1.4\n"
)
COMPOSER = json.dumps(
    {"packages": [{"name": "guzzlehttp/guzzle", "version": "6.0.0"}], "packages-dev": []}
).encode()

VALID = {
    "py/requirements.txt": b"requests==2.19.0\n",
    "poetry/poetry.lock": POETRY,
    "pipenv/Pipfile.lock": PIPFILE,
    "uv/uv.lock": UV,
    "pylock/pylock.toml": PYLOCK,
    "pylock2/pylock.dev.toml": PYLOCK,
    "npm/package-lock.json": NPM,
    "yarn/yarn.lock": YARN,
    "pnpm/pnpm-lock.yaml": PNPM,
    "bun/bun.lock": BUN,
    "go/go.mod": GOMOD,
    "rust/Cargo.lock": CARGO,
    "ruby/Gemfile.lock": GEM,
    "php/composer.lock": COMPOSER,
}
BROKEN = {
    "b-py/requirements.txt": b"# no pinned packages\n",
    "b-poetry/poetry.lock": b"this is [not toml\n",
    "b-pipenv/Pipfile.lock": b"{not json\n",
    "b-uv/uv.lock": b"version = [\n",
    "b-pylock/pylock.toml": b"[[\n",
    "b-npm/package-lock.json": b"{",
    "b-pnpm/pnpm-lock.yaml": b"a: [\n",
    "b-bun/bun.lock": b"{",
    "b-go/go.mod": b"this is not go.mod\n",
    "b-rust/Cargo.lock": b"[[",
    "b-php/composer.lock": b"{",
}
UNSUPPORTED = {
    "requirements-dev.txt": b"pytest==7.0.0\n",
    "dev-requirements.txt": b"pytest==7.0.0\n",
    "requirements/base.txt": b"flask==0.12\n",
    "Requirements.txt": b"requests==2.19.0\n",
}


def _trivy(tmp_path: Path, root: Path):  # type: ignore[no-untyped-def]
    cache = write_empty_db(tmp_path / "cache")
    return TrivyScanner(db_cache_dir=cache, runner=DockerTrivyRunner()).scan(_req(root))


@needs_trivy
def test_real_trivy_reads_every_recognized_valid_file(tmp_path: Path) -> None:
    """対照: 正しい依存ファイルはすべて Results に出る（欠けにしない＝誤って partial にしない）。"""

    root = _write(tmp_path / "snap", VALID)
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.SUCCESS, r.notes
    assert (r.coverage_gaps, r.notes) == ((), ())
    assert r.observations == ()  # 空の DB なので脆弱性は出ない（検出は確かめていない）


@needs_trivy
def test_real_trivy_silent_skips_become_gaps(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {**VALID, **BROKEN, **UNSUPPORTED})
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (
        ("unsupported_name", len(UNSUPPORTED)),
        ("not_parsed", len(BROKEN)),
    )
    assert r.error_code is None


@needs_trivy
def test_real_trivy_synthetic_app_fixture_is_unchanged(tmp_path: Path, repo_root: Path) -> None:
    root = tmp_path / "synthetic-app"
    shutil.copytree(repo_root / "fixtures" / "synthetic-app", root)
    _readable(root)
    r = _trivy(tmp_path, root)
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


@needs_gitleaks
def test_runner_still_passes_config_by_environment(tmp_path: Path) -> None:
    """固定設定は従来どおり環境変数で渡る（対象の .gitleaks.toml より優先。--config なし）。"""

    proc = GitleaksDockerRunner().run(["version"], input_mount=str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().endswith("8.30.1")
