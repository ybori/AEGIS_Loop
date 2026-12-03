"""AL-092 / T05 T06: Gitleaks・Trivy が黙って飛ばした対象を、検査範囲の欠けとして記録する（契約）。

Docker 非依存。固定の合成 JSON を返すランナーと、tmp_path に作る合成スナップショットだけを使う。
期待値（どのファイルを検査器が飛ばすか）は、固定版のソース（Gitleaks 8.30.1 / h2non/filetype
1.1.3 / mholt/archives 0.1.2、Trivy 0.76.2）を読み、固定イメージで実測した値を、アダプターの
実装とは独立にここへ書く（docs/evidence/AL-092-gitleaks-trivy-gaps.md）。

秘密値は実行時に断片から合成する（ADR-009。スキャン可能なリテラルをコミットしない）。
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import tomllib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegis_adapters import coverage, gitleaks, gitleaks_skips, trivy
from aegis_adapters.base import ScanRequest
from aegis_adapters.gitleaks import GitleaksScanner
from aegis_adapters.trivy import TrivyScanner
from aegis_core.redaction import redact_text
from aegis_core.states import ScannerRunStatus
from tests.gitleaks_support import all_bytes, stats_stderr

pytestmark = pytest.mark.safety

TOKEN_LINE = (
    'TOKEN = "' + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8" + '"\n'
).encode()


def _write(root: Path, files: dict[str, bytes]) -> Path:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


# --- Gitleaks: 固定設定 -----------------------------------------------------------

# 上流の既定設定（gitleaks v8.30.1 config/gitleaks.toml）から global [allowlist] の paths だけを
# 除いた本体（ヘッダーの注記を除く）の sha256。設定を変えるときは記録（AL-092）と一緒に更新する。
_BODY_MARKER = "# ---- upstream file follows (global allowlist `paths` removed) ----\n"
_BODY_SHA256 = "9e66540bf992931a74bf926200494b6b9ac333b6b7d4e1abe71f2e529422d97a"


def test_fixed_config_is_the_shipped_file() -> None:
    text = gitleaks.GITLEAKS_CONFIG_FILE.read_text(encoding="utf-8")
    assert text == gitleaks.GITLEAKS_FIXED_CONFIG


def test_fixed_config_has_default_rules_but_no_global_path_allowlist() -> None:
    cfg = tomllib.loads(gitleaks.GITLEAKS_FIXED_CONFIG)
    # 上流の設定を取り込む [extend] は使わない（取り込むと既定の paths も付いてくる。実測）
    assert "extend" not in cfg
    assert len(cfg["rules"]) == 222
    ids = {r["id"] for r in cfg["rules"]}
    assert {"github-pat", "aws-access-token", "generic-api-key", "private-key"} <= ids
    allow = cfg["allowlist"]
    assert "paths" not in allow
    assert "allowlists" not in cfg  # 別の形の global allowlist も無い
    # 内容に基づく誤検知の抑制（regexes・stopwords）は上流のまま残す
    assert allow["regexes"] and allow["stopwords"]
    text = gitleaks.GITLEAKS_FIXED_CONFIG
    for removed in ("node_modules", "bower_components", "package-lock", "go\\.(?:mod|sum"):
        assert removed not in text.split(_BODY_MARKER, 1)[1].split("[[rules]]", 1)[0]


def test_fixed_config_body_is_pinned() -> None:
    body = gitleaks.GITLEAKS_FIXED_CONFIG.split(_BODY_MARKER, 1)[1]
    assert hashlib.sha256(body.encode("utf-8")).hexdigest() == _BODY_SHA256


def test_fixed_config_fits_in_one_docker_argument() -> None:
    """設定は docker の -e で渡す。Linux の 1 引数の上限（131072 バイト）に余裕を持って
    収まること。"""

    arg = f"GITLEAKS_CONFIG_TOML={gitleaks.GITLEAKS_FIXED_CONFIG}"
    assert len(arg.encode("utf-8")) < 120_000


def test_gitleaks_args_keep_target_side_suppression_disabled() -> None:
    args = gitleaks._GITLEAKS_ARGS
    assert "--ignore-gitleaks-allow" in args
    assert args[args.index("--gitleaks-ignore-path") + 1] == "/aegis-no-ignore"
    assert "--redact" in args
    # 圧縮ファイルは開かない（既定 0 のまま）。--config も使わない（設定は環境変数で固定）
    assert not any(a.startswith(("--max-archive-depth", "--config", "-c")) for a in args)


# --- Gitleaks: 黙って飛ばす対象の判定 -----------------------------------------------


def _zstd_skippable() -> bytes:
    return struct.pack("<II", 0x184D2A50, 4) + b"\x00" * 4 + b"\x28\xb5\x2f\xfd" + b"\x00" * 8


# 名前に圧縮形式の拡張子を含む（mholt/archives 0.1.2 は名前の部分一致で判定し、Gitleaks は
# 既定の --max-archive-depth=0 で中身を読まずに飛ばす。小文字化して比較）
ARCHIVE_NAMES = [
    "x.zip",
    "x.ZIP",
    "app.browser.js",  # ".br"（Brotli）を含む
    ".browserslistrc",
    "deploy.target.yml",  # ".tar" を含む
    "a.gz.txt",
    "conf.s2.yaml",  # Snappy（.s2）
    "s.sz",
    "b.tar.gz",
    "c.7z",
    "d.rar",
    "e.xz",
    "f.zst",
    "g.lz4",
    "h.bz2",
    "i.zz",
    "notes.lz",  # Lzip は拡張子の完全一致
    "notes.mz",  # MinLZ も拡張子の完全一致
]
NOT_ARCHIVE_NAMES = [
    "notes.lzx",
    "notes.mzz",
    "brief.md",
    "tarball",
    "zip",
    "gz",
    "a.b.r",
    "lz.txt",
]

# 先頭のバイト列が h2non/filetype 1.1.3 の application/* に当たる（Gitleaks は binary として飛ばす）
BINARY_HEADS: dict[str, bytes] = {
    "pdf": b"%PDF-1.4\n",
    "ps": b"%!PS\n",
    "rtf": b"{\\rtf1 ",
    "exe": b"MZ",
    "elf": b"\x7fELF" + b"\x00" * 60,
    "sqlite": b"SQLite format 3\x00",
    "zip": b"PK\x03\x04",
    "zip_spanned": b"PK\x07\x08",
    "gzip": b"\x1f\x8b\x08",
    "bz2": b"BZh",
    "7z": b"7z\xbc\xaf\x27\x1c",
    "xz": b"\xfd7zXZ\x00",
    "zstd": b"\x28\xb5\x2f\xfd",
    "zstd_skippable": _zstd_skippable(),
    "rar": b"Rar!\x1a\x07\x00",
    "tar": b"\x00" * 257 + b"ustar" + b"\x00" * 10,
    "compress_z": b"\x1f\x9d",
    "lzip": b"LZIP",
    "rpm": b"\xed\xab\xee\xdb" + b"\x00" * 100,
    "ar": b"!<arch>\n",
    "cab": b"MSCF",
    "cab_is": b"ISc(",
    "swf": b"FWS",
    "crx": b"Cr24",
    "nes": b"NES\x1a",
    "eot": b"\x00" * 8 + b"\x02\x00\x01" + b"\x00" * 23 + b"LP" + b"\x00" * 4,
    "dcm": b"\x00" * 128 + b"DICM",
    "iso": b"\x00" * 32769 + b"CD001" + b"\x00" * 4,
    "macho": b"\xcf\xfa\xed\xfe",
    "macho_fat": b"\xca\xfe\xba\xbe",
    "ole_doc": b"\xd0\xcf\x11\xe0" + b"\x00" * 508 + b"\xec\xa5",
    "ole_xls": b"\xd0\xcf\x11\xe0" + b"\x00" * 508 + b"\x09\x08",
    "ole_ppt": b"\xd0\xcf\x11\xe0" + b"\x00" * 508 + b"\xa0\x46",
    "ole_short": b"\xd0\xcf\x11\xe0",  # 514 バイト未満は先頭 4 バイトだけで判定される
    "woff": b"wOFF\x00\x01\x00\x00",
    "woff2": b"wOF2\x00\x01\x00\x00",
    "ttf": b"\x00\x01\x00\x00\x00",
    "otf": b"OTTO\x00",
    "wasm": b"\x00asm\x01\x00\x00\x00",
    "dex": b"dex\n" + b"\x00" * 32 + b"\x70" + b"\x00" * 4,
}
# application/* に当たらない（Gitleaks は検査する。実測）
TEXT_HEADS: dict[str, bytes] = {
    "plain": TOKEN_LINE,
    "png": b"\x89PNG\r\n\x1a\n" + TOKEN_LINE,
    "jpeg": b"\xff\xd8\xff" + TOKEN_LINE,
    "gif": b"GIF89a" + TOKEN_LINE,
    "nul": b"\x00\x00" + TOKEN_LINE,
    "latin1": b"\xff\xfe" + TOKEN_LINE,
    "short_elf": b"\x7fELF" + b"\x00" * 10,  # 53 バイト未満は ELF とみなされない
    "late_pdf": TOKEN_LINE + b"%PDF",
    "pk_only": b"PK" + TOKEN_LINE,
    "ole_other": b"\xd0\xcf\x11\xe0" + b"\x00" * 600 + TOKEN_LINE,  # 512 バイト目が別の値
}


@pytest.mark.parametrize("name", ARCHIVE_NAMES)
def test_archive_like_names_are_skipped_by_gitleaks(name: str) -> None:
    assert gitleaks_skips.archive_by_name(name)


@pytest.mark.parametrize("name", NOT_ARCHIVE_NAMES)
def test_other_names_are_not_archives(name: str) -> None:
    assert not gitleaks_skips.archive_by_name(name)


@pytest.mark.parametrize("kind", sorted(BINARY_HEADS))
def test_application_signatures_are_binary(kind: str) -> None:
    assert gitleaks_skips.binary_by_content(BINARY_HEADS[kind] + TOKEN_LINE)


@pytest.mark.parametrize("kind", sorted(TEXT_HEADS))
def test_other_contents_are_scanned(kind: str) -> None:
    assert not gitleaks_skips.binary_by_content(TEXT_HEADS[kind])


# 改行を読むまでは読み込みのたびに型を判定する（最初の 100,000 バイト + 先読み 25,000 バイトに
# 改行が無ければ、次の読み込みは 125,000 バイト目から始まる。Gitleaks 8.30.1 の読み方）
LATE_CHUNKS: dict[str, tuple[bytes, bool]] = {
    "late_binary": (b"a" * 125_000 + b"%PDF\n" + TOKEN_LINE, True),
    "late_shifted": (b"a" * 125_001 + b"%PDF\n" + TOKEN_LINE, False),
    "late_after_newline": (b"a\n" + b"a" * 124_998 + b"%PDF\n" + TOKEN_LINE, False),
    "newline_in_peek": (b"a" * 110_000 + b"\n" + b"a" * 14_999 + b"%PDF\n" + TOKEN_LINE, False),
    "no_newline_text": (b"a" * 300_000, False),
}


@pytest.mark.parametrize("kind", sorted(LATE_CHUNKS))
def test_binary_check_repeats_until_first_newline(tmp_path: Path, kind: str) -> None:
    data, skipped = LATE_CHUNKS[kind]
    p = tmp_path / "f.txt"
    p.write_bytes(data)
    assert gitleaks_skips.skipped_as_binary(p) is skipped


def test_classify_snapshot(tmp_path: Path) -> None:
    files = {
        "app/plain.py": TOKEN_LINE,
        "node_modules/x/n.js": TOKEN_LINE,  # 既定の許可リストを外したので検査される
        "package-lock.json": TOKEN_LINE,
        "app/pic.png": TEXT_HEADS["png"],
        "app/empty.txt": b"",  # 中身が無い（Gitleaks も読まない。欠けではない）
        "app/x.zip": TOKEN_LINE,
        "app/app.browser.js": TOKEN_LINE,
        "app/real.pdf": BINARY_HEADS["pdf"] + TOKEN_LINE,
        "app/elf": BINARY_HEADS["elf"] + TOKEN_LINE,
        "app/doc.pdf.zip": BINARY_HEADS["pdf"],  # 名前の判定が先（Gitleaks と同じ順）
        ".gitleaks.toml": TOKEN_LINE,  # 設定ファイルの場所とみなされ検査されない
        ".gitleaksignore": b"/input/app/plain.py:github-pat:1\n",  # 指摘を消せる
        "sub/.gitleaks.toml": TOKEN_LINE,  # 最上位以外はただのファイル
        "sub/.gitleaksignore": TOKEN_LINE,
    }
    root = _write(tmp_path / "snap", files)
    assert gitleaks_skips.classify(root) == {
        "app/x.zip": "archive",
        "app/app.browser.js": "archive",
        "app/doc.pdf.zip": "archive",
        "app/real.pdf": "binary",
        "app/elf": "binary",
        ".gitleaks.toml": "control_file",
        ".gitleaksignore": "control_file",
    }


def test_classify_does_not_follow_links(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    (tmp_path / "outside.zip").write_bytes(TOKEN_LINE)
    os.symlink(tmp_path / "outside.zip", root / "app" / "link.zip")
    assert gitleaks_skips.classify(root) == {}


# --- Gitleaks: アダプター ---------------------------------------------------------


class JsonGitleaksRunner:
    def __init__(self, leaks: list[dict[str, object]], returncode: int = 0) -> None:
        self.stdout = json.dumps(leaks)
        self.returncode = returncode

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["docker"],
            returncode=self.returncode,
            stdout=self.stdout,
            stderr=stats_stderr(all_bytes(input_mount)),  # 全て読んだという記録（AL-121）
        )


_LEAK = {
    "RuleID": "github-pat",
    "File": "/input/app/plain.py",
    "StartLine": 1,
    "Entropy": 4.8,
    "Secret": "REDACTED",
    "Match": "REDACTED",
}


def _gl_scan(root: Path, leaks: list[dict[str, object]], rc: int = 0):  # type: ignore[no-untyped-def]
    req = ScanRequest(snapshot_dir=root, profile="python-static-v1", project_id="p")
    return GitleaksScanner(runner=JsonGitleaksRunner(leaks, rc)).scan(req)


def test_gitleaks_gaps_make_result_partial(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {
            "app/plain.py": TOKEN_LINE,
            "app/x.zip": TOKEN_LINE,
            "app/deploy.target.yml": TOKEN_LINE,
            "app/real.pdf": BINARY_HEADS["pdf"] + TOKEN_LINE,
            ".gitleaksignore": b"x\n",
        },
    )
    r = _gl_scan(root, [_LEAK])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("archive", 2), ("binary", 1), ("control_file", 1))
    assert r.notes == (
        "4 target files were not scanned by gitleaks (archive=2, binary=1, control_file=1)",
    )
    # 検査できた分の指摘は残す
    assert [(o.rule_id, o.relative_path) for o in r.observations] == [
        ("github-pat", "app/plain.py")
    ]
    assert r.is_usable()
    # パスは注記・欠けに出さない
    assert "x.zip" not in json.dumps([r.notes, r.coverage_gaps])


def test_gitleaks_clean_repo_is_unchanged(tmp_path: Path) -> None:
    """対照: 黙って飛ばされる対象が無ければ従来どおり success・注記なし。"""

    root = _write(
        tmp_path / "snap",
        {
            "app/plain.py": TOKEN_LINE,
            "app/pic.png": TEXT_HEADS["png"],
            "node_modules/x/n.js": TOKEN_LINE,
            "go.sum": TOKEN_LINE,
            "app/empty.txt": b"",
        },
    )
    r = _gl_scan(root, [_LEAK])
    assert r.status is ScannerRunStatus.SUCCESS
    assert r.coverage_gaps == ()
    assert r.notes == ()
    assert len(r.observations) == 1


def test_gitleaks_empty_snapshot_is_success(tmp_path: Path) -> None:
    (tmp_path / "snap").mkdir()
    r = _gl_scan(tmp_path / "snap", [])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


def test_gitleaks_error_stays_error(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/x.zip": TOKEN_LINE})
    r = _gl_scan(root, [], rc=2)
    assert r.status is ScannerRunStatus.ERROR
    assert r.error_code == "nonzero_exit:2"


# --- Trivy -----------------------------------------------------------------------

_NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
_FRESH = {"Version": 2, "UpdatedAt": "2026-11-30T06:00:00Z", "NextUpdate": "2026-12-01T06:00:00Z"}
_STALE = {"Version": 2, "UpdatedAt": "2026-11-01T06:00:00Z", "NextUpdate": "2026-11-02T06:00:00Z"}


class JsonTrivyRunner:
    def __init__(self, targets: list[str] | None, returncode: int = 0) -> None:
        payload: dict[str, object] = {"SchemaVersion": 2}
        if targets is not None:
            payload["Results"] = [
                {"Target": t, "Class": "lang-pkgs", "Type": "pip"} for t in targets
            ]
        self.stdout = json.dumps(payload)
        self.returncode = returncode

    def run(self, snapshot_dir: Path, cache_dir: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["trivy"], returncode=self.returncode, stdout=self.stdout, stderr="boom"
        )


def _tv_scan(  # type: ignore[no-untyped-def]
    tmp_path: Path,
    root: Path,
    targets: list[str] | None,
    meta: dict[str, object] = _FRESH,
    rc: int = 0,
):
    cache = tmp_path / "cache"
    (cache / "db").mkdir(parents=True, exist_ok=True)
    (cache / "db" / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    scanner = TrivyScanner(
        db_cache_dir=cache, runner=JsonTrivyRunner(targets, rc), now=lambda: _NOW
    )
    return scanner.scan(ScanRequest(snapshot_dir=root, profile="deps-v1", project_id="p"))


PIN = b"requests==2.19.0\n"


def test_trivy_unparsed_and_unsupported_files_make_result_partial(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {
            "requirements.txt": PIN,
            "requirements-dev.txt": PIN,
            "dev-requirements.txt": PIN,
            "requirements/base.txt": PIN,
            "poetry.lock": b"this is [not toml\n",
            "Pipfile.lock": b"{not json\n",
        },
    )
    r = _tv_scan(tmp_path, root, ["requirements.txt"])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("unsupported_name", 3), ("not_parsed", 2))
    assert r.notes == (
        "5 target files were not scanned by trivy (unsupported_name=3, not_parsed=2)",
    )
    assert "poetry" not in json.dumps([r.notes, r.coverage_gaps])


def test_trivy_targets_with_mount_prefix_count_as_reported(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": PIN, "sub/poetry.lock": PIN})
    r = _tv_scan(tmp_path, root, ["/input/requirements.txt", "sub/poetry.lock"])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


def test_trivy_clean_repo_is_unchanged(tmp_path: Path) -> None:
    """対照: 依存定義がすべて読まれていれば（または無ければ）従来どおり success・注記なし。"""

    root = _write(
        tmp_path / "snap",
        {
            "requirements.txt": PIN,
            "app/main.py": b"x = 1\n",
            "pyproject.toml": b"[project]\nname = 'x'\n",  # 入力の定義（数えない）
            "package.json": b"{}",  # 同上
            "empty/requirements.txt": b"",  # 中身が無い（依存も無い）
            "node_modules/x/package-lock.json": b"{",  # Trivy が設計上読まない場所
            "vendor/y/composer.lock": b"{",  # 同上
            "docs/requirements.md": b"# not a dependency file\n",
        },
    )
    r = _tv_scan(tmp_path, root, ["requirements.txt"])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())
    empty = tmp_path / "empty_snap"
    empty.mkdir()
    r = _tv_scan(tmp_path, empty, None)
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


RECOGNIZED = [
    "requirements.txt",
    "Pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "pylock.toml",
    "pylock.dev.toml",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "go.mod",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
    "node_modules/x/requirements.txt",  # pip は node_modules の中も読む（実測）
]


@pytest.mark.parametrize("rel", RECOGNIZED)
def test_trivy_recognized_file_not_reported_is_not_parsed(tmp_path: Path, rel: str) -> None:
    root = _write(tmp_path / "snap", {rel: b"{broken\n"})
    r = _tv_scan(tmp_path, root, [])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("not_parsed", 1),)
    ok = _tv_scan(tmp_path, root, [rel])
    if rel.endswith("requirements.txt"):
        # AL-121 再レビュー（R4-N2）: 読んだと報告されても、照合できる依存の行（名前==版）が
        # 無い行は照合されていない（以前は success・欠けなし。厳しくする向きの変更）
        assert (ok.status, ok.coverage_gaps) == (
            ScannerRunStatus.PARTIAL,
            (("unpinned_dependency", 1),),
        )
        return
    assert (ok.status, ok.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


UNSUPPORTED = [
    "requirements-dev.txt",
    "dev-requirements.txt",
    "requirements_test.txt",
    "requirements.dev.txt",
    "test.requirements.txt",
    "Requirements.txt",
    "REQUIREMENTS.TXT",
    "requirements/base.txt",
    "requirements/prod.txt",
    "Requirements/base.txt",
    "requirements/requirements-dev.txt",
]


@pytest.mark.parametrize("rel", UNSUPPORTED)
def test_trivy_unsupported_dependency_names_are_gaps(tmp_path: Path, rel: str) -> None:
    root = _write(tmp_path / "snap", {rel: PIN})
    # Trivy は読まないので Results に出ないが、仮に出ても欠けのまま（読んでいない名前）
    for targets in ([], [rel]):
        r = _tv_scan(tmp_path, root, targets)
        assert r.status is ScannerRunStatus.PARTIAL
        assert r.coverage_gaps == (("unsupported_name", 1),)


NOT_DEPENDENCY_FILES = [
    "requirements.md",
    "requirements.txt.bak",
    "requirementsx.txt",
    "notrequirements.txt",
    "docs/requirements/index.md",
    "pylock.a.b.toml",  # PEP 751 の名前ではない
    "node_modules/x/yarn.lock",
    "node_modules/x/pnpm-lock.yaml",
    "vendor/composer.lock",
]


@pytest.mark.parametrize("rel", NOT_DEPENDENCY_FILES)
def test_trivy_other_files_are_not_counted(tmp_path: Path, rel: str) -> None:
    root = _write(tmp_path / "snap", {rel: PIN})
    r = _tv_scan(tmp_path, root, [])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


def test_trivy_missing_results_counts_all_expected(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements.txt": PIN, "go.mod": b"module x\n"})
    r = _tv_scan(tmp_path, root, None)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("not_parsed", 2),)


def test_trivy_stale_db_and_gaps_are_both_noted(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements-dev.txt": PIN})
    r = _tv_scan(tmp_path, root, [], meta=_STALE)
    assert r.status is ScannerRunStatus.PARTIAL
    assert len(r.notes) == 2
    assert "NextUpdate" in r.notes[0]
    assert r.notes[1] == "1 target files were not scanned by trivy (unsupported_name=1)"


def test_trivy_error_stays_error(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"requirements-dev.txt": PIN})
    r = _tv_scan(tmp_path, root, [], rc=1)
    assert r.status is ScannerRunStatus.ERROR
    assert r.error_code == "trivy_nonzero_exit"
    assert r.coverage_gaps == ()


def test_trivy_symlinks_are_not_counted(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": b"x = 1\n"})
    (tmp_path / "requirements-dev.txt").write_bytes(PIN)
    os.symlink(tmp_path / "requirements-dev.txt", root / "requirements-dev.txt")
    r = _tv_scan(tmp_path, root, [])
    assert (r.status, r.coverage_gaps) == (ScannerRunStatus.SUCCESS, ())


def test_trivy_args_unchanged() -> None:
    """依存ファイルの名前を変えたり、追加の対象を渡したりはしない（引数は従来どおり）。"""

    assert trivy._TRIVY_ARGS == (
        "--cache-dir",
        "/cache",
        "fs",
        "--skip-db-update",
        "--offline-scan",
        "--scanners",
        "vuln",
        "--cache-backend",
        "memory",
        "--format",
        "json",
        "--quiet",
        "/input",
    )


# --- 共通 ------------------------------------------------------------------------


@pytest.mark.parametrize("scanner", ["gitleaks", "trivy"])
def test_gap_items_survive_audit_redaction(scanner: str) -> None:
    for reason in coverage.REASONS:
        item = f"{scanner}:{reason}:12"
        assert redact_text(item) == item


def test_new_reasons_are_fixed_words() -> None:
    assert {"archive", "binary", "control_file", "unsupported_name", "not_parsed"} <= set(
        coverage.REASONS
    )
