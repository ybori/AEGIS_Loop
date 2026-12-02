"""AL-099 / T05 T06: 検査器が黙って検査しない残り（AL-094 F3・F4・I5・I6）を欠けとして数える。

契約試験。

Docker 非依存。固定の合成 JSON を返すランナーと、tmp_path に作る合成スナップショットだけを使う。
期待値は、固定版のソース（Gitleaks 8.30.1 ``sources/file.go``・``sources/common.go``）を読み、固定
イメージで実測した値を、アダプターの実装とは独立にここへ書く（docs/evidence/AL-099-snapshot-collisions.md。
実ツールとの一致は tests/integration/test_al099_gaps_docker.py が確かめる）。

秘密値は実行時に断片から合成する（ADR-009）。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from aegis_adapters import coverage, gitleaks_skips
from aegis_api.reporting import _SCANNER_GAP_LABELS
from aegis_core.redaction import redact_text
from aegis_core.states import ScannerRunStatus
from tests.contract.test_gitleaks_trivy_gaps import (
    _LEAK,
    PIN,
    TEXT_HEADS,
    TOKEN_LINE,
    _gl_scan,
    _tv_scan,
    _write,
)
from tests.contract.test_semgrep_skips import BODY, FakeRunner, _scan, _snapshot

pytestmark = pytest.mark.safety

SECRET_TEXT = TOKEN_LINE.decode()  # 'TOKEN = "<合成の値>"\n'


# --- F3: Gitleaks の読み込みの区切り ---------------------------------------------------


def one_line(n: int) -> bytes:
    """改行の無い 1 行（縮小された JS のような内容）。"""

    return (b"x=1;" * (n // 4 + 1))[:n]


def short_lines(n: int) -> bytes:
    """短い行だけで空行が無い（大きなロックファイル・CSV のような内容）。"""

    line = b"value_" + b"a" * 30 + b";\n"
    return (line * (n // len(line) + 1))[:n]


def blank_lines(n: int) -> bytes:
    """空行が頻繁にある（通常のソースコードのような内容）。"""

    block = (b"def f():\n    return 1\n" * 3) + b"\n"
    return (block * (n // len(block) + 1))[:n]


# 実 Gitleaks 8.30.1 で、この位置をまたぐ秘密値が検出されないことを確かめた区切り（実測）
MEASURED_BOUNDARIES = {
    "one_line": [125_000, 153_672, 182_344, 211_016],
    "short_lines": [125_000, 153_672, 182_344, 211_016],
    "blank_lines": [100_031, 104_118, 108_205, 112_292],
}
GENERATORS = {"one_line": one_line, "short_lines": short_lines, "blank_lines": blank_lines}


@pytest.mark.parametrize("kind", sorted(GENERATORS))
def test_read_boundaries_match_the_measured_positions(kind: str) -> None:
    data = GENERATORS[kind](400_000)
    assert gitleaks_skips.read_boundaries(data)[:4] == MEASURED_BOUNDARIES[kind]


@pytest.mark.parametrize(
    ("data", "split"),
    [
        (one_line(400_000), True),
        (short_lines(400_000), True),  # 空行が無ければ短い行でも区切りが行の途中に来る（実測）
        (blank_lines(400_000), False),  # 区切りは空行の後に来る
        (one_line(100_000), False),  # 最初の読み込みで終わる
        (one_line(125_000), False),  # 先読みでちょうど終わる
        (one_line(125_001), True),
        (b"a\n" * 70_000, False),  # 先読みの上限（125,000）がちょうど改行の直後
        (one_line(124_999) + b"\n\n" + one_line(200_000), True),
        (b"", False),
    ],
)
def test_splits_a_line(data: bytes, split: bool) -> None:
    assert gitleaks_skips.splits_a_line(data) is split


def test_safe_boundary_only_after_two_newlines() -> None:
    """先読みは改行 2 つ（間は空白・タブ・CR だけ）で止まる（sources/common.go）。"""

    head = one_line(100_010)
    assert gitleaks_skips.read_boundaries(head + b"\n \t\r\n" + one_line(10)) == [100_015]
    assert gitleaks_skips.read_boundaries(head + b"\nx\n" + one_line(30_000))[0] == 125_000
    # 最初の読み込みの末尾が既に改行 2 つを含む空白なら先読みしない
    head2 = one_line(99_998) + b"\n\n"
    assert gitleaks_skips.read_boundaries(head2 + one_line(10)) == [100_000]


def test_classify_long_line(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {
            "dist/app.min.js": one_line(400_000),
            "data/big.csv": short_lines(400_000),
            "app/big.py": blank_lines(400_000),  # 区切りは空行の後（行の途中にならない）
            "app/small.js": one_line(100_000),  # 最初の読み込みで終わる
        },
    )
    assert gitleaks_skips.classify(root) == {
        "dist/app.min.js": "long_line",
        "data/big.csv": "long_line",
    }


def test_gitleaks_long_line_makes_result_partial(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/plain.py": TOKEN_LINE, "a.min.js": one_line(130_000)})
    r = _gl_scan(root, [_LEAK])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("long_line", 1),)
    assert r.notes == ("1 target files were not scanned by gitleaks (long_line=1)",)
    assert len(r.observations) == 1


# --- I5: UTF-16・UTF-32 のテキスト ---------------------------------------------------

WIDE = {
    "utf16le_bom": b"\xff\xfe" + SECRET_TEXT.encode("utf-16-le"),
    "utf16le": SECRET_TEXT.encode("utf-16-le"),
    "utf16be_bom": b"\xfe\xff" + SECRET_TEXT.encode("utf-16-be"),
    "utf16be": SECRET_TEXT.encode("utf-16-be"),
    "utf32le_bom": b"\xff\xfe\x00\x00" + SECRET_TEXT.encode("utf-32-le"),
    "utf32le": SECRET_TEXT.encode("utf-32-le"),
    "utf32be": SECRET_TEXT.encode("utf-32-be"),
    "utf16le_japanese": b"\xff\xfe" + ("# 設定\n名前 = 'デモ'\n" + SECRET_TEXT).encode("utf-16-le"),
}
NOT_WIDE = {
    "utf8": TOKEN_LINE,
    "utf8_bom": b"\xef\xbb\xbf" + TOKEN_LINE,
    "latin1_like_bom": TEXT_HEADS["latin1"],  # FF FE の後が ASCII（Gitleaks は検出する。実測）
    "nul": TEXT_HEADS["nul"],
    "png": TEXT_HEADS["png"],
    "ole_other": TEXT_HEADS["ole_other"],
    "few_nuls": TOKEN_LINE + b"\x00" * 7,
    "random_nuls": bytes((i * 7919) % 251 if i % 3 else 0 for i in range(4000)),
    "zeros": b"\x00" * 4000,
    "utf16_only_bom": b"\xff\xfe",
}


@pytest.mark.parametrize("kind", sorted(WIDE))
def test_utf16_and_utf32_text_is_wide(kind: str) -> None:
    assert gitleaks_skips.wide_encoding(WIDE[kind])


@pytest.mark.parametrize("kind", sorted(NOT_WIDE))
def test_other_contents_are_not_wide(kind: str) -> None:
    assert not gitleaks_skips.wide_encoding(NOT_WIDE[kind])


def test_classify_wide_text(tmp_path: Path) -> None:
    files = {f"cfg/{k}.cfg": v for k, v in WIDE.items()}
    files.update({f"ok/{k}.cfg": v for k, v in NOT_WIDE.items() if v})
    root = _write(tmp_path / "snap", files)
    assert gitleaks_skips.classify(root) == {f"cfg/{k}.cfg": "wide_encoding" for k in WIDE}


def test_gitleaks_wide_text_makes_result_partial(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {"app/plain.py": TOKEN_LINE, "conf/win.ini": WIDE["utf16le_bom"]},
    )
    r = _gl_scan(root, [_LEAK])
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("wide_encoding", 1),)
    assert r.notes == ("1 target files were not scanned by gitleaks (wide_encoding=1)",)
    assert len(r.observations) == 1  # 検査できた分の指摘は残す
    assert "win.ini" not in json.dumps([r.notes, r.coverage_gaps])


def test_gitleaks_order_binary_before_wide(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"a.pdf": b"%PDF-1.4\n" + WIDE["utf16le"]})
    assert gitleaks_skips.classify(root) == {"a.pdf": "binary"}


# --- F4: Trivy の -r・-c の先 ---------------------------------------------------------


def test_trivy_includes_not_followed_are_gaps(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {
            "requirements.txt": (
                b"-r base.txt\n"
                b"-c constraints.txt\n"
                b"--requirement=more.txt\n"
                b"--constraint  other.txt  # comment\n"
                b"-rattached.txt\n"
                b"requests==2.19.0\n"
            ),
            "base.txt": b"flask==0.12\n-r nested/deep.txt\n",
            "nested/deep.txt": b"jinja2==2.10\n",
            "constraints.txt": b"jinja2==2.10\n",
            "more.txt": PIN,
            "other.txt": PIN,
            "attached.txt": PIN,
        },
    )
    r = _tv_scan(tmp_path, root, ["requirements.txt"])
    assert r.status is ScannerRunStatus.PARTIAL
    # base・nested/deep（base から辿る）・constraints・more・other・attached
    assert r.coverage_gaps == (("include_not_followed", 6),)
    assert r.notes == ("6 target files were not scanned by trivy (include_not_followed=6)",)


def test_trivy_include_resolution_and_dedup(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {
            "svc/requirements.txt": (
                b"-r ../common/base.txt\n"  # 読み込む側のファイルからの相対
                b"-r ../common/base.txt\n"  # 同じファイルは 1 件
                b"-r sub/requirements.txt\n"  # Trivy が自分で読む（Results にある）
                b"-r ../requirements-dev.txt\n"  # 既に unsupported_name で数える
                b"-r missing.txt\n"  # 存在しない
                b"-r https://example.invalid/r.txt\n"  # URL
                b"-r ../../outside.txt\n"  # スナップショットの外
                b"-r /etc/abs.txt\n"  # 絶対パス
                b"-r\n"  # 値が無い
                b"-r \\\n"
                b"   continued.txt\n"  # 行末の \\ で次の行に続く
                b"# -r commented.txt\n"
                b"requests==1.0  # -r inline-comment.txt\n"
                b"-r empty.txt\n"  # 中身の無いファイル（依存が無い）
            ),
            "svc/sub/requirements.txt": PIN,
            "common/base.txt": PIN,
            "requirements-dev.txt": PIN,
            "svc/continued.txt": PIN,
            "svc/empty.txt": b"",
        },
    )
    r = _tv_scan(tmp_path, root, ["svc/requirements.txt", "svc/sub/requirements.txt"])
    # common/base・missing・URL・outside・abs・値なし・continued
    assert r.coverage_gaps == (("unsupported_name", 1), ("include_not_followed", 7))


def test_trivy_include_cycles_terminate(tmp_path: Path) -> None:
    root = _write(
        tmp_path / "snap",
        {
            "requirements.txt": b"-r a.txt\n",
            "a.txt": b"-r b.txt\n",
            "b.txt": b"-r a.txt\n-r requirements.txt\n",
        },
    )
    r = _tv_scan(tmp_path, root, ["requirements.txt"])
    assert r.coverage_gaps == (("include_not_followed", 2),)


def test_trivy_unparsed_requirements_include_counts_once_each(tmp_path: Path) -> None:
    """requirements.txt が Results に無い（not_parsed）場合も、その -r の先は別に数える。"""

    root = _write(tmp_path / "snap", {"requirements.txt": b"-r base.txt\n", "base.txt": PIN})
    r = _tv_scan(tmp_path, root, [])
    assert r.coverage_gaps == (("not_parsed", 1), ("include_not_followed", 1))


def test_trivy_requirements_without_includes_is_unchanged(tmp_path: Path) -> None:
    """対照: -r・-c の無い requirements.txt は従来どおり success・注記なし。"""

    root = _write(
        tmp_path / "snap",
        {
            "requirements.txt": b"requests==2.19.0\n--index-url https://example.invalid\n",
            "docs/notes.txt": b"-r is mentioned here but this is not a requirements file\n",
        },
    )
    r = _tv_scan(tmp_path, root, ["requirements.txt"])
    assert (r.status, r.coverage_gaps, r.notes) == (ScannerRunStatus.SUCCESS, (), ())


# --- I6: Semgrep が Python と見なさない名前 -------------------------------------------

SHEBANG = "#!/usr/bin/env python3\n" + BODY


def test_nonstandard_python_names_are_gaps(tmp_path: Path) -> None:
    root = _snapshot(
        tmp_path,
        {
            "app/main.py": BODY,
            "bin/tool": SHEBANG,  # 実行権限あり: Semgrep が読む（実測）→ scanned に出る
            "bin/tool_noexec": SHEBANG,  # 実行権限なし: 読まない（実測）
            "bin/tool311": "#!/usr/local/bin/python3.11 -u\n" + BODY,  # 読まない（実測）
            "app/gui.pyw": BODY,
            "app/legacy.py3": BODY,
            "app/Upper.PY": BODY,
            "app/stub.PYI": BODY,
            "bin/run.sh": "#!/bin/sh\necho python\n",  # Python ではない
            "docs/python.txt": "python\n",
        },
    )
    os.chmod(root / "bin/tool", 0o755)  # noqa: S103 - 合成フィクスチャ
    result = _scan(root, FakeRunner(scanned=["app/main.py", "bin/tool"]))
    assert result.status is ScannerRunStatus.PARTIAL
    assert result.coverage_gaps == (("nonstandard_python_name", 6),)
    assert result.notes == (
        "6 target files were not scanned by semgrep (nonstandard_python_name=6)",
    )


def test_nonstandard_python_names_without_scanned_list(tmp_path: Path) -> None:
    root = _snapshot(tmp_path, {"app/gui.pyw": BODY})
    result = _scan(root, FakeRunner(scanned=None))
    assert result.status is ScannerRunStatus.PARTIAL
    assert result.coverage_gaps == (("nonstandard_python_name", 1),)


def test_semgrep_without_nonstandard_names_is_unchanged(tmp_path: Path) -> None:
    """対照: .py・テンプレートと Python 以外のファイルだけなら従来どおり success・注記なし。"""

    root = _snapshot(
        tmp_path,
        {
            "app/main.py": BODY,
            "app/templates/page.html": "<p>{{ x }}</p>\n",
            "bin/run.sh": "#!/bin/bash\necho hi\n",
            "README.md": "# python project\n",
            "app/pyproject.toml": "[project]\n",
        },
    )
    result = _scan(root, FakeRunner(scanned=["app/main.py", "app/templates/page.html"]))
    assert (result.status, result.coverage_gaps, result.notes) == (
        ScannerRunStatus.SUCCESS,
        (),
        (),
    )


# --- 共通 ------------------------------------------------------------------------

NEW_REASONS = ("long_line", "wide_encoding", "include_not_followed", "nonstandard_python_name")


def test_new_reasons_are_fixed_words_with_report_labels() -> None:
    assert set(NEW_REASONS) <= set(coverage.REASONS)
    for reason in coverage.REASONS:
        assert reason in _SCANNER_GAP_LABELS, reason


@pytest.mark.parametrize("scanner", ["gitleaks", "trivy", "semgrep"])
def test_new_gap_items_survive_audit_redaction(scanner: str) -> None:
    for reason in NEW_REASONS:
        item = f"{scanner}:{reason}:12"
        assert redact_text(item) == item
