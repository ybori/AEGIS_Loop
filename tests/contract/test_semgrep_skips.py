"""AL-085 / T05 T06: Semgrep が黙って飛ばしたファイルを検査範囲の欠けとして記録する。

Docker 非依存。FakeRunner が固定の合成 Semgrep JSON（``paths.scanned``）を返す。
スナップショットは実行時に tmp_path へ作る合成ファイルだけ
（1 MB を超えるファイルも決定的な内容で作る）。

確かめること:
- 検査すべきファイル（.py・.pyi・テンプレート）のうち ``paths.scanned`` に無いものがあれば
  success にせず partial にし、理由ごとの件数（大きすぎる・その他）を構造化して返す。
- ADR-030 案 C（採用）: 引数で既定の除外を無効にし（--x-ignore-semgrepignore-files）、上限 1 MB を
  明示する。1 MB の境界と、無効にした既定の除外の名前は、固定イメージ（1.187.0）で実測した値。
- 欠けの無いスナップショットでは従来どおり success・注記なし（対照）。
- Opengrep・Bandit の既存の突き合わせも、同じ形で理由と件数を返す（注記の文言は従来どおり）。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from aegis_adapters import coverage
from aegis_adapters.base import ScanRequest
from aegis_adapters.semgrep import SemgrepScanner
from aegis_core.states import ScannerRunStatus

pytestmark = pytest.mark.safety

_EMPTY_ANALYSIS = json.dumps(
    {
        "format": 1,
        "files_parsed": 0,
        "files_skipped": 0,
        "truncated": [],
        "wrappers": [],
        "call_sites": [],
    }
)

_UNSET = object()
BODY = "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"
OVER_1MB = 1_000_001  # Semgrep の既定 --max-target-bytes（1,000,000）を 1 バイト超える


def _big_body(size: int) -> str:
    """決定的な内容で、ちょうど size バイトの .py を作る。"""

    head = BODY
    pad = size - len(head)
    assert pad > 1
    return head + "#" * (pad - 1) + "\n"


@dataclass
class FakeRunner:
    """semgrep の呼び出しには固定 JSON を、ラッパー推定には空の解析結果を返す。"""

    scanned: list[str] | None
    errors: list[dict[str, object]] = field(default_factory=list)
    paths_value: object = field(default_factory=lambda: _UNSET)  # 不正な出力の試験用
    calls: list[list[str]] = field(default_factory=list)

    def run(self, image: str, args: object, *, mounts: object) -> CompletedProcess[str]:
        argv = list(args)  # type: ignore[call-overload]
        self.calls.append(argv)
        if argv[:1] == ["python3"]:
            return CompletedProcess(args=[], returncode=0, stdout=_EMPTY_ANALYSIS, stderr="")
        paths: object
        if self.paths_value is not _UNSET:
            paths = self.paths_value
        elif self.scanned is None:
            paths = {}
        else:
            paths = {"scanned": [f"/input/{p}" for p in self.scanned]}
        out = {"version": "1.187.0", "results": [], "errors": self.errors, "paths": paths}
        return CompletedProcess(args=[], returncode=0, stdout=json.dumps(out), stderr="")


def _snapshot(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return root


def _scan(root: Path, runner: FakeRunner):  # type: ignore[no-untyped-def]
    return SemgrepScanner(runner).scan(ScanRequest(root, "python-static-v1", "p"))


# 実 Semgrep（固定イメージ 1.187.0）が既定で飛ばした例と同じ構成
SKIPPY = {
    "app/main.py": BODY,
    "app/templates/page.html": "<p>{{ x|safe }}</p>\n",
    "tests/x.py": BODY,
    "vendor/y.py": BODY,
    "sub/tests/n.py": BODY,  # 入れ子でも Semgrep の既定の除外に当たる名前
}


def test_unreported_files_and_too_large_files_make_result_partial(tmp_path: Path) -> None:
    root = _snapshot(tmp_path, {**SKIPPY, "app/big.py": _big_body(OVER_1MB)})
    assert (root / "app/big.py").stat().st_size == OVER_1MB
    # Semgrep が実際に検査したと報告したのは app/ の小さいファイルだけ
    result = _scan(root, FakeRunner(scanned=["app/main.py", "app/templates/page.html"]))
    assert result.status is ScannerRunStatus.PARTIAL  # 検査不能を合格にしない
    assert result.error_code is None
    # ADR-030 案 C: 既定の除外は無効にしてあるので、tests/ 等が報告されないのは理由不明（other）
    assert dict(result.coverage_gaps) == {"too_large": 1, "other": 3}
    assert "4 target files were not scanned by semgrep (too_large=1, other=3)" in result.notes


def test_default_ignored_dir_names_are_scanned_and_succeed(tmp_path: Path) -> None:
    """ADR-030 案 C: tests/ vendor/ 等も検査され、報告されれば欠けにならない。"""

    root = _snapshot(tmp_path, SKIPPY)
    result = _scan(root, FakeRunner(scanned=sorted(SKIPPY)))
    assert result.status is ScannerRunStatus.SUCCESS
    assert result.coverage_gaps == ()
    assert result.notes == ()


def test_unreported_file_outside_known_reasons_is_other(tmp_path: Path) -> None:
    root = _snapshot(tmp_path, {"app/a.py": BODY, "app/b.py": BODY})
    result = _scan(root, FakeRunner(scanned=["app/a.py"]))
    assert result.status is ScannerRunStatus.PARTIAL
    assert dict(result.coverage_gaps) == {"other": 1}


def test_no_skipped_files_is_unchanged(tmp_path: Path) -> None:
    """対照: 全て検査されていれば success・欠けなし・注記なし（従来どおり）。"""

    root = _snapshot(
        tmp_path,
        {
            "app/main.py": BODY,
            "app/stub.pyi": "x: int\n",
            "templates/a.html": "<p>{{ x }}</p>\n",
            "Tests/m.py": BODY,  # 大文字の Tests/ は既定の除外ではない（実測）
            "app/exact.py": _big_body(1_000_000),  # ちょうど 1,000,000 バイトは検査される（実測）
            "README.md": "not a target\n",
            "app/data.txt": "not a target\n",
        },
    )
    scanned = ["app/main.py", "app/stub.pyi", "templates/a.html", "Tests/m.py", "app/exact.py"]
    result = _scan(root, FakeRunner(scanned=scanned))
    assert result.status is ScannerRunStatus.SUCCESS
    assert result.coverage_gaps == ()
    assert result.notes == ()


def test_empty_snapshot_with_paths_missing_is_unchanged(tmp_path: Path) -> None:
    """対照: 検査対象のファイルが無ければ、paths が空でも従来どおり success。"""

    result = _scan(tmp_path, FakeRunner(scanned=None))
    assert result.status is ScannerRunStatus.SUCCESS
    assert result.coverage_gaps == ()


@pytest.mark.parametrize(
    "paths_value", [{}, {"x": 1}, {"scanned": "app/a.py"}, {"scanned": [1]}, [], None]
)
def test_missing_or_malformed_scanned_list_is_not_success(
    tmp_path: Path, paths_value: object
) -> None:
    """paths.scanned が無い・不正なら、何を検査したか分からない。全件を欠けとして partial。"""

    root = _snapshot(tmp_path, {"app/a.py": BODY, "tests/t.py": BODY})
    result = _scan(root, FakeRunner(scanned=None, paths_value=paths_value))
    assert result.status is ScannerRunStatus.PARTIAL
    assert dict(result.coverage_gaps) == {"other": 2}
    assert "semgrep output did not list scanned files" in result.notes


@pytest.mark.parametrize("name", sorted(coverage.SEMGREP_DEFAULT_IGNORED_DIRS))
def test_each_measured_default_ignored_dir_is_a_gap_if_unreported(
    tmp_path: Path, name: str
) -> None:
    """既定の除外は無効にしてある。それでも報告されなければ欠け（理由は other）。"""

    root = _snapshot(tmp_path, {"ok.py": BODY, f"{name}/m.py": BODY, f"a/{name}/m.py": BODY})
    result = _scan(root, FakeRunner(scanned=["ok.py"]))
    assert result.status is ScannerRunStatus.PARTIAL
    assert dict(result.coverage_gaps) == {"other": 2}


def test_measured_default_ignore_set() -> None:
    """固定イメージ 1.187.0 で実測した既定の除外（docs/evidence/AL-085-semgrep-skips.md §2）。"""

    assert (
        frozenset(
            {
                ".env",
                ".git",
                ".hg",
                ".npm",
                ".svn",
                ".tox",
                ".venv",
                ".yarn",
                "build",
                "dist",
                "node_modules",
                "test",
                "tests",
                "vendor",
            }
        )
        == coverage.SEMGREP_DEFAULT_IGNORED_DIRS
    )
    assert coverage.SEMGREP_MAX_TARGET_BYTES == 1_000_000


def test_too_large_file_inside_formerly_ignored_dir_is_too_large(tmp_path: Path) -> None:
    root = _snapshot(tmp_path, {"ok.py": BODY, "vendor/big.py": _big_body(OVER_1MB)})
    result = _scan(root, FakeRunner(scanned=["ok.py"]))
    assert dict(result.coverage_gaps) == {"too_large": 1}


def test_symlinks_are_not_expected(tmp_path: Path) -> None:
    root = _snapshot(tmp_path, {"app/a.py": BODY})
    os.symlink(root / "app" / "a.py", root / "app" / "link.py")
    result = _scan(root, FakeRunner(scanned=["app/a.py"]))
    assert result.status is ScannerRunStatus.SUCCESS
    assert result.coverage_gaps == ()


def test_scanner_errors_and_gaps_are_both_noted(tmp_path: Path) -> None:
    root = _snapshot(tmp_path, {"app/a.py": BODY, "tests/t.py": BODY})
    runner = FakeRunner(scanned=["app/a.py"], errors=[{"type": "x", "message": "m"}])
    result = _scan(root, runner)
    assert result.status is ScannerRunStatus.PARTIAL
    assert "1 scanner errors" in result.notes
    assert dict(result.coverage_gaps) == {"other": 1}


def test_semgrep_argv_disables_default_ignores_with_explicit_size_limit(tmp_path: Path) -> None:
    """ADR-030 案 C（採用）: 対象の .semgrepignore と既定の除外を使わず、上限 1 MB を明示する。"""

    from aegis_adapters import semgrep

    runner = FakeRunner(scanned=[])
    _scan(tmp_path, runner)
    (scan,) = [c for c in runner.calls if c[:1] == ["semgrep"]]
    assert scan == list(semgrep._SEMGREP_ARGS)
    assert "--x-ignore-semgrepignore-files" in scan
    assert [a for a in scan if a.startswith("--max-target-bytes")] == ["--max-target-bytes=1000000"]
    # Opengrep と同じ上限、記録側の分類と同じ値
    assert coverage.SEMGREP_MAX_TARGET_BYTES == 1_000_000
    assert scan[-1] == "/input"  # 対象はマウント先の固定値だけ（フラグは対象より前）
    assert str(tmp_path) not in " ".join(scan)


# --- 共通の補助（coverage）: Opengrep・Bandit の既存の突き合わせも同じ形で数える ------------


def test_classify_reasons() -> None:
    missing = {
        "tests/a.py": 10,
        "x/node_modules/b.py": OVER_1MB,
        "app/big.py": OVER_1MB,
        "app/exact.py": 1_000_000,
        "Tests/c.py": 10,
    }
    assert coverage.classify_unscanned(
        missing,
        ignored_dirs=coverage.SEMGREP_DEFAULT_IGNORED_DIRS,
        max_bytes=coverage.SEMGREP_MAX_TARGET_BYTES,
    ) == {"excluded_by_default": 2, "too_large": 1, "other": 2}
    assert coverage.classify_unscanned(missing, ignored_dirs=frozenset(), max_bytes=None) == {
        "other": 5
    }


def test_gap_note_is_fixed_vocabulary() -> None:
    note = coverage.gap_note("semgrep", {"too_large": 1, "excluded_by_default": 3})
    assert note == (
        "4 target files were not scanned by semgrep (excluded_by_default=3, too_large=1)"
    )
    assert coverage.as_gaps({"too_large": 1, "other": 0}) == (("too_large", 1),)


@pytest.mark.parametrize("scanner", ["semgrep", "opengrep", "bandit"])
def test_gap_items_survive_audit_redaction(scanner: str) -> None:
    """監査のメタデータは再マスクされる。理由の語が高エントロピー扱いで消えないこと。"""

    from aegis_core.redaction import redact_text

    for reason in coverage.REASONS:
        item = f"{scanner}:{reason}:12"
        assert redact_text(item) == item


@dataclass
class JsonRunner:
    """固定 JSON を返すだけのランナー（Opengrep・Bandit 用）。"""

    payload: dict[str, object]

    def run(self, image: str, args: object, *, mounts: object) -> CompletedProcess[str]:
        return CompletedProcess(args=[], returncode=0, stdout=json.dumps(self.payload), stderr="")


def _opengrep_payload(scanned: list[str]) -> dict[str, object]:
    return {
        "version": "2.1.0",
        "results": [],
        "errors": [],
        "skipped_rules": [],
        "paths": {"scanned": [f"/input/{p}" for p in scanned]},
        "interfile_languages_used": ["Python"],
    }


def _bandit_payload(scanned: list[str]) -> dict[str, object]:
    metrics: dict[str, object] = {"_totals": {}}
    metrics.update({f"/input/{p}": {} for p in scanned})
    return {"results": [], "errors": [], "metrics": metrics}


def test_opengrep_gaps_are_structured_with_unchanged_note(tmp_path: Path) -> None:
    from aegis_adapters.opengrep import OpengrepScanner

    root = _snapshot(
        tmp_path,
        {"app/a.py": BODY, "app/b.py": BODY, "app/big.py": _big_body(OVER_1MB)},
    )
    runner = JsonRunner(_opengrep_payload(["app/a.py"]))
    result = OpengrepScanner(runner).scan(ScanRequest(root, "p", "p"))
    assert result.status is ScannerRunStatus.PARTIAL
    assert "2 Python files were not reported as scanned" in result.notes  # 従来の文言
    # Opengrep は既定の除外を使わない（--x-ignore-semgrepignore-files）。上限は 1 MB
    assert dict(result.coverage_gaps) == {"too_large": 1, "other": 1}


def test_bandit_gaps_are_structured_with_unchanged_note(tmp_path: Path) -> None:
    from aegis_adapters.bandit import BanditScanner

    root = _snapshot(tmp_path, {"a.py": BODY, "tests/b.py": BODY, "gui.pyw": BODY})
    result = BanditScanner(JsonRunner(_bandit_payload(["a.py"]))).scan(ScanRequest(root, "p", "p"))
    assert result.status is ScannerRunStatus.PARTIAL
    assert result.notes == ("2 Python files were not reported as scanned",)  # 従来の文言
    # Bandit は既定の除外を無効化（-x）し、大きさの上限も無い
    assert dict(result.coverage_gaps) == {"other": 2}


def test_opengrep_bandit_without_gaps_are_unchanged(tmp_path: Path) -> None:
    from aegis_adapters.bandit import BanditScanner
    from aegis_adapters.opengrep import OpengrepScanner

    root = _snapshot(tmp_path, {"a.py": BODY})
    req = ScanRequest(root, "p", "p")
    for result in (
        OpengrepScanner(JsonRunner(_opengrep_payload(["a.py"]))).scan(req),
        BanditScanner(JsonRunner(_bandit_payload(["a.py"]))).scan(req),
    ):
        assert result.status is ScannerRunStatus.SUCCESS
        assert result.coverage_gaps == ()
        assert result.notes == ()
