"""AL-121 再レビュー（2026-12-03）R4-N5 / T06: Gitleaks の出力の細部を失敗側に倒す契約テスト。

Docker 非依存。固定の標準出力・標準エラーを返すランナーだけを使う（秘密値は断片から合成）。

- 配列の中の dict でない要素（Gitleaks が出さない形）は、黙って捨てずに parse_error。
- 読んだバイト数の記録の数は ASCII の数字・19 桁まで（それ以外は記録なし＝no_scan_stats）。
  以前は 4,300 桁を超える数で int() の例外がアダプターの外に出ていた（worker が error にしていた）。
- 読んだバイト数が足りないときに同じ実行の指摘を捨てることは変えない（docs/issues/AL-121.md の
  既知の制限）。error のまま（合格にしない）。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_adapters.gitleaks import scanned_bytes
from aegis_core.states import ScannerRunStatus
from tests.contract.test_al121_scanner_gaps import TOKEN_LINE, _gl, _write
from tests.gitleaks_support import stats_stderr

pytestmark = pytest.mark.safety

_LEAK = {"RuleID": "github-pat", "File": "/input/app/a.py", "StartLine": 1}


@pytest.mark.parametrize("extra", [1, "x", None, [], True])
def test_non_object_elements_are_parse_error(tmp_path: Path, extra: object) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    for payload in ([extra], [_LEAK, extra]):
        r = _gl(root, json.dumps(payload), stats_stderr(len(TOKEN_LINE)))
        assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "parse_error")
        assert not r.is_usable()


def test_object_elements_are_unchanged(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    r = _gl(root, json.dumps([_LEAK]), stats_stderr(len(TOKEN_LINE)))
    assert (r.status, r.error_code) == (ScannerRunStatus.SUCCESS, None)
    assert [o.relative_path for o in r.observations] == ["app/a.py"]


@pytest.mark.parametrize(
    "number",
    [
        "9" * 20,  # int64 に収まらない
        "9" * 5000,  # 以前は int() の ValueError がアダプターの外に出た
        "١٢",  # ASCII でない数字（int() は受け付ける）
    ],
)
def test_scan_stats_with_out_of_range_numbers_are_not_records(tmp_path: Path, number: str) -> None:
    stderr = f"3:33AM INF scanned ~{number} bytes (1) in 1ms\n"
    assert scanned_bytes(stderr) is None
    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE})
    r = _gl(root, "[]", stderr)
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "no_scan_stats")


def test_largest_recorded_number_is_still_read() -> None:
    assert scanned_bytes(stats_stderr(9_223_372_036_854_775_807)) == 9_223_372_036_854_775_807


def test_findings_of_an_incomplete_read_stay_discarded_and_error(tmp_path: Path) -> None:
    """記録が下限に届かない実行は error のまま（指摘を取り込まない。既知の制限）。"""

    root = _write(tmp_path / "snap", {"app/a.py": TOKEN_LINE, "app/b.py": b"x = 1\n"})
    r = _gl(root, json.dumps([_LEAK]), stats_stderr(len(TOKEN_LINE)))
    assert (r.status, r.error_code, r.observations) == (
        ScannerRunStatus.ERROR,
        "incomplete_read",
        (),
    )
