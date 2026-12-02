"""AL-079 / AL-076 L1: 固定テストの件数は元と候補で一致しなければならない。

固定テストは元と候補でマニフェストが一致するため、実行件数・スキップ件数が変わるのは
結果の作り込み（ADR-026 の A1: `ran=99` 等の偽の結果行）か環境の差であり、合格にしない。
"""

from __future__ import annotations

import pytest

from aegis_api.test_runner import TestStats, compare_test_runs
from aegis_core.verification import TestOutcome as Outcome

pytestmark = pytest.mark.safety

P = Outcome.PASSED


@pytest.mark.parametrize(
    ("base", "cand"),
    [
        (TestStats(1, 0), TestStats(99, 0)),  # AL-076 f2: 元 1 件・候補 99 件
        (TestStats(4, 0), TestStats(5, 0)),
        (TestStats(4, 2), TestStats(4, 1)),  # スキップが減った
        (TestStats(4, 2), TestStats(5, 3)),
        (TestStats(4, 0), TestStats(3, 0)),
    ],
)
def test_candidate_with_different_counts_fails(base: TestStats, cand: TestStats) -> None:
    assert compare_test_runs(P, P, base, cand) is Outcome.FAILED


@pytest.mark.parametrize("stats", [TestStats(1, 0), TestStats(4, 2), TestStats(0, 0)])
def test_candidate_with_equal_counts_passes(stats: TestStats) -> None:
    assert compare_test_runs(P, P, stats, TestStats(stats.ran, stats.skipped)) is Outcome.PASSED


def test_non_passing_sides_are_unchanged() -> None:
    f = Outcome.FAILED
    assert compare_test_runs(f, P, TestStats(1, 0), TestStats(1, 0)) is P
    assert compare_test_runs(P, f, TestStats(1, 0), TestStats(1, 0)) is f
