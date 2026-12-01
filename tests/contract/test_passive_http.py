"""AL-015 / T07: 受動 HTTP 検査の取り込み。境界未確認なら実行せず、許可済み通信のみ。"""

import pytest

from aegis_adapters.passive_http import PassiveHttpAdapter, PassiveHttpResult
from aegis_core.isolation import ProbeName, ProbeResult, evaluate_boundary
from aegis_core.safety import BoundaryKind, BoundaryStatus
from aegis_core.scanning import Category, Observation
from aegis_core.states import Confidence, ScannerRunStatus, Severity

pytestmark = pytest.mark.safety


def _vm_report(status: BoundaryStatus) -> object:
    from aegis_core.isolation import REQUIRED_PROBES

    if status is BoundaryStatus.VERIFIED:
        results = tuple(
            ProbeResult(n, passed=True) for n in REQUIRED_PROBES[BoundaryKind.DYNAMIC_VM]
        )
    elif status is BoundaryStatus.FAILED:
        results = (ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=False),)
    else:
        results = ()
    return evaluate_boundary(BoundaryKind.DYNAMIC_VM, results)


def _obs() -> tuple[Observation, ...]:
    return (
        Observation(
            rule_id="zap.missing-header",
            relative_path="/",
            line=None,
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            category=Category.TRANSPORT,
            safe_summary="security header missing on response",
            evidence_digest="a" * 64,
        ),
    )


@pytest.mark.parametrize("status", [BoundaryStatus.UNVERIFIED, BoundaryStatus.FAILED])
def test_not_run_when_boundary_unverified(status: BoundaryStatus) -> None:
    adapter = PassiveHttpAdapter()
    result = PassiveHttpResult(ScannerRunStatus.SUCCESS, _obs(), "synthetic tests", 10)
    out = adapter.ingest(_vm_report(status), result)  # type: ignore[arg-type]
    assert out.status is ScannerRunStatus.NOT_RUN
    assert out.observations == ()


def test_ingests_when_boundary_verified() -> None:
    adapter = PassiveHttpAdapter()
    result = PassiveHttpResult(ScannerRunStatus.SUCCESS, _obs(), "synthetic tests", 10)
    out = adapter.ingest(_vm_report(BoundaryStatus.VERIFIED), result)  # type: ignore[arg-type]
    assert out.status is ScannerRunStatus.SUCCESS and len(out.observations) == 1


def test_verified_but_no_result_is_error() -> None:
    out = PassiveHttpAdapter().ingest(_vm_report(BoundaryStatus.VERIFIED), None)  # type: ignore[arg-type]
    assert out.status is ScannerRunStatus.ERROR


def test_unsafe_observation_rejected_on_ingest() -> None:
    bad = Observation(
        rule_id="zap.x",
        relative_path="/",
        line=None,
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        category=Category.TRANSPORT,
        safe_summary="leak " + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0KlMnOp",
        evidence_digest="a" * 64,
    )
    from aegis_adapters.base import UnsafeObservation

    res = PassiveHttpResult(ScannerRunStatus.SUCCESS, (bad,), "x", 1)
    with pytest.raises(UnsafeObservation):
        PassiveHttpAdapter().ingest(_vm_report(BoundaryStatus.VERIFIED), res)  # type: ignore[arg-type]
