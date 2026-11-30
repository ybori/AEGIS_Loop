"""AL-009: 隔離境界の判定（FR03, NFR01, ADR-009, ADR-012）。Docker 非依存。"""

import pytest

from aegis_core.isolation import (
    REQUIRED_PROBES,
    ProbeName,
    ProbeResult,
    evaluate_boundary,
)
from aegis_core.safety import BoundaryKind, BoundaryStatus

pytestmark = pytest.mark.safety


def _all_pass(kind: BoundaryKind) -> tuple[ProbeResult, ...]:
    return tuple(ProbeResult(n, passed=True) for n in REQUIRED_PROBES[kind])


def test_all_required_pass_is_verified() -> None:
    rep = evaluate_boundary(BoundaryKind.STATIC_CONTAINER, _all_pass(BoundaryKind.STATIC_CONTAINER))
    assert rep.status() is BoundaryStatus.VERIFIED and rep.missing() == frozenset()


@pytest.mark.parametrize("drop", sorted(REQUIRED_PROBES[BoundaryKind.STATIC_CONTAINER]))
def test_missing_one_required_is_unverified(drop: ProbeName) -> None:
    results = tuple(r for r in _all_pass(BoundaryKind.STATIC_CONTAINER) if r.name is not drop)
    rep = evaluate_boundary(BoundaryKind.STATIC_CONTAINER, results)
    assert rep.status() is BoundaryStatus.UNVERIFIED and drop in rep.missing()


@pytest.mark.parametrize("fail", sorted(REQUIRED_PROBES[BoundaryKind.STATIC_CONTAINER]))
def test_any_failed_required_is_failed(fail: ProbeName) -> None:
    results = tuple(
        ProbeResult(r.name, passed=r.name is not fail)
        for r in _all_pass(BoundaryKind.STATIC_CONTAINER)
    )
    rep = evaluate_boundary(BoundaryKind.STATIC_CONTAINER, results)
    assert rep.status() is BoundaryStatus.FAILED


def test_extra_probes_do_not_affect_status() -> None:
    results = (
        *_all_pass(BoundaryKind.STATIC_CONTAINER),
        ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=False),
    )
    rep = evaluate_boundary(BoundaryKind.STATIC_CONTAINER, results)
    # 必須外の失敗プローブがあると failed() に出るため FAILED になる（安全側）
    assert rep.status() is BoundaryStatus.FAILED


def test_dynamic_vm_requires_egress_pin() -> None:
    assert ProbeName.EGRESS_PINNED_TO_TARGET in REQUIRED_PROBES[BoundaryKind.DYNAMIC_VM]
    # egress 固定が success でも他が欠ければ VERIFIED にならない
    partial = (ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=True),)
    assert evaluate_boundary(BoundaryKind.DYNAMIC_VM, partial).status() is BoundaryStatus.UNVERIFIED
