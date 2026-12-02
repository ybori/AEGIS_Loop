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


def test_dynamic_container_requires_egress_and_network_probes() -> None:
    from aegis_core.isolation import REQUIRED_PROBES

    req = REQUIRED_PROBES[BoundaryKind.DYNAMIC_CONTAINER]
    assert ProbeName.EGRESS_PINNED_TO_TARGET in req
    assert ProbeName.NO_EXTERNAL_NETWORK in req
    assert ProbeName.NO_HOST_LOOPBACK in req
    assert ProbeName.NO_CLOUD_METADATA in req
    # 入力の読み取り専用は能動検査コンテナでは必須にしない（検査器は書けてよい）。
    assert ProbeName.READONLY_INPUT not in req


def test_dynamic_container_unverified_until_all_probes_pass() -> None:
    from aegis_core.isolation import REQUIRED_PROBES, evaluate_boundary

    req = sorted(REQUIRED_PROBES[BoundaryKind.DYNAMIC_CONTAINER])
    partial = tuple(ProbeResult(n, passed=True) for n in req[:-1])
    assert (
        evaluate_boundary(BoundaryKind.DYNAMIC_CONTAINER, partial).status()
        is BoundaryStatus.UNVERIFIED
    )
    full = tuple(ProbeResult(n, passed=True) for n in req)
    assert (
        evaluate_boundary(BoundaryKind.DYNAMIC_CONTAINER, full).status() is BoundaryStatus.VERIFIED
    )


@pytest.mark.parametrize("kind", [BoundaryKind.DYNAMIC_CONTAINER, BoundaryKind.STATIC_CONTAINER])
def test_container_boundaries_require_loopback_only_netns(kind: BoundaryKind) -> None:
    # AL-058（L-1）: 名前解決の失敗を「到達不可」と数えないよう、netns に lo 以外の
    # インターフェース・経路が無いことを必須にする。結果が無ければ VERIFIED にならない。
    assert ProbeName.NETNS_LOOPBACK_ONLY in REQUIRED_PROBES[kind]
    others = tuple(
        ProbeResult(n, passed=True)
        for n in REQUIRED_PROBES[kind]
        if n is not ProbeName.NETNS_LOOPBACK_ONLY
    )
    assert evaluate_boundary(kind, others).status() is BoundaryStatus.UNVERIFIED
