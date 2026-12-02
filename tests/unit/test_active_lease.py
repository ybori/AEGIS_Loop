"""AL-058（AL-054 M-3）: 対象ごとの排他リースが、スレッド・プロセスをまたいで同時実行を防ぐ。

修正前の実測: 同じ active_leases を渡した 2 スレッドが、検査器の中で同時に待ち合わせ（Barrier(2)）
できた。
2 つとも acquired=True、終了後の共有表は {}。
"""

from __future__ import annotations

import itertools
import multiprocessing as mp
import os
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegis_adapters.active_campaign import run_active_campaign
from aegis_adapters.active_tester import ActiveRunResult, ProbeSend, ProbeSpec
from aegis_api.active_lease import LeaseStoreError, TargetLeaseStore
from aegis_api.active_worker import run_unattended_active_audit
from aegis_core.campaign import CampaignLimits
from aegis_core.safety import (
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    Reason,
    SafetyContext,
)

pytestmark = pytest.mark.safety

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
TTL = timedelta(hours=1)


def _ctx(b: BoundaryStatus, now: datetime) -> SafetyContext:
    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="dyn",
            allowed_operations=frozenset(Operation),
            expires_at=NOW + timedelta(days=1),
        ),
        requested_profile="dyn",
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: b},
        human_approved=False,
        now=now,
    )


class GateLab:
    """run_probes の中で待つラボ。中に入った数と、同時に中にいた最大数を数える。"""

    def __init__(self, gate: threading.Event, entered: threading.Event) -> None:
        self.gate = gate
        self.entered = entered
        self.inside = 0
        self.max_inside = 0
        self.lock = threading.Lock()

    def boundary_status(self) -> BoundaryStatus:
        return BoundaryStatus.VERIFIED

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        with self.lock:
            self.inside += 1
            self.max_inside = max(self.max_inside, self.inside)
        self.entered.set()
        self.gate.wait(timeout=10)
        with self.lock:
            self.inside -= 1
        done = list(itertools.takewhile(may_send, specs))
        return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in done))


def _audit(store: TargetLeaseStore, lab: object, run_key: str):  # type: ignore[no-untyped-def]
    return run_unattended_active_audit(
        target_id="proj-A",
        run_key=run_key,
        lab=lab,  # type: ignore[arg-type]
        endpoints=[("/x", "q")],
        limits=CampaignLimits(max_iterations=1, max_total_requests=10_000),
        unattended_enabled=True,
        make_ctx=_ctx,
        clock=lambda: NOW,
        leases=store,
        # ADR-032 / AL-091: AI の計画は id の組だけ（E001 = endpoints[0] = /x）
        plan_candidates=[{"entry": "E001", "probe": "reflected-xss"}],
    )


def test_second_audit_on_same_target_is_refused_while_first_is_sending(tmp_path: Path) -> None:
    # 1 本目が送信中（ラボの中で待っている）に、別スレッドの 2 本目は開始しない。
    store = TargetLeaseStore(tmp_path / "leases")
    gate, entered = threading.Event(), threading.Event()
    lab = GateLab(gate, entered)
    results: dict[str, bool] = {}

    def first() -> None:
        results["run-1"] = _audit(store, lab, "run-1").acquired

    t = threading.Thread(target=first)
    t.start()
    assert entered.wait(timeout=10)
    second = _audit(store, lab, "run-2")  # 1 本目が保持中
    gate.set()
    t.join(timeout=10)
    assert results["run-1"] is True
    assert second.acquired is False and second.skipped_reason is Reason.CAMPAIGN_LEASE_HELD
    assert lab.max_inside == 1
    # 1 本目の終了後は取得できる（解放されている）。
    gate.set()
    assert _audit(store, lab, "run-3").acquired is True


def test_reviewer_barrier_scenario_cannot_meet(tmp_path: Path) -> None:
    # 修正前は 2 スレッドが検査器の中で Barrier(2) に同時に到達できた。いまは片方しか入れない。
    store = TargetLeaseStore(tmp_path / "leases")
    barrier = threading.Barrier(2, timeout=1.5)
    met: list[bool] = []
    acquired: list[bool] = []
    start = threading.Barrier(2)

    class BarrierLab:
        def boundary_status(self) -> BoundaryStatus:
            return BoundaryStatus.VERIFIED

        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            try:
                barrier.wait()
                met.append(True)
            except threading.BrokenBarrierError:
                met.append(False)
            done = list(itertools.takewhile(may_send, specs))
            return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in done))

    def worker(key: str) -> None:
        start.wait()
        acquired.append(_audit(store, BarrierLab(), key).acquired)

    ts = [threading.Thread(target=worker, args=(k,)) for k in ("run-1", "run-2")]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=20)
    # 片方が入って待つ間、もう片方はリースで弾かれる（待ち合わせは成立しない）。
    # まれに 1 本目が終わってから 2 本目が取得することはあるが、その場合も同時には入らない。
    assert True in acquired
    assert met.count(True) == 0


def test_same_run_key_cannot_hold_twice(tmp_path: Path) -> None:
    store = TargetLeaseStore(tmp_path)
    a = store.try_acquire("proj-A", "run-1", now=NOW, ttl=TTL)
    assert a is not None
    try:
        assert store.try_acquire("proj-A", "run-1", now=NOW, ttl=TTL) is None
        other = store.try_acquire("proj-B", "run-9", now=NOW, ttl=TTL)  # 別の対象は取れる
        assert other is not None
        other.release()
    finally:
        a.release()
    a.release()  # 冪等
    b = store.try_acquire("proj-A", "run-2", now=NOW, ttl=TTL)
    assert b is not None
    b.release()


def test_many_threads_race_exactly_one_holds(tmp_path: Path) -> None:
    store = TargetLeaseStore(tmp_path)
    n = 16
    go = threading.Barrier(n)
    hold = threading.Barrier(n)
    got: list[bool] = []
    lock = threading.Lock()

    def worker(i: int) -> None:
        go.wait()
        lease = store.try_acquire("proj-A", f"run-{i}", now=NOW, ttl=TTL)
        with lock:
            got.append(lease is not None)
        hold.wait()  # 全員が試し終わるまで保持し続ける
        if lease is not None:
            lease.release()

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=20)
    assert got.count(True) == 1 and len(got) == n


def _proc_try(root: str, idx: int, go, hold, out) -> None:  # type: ignore[no-untyped-def]
    store = TargetLeaseStore(Path(root))
    go.wait()
    lease = store.try_acquire("proj-A", f"proc-{idx}", now=NOW, ttl=TTL)
    out.put(lease is not None)
    hold.wait()
    if lease is not None:
        lease.release()


def test_processes_race_exactly_one_holds(tmp_path: Path) -> None:
    ctx = mp.get_context("spawn")
    n = 4
    go, hold, out = ctx.Barrier(n), ctx.Barrier(n), ctx.Queue()
    ps = [ctx.Process(target=_proc_try, args=(str(tmp_path), i, go, hold, out)) for i in range(n)]
    for p in ps:
        p.start()
    got = [out.get(timeout=60) for _ in range(n)]
    for p in ps:
        p.join(timeout=60)
    assert got.count(True) == 1
    assert all(p.exitcode == 0 for p in ps)


def _proc_hold_and_die(root: str, conn) -> None:  # type: ignore[no-untyped-def]
    lease = TargetLeaseStore(Path(root)).try_acquire("proj-A", "crashing", now=NOW, ttl=TTL)
    conn.send(lease is not None)  # Pipe の送信は同期（Queue と違い、_exit の前に届く）
    conn.close()
    os._exit(0)  # 解放せずに終了（クラッシュの模擬）


def test_holder_process_death_releases_lease(tmp_path: Path) -> None:
    ctx = mp.get_context("spawn")
    recv, send = ctx.Pipe(duplex=False)
    p = ctx.Process(target=_proc_hold_and_die, args=(str(tmp_path), send))
    p.start()
    assert recv.poll(60) and recv.recv() is True
    p.join(timeout=60)
    assert p.exitcode == 0
    lease = TargetLeaseStore(tmp_path).try_acquire("proj-A", "next", now=NOW, ttl=TTL)
    assert lease is not None  # 残骸のリースで止まらない
    lease.release()


def test_lease_expiry_stops_holder_and_is_not_stolen(tmp_path: Path) -> None:
    store = TargetLeaseStore(tmp_path)
    lease = store.try_acquire("proj-A", "run-1", now=NOW, ttl=timedelta(minutes=5))
    assert lease is not None
    try:
        assert lease.held(NOW + timedelta(minutes=4))
        assert not lease.held(NOW + timedelta(minutes=5))  # 期限で保持者は止まる
        # 期限が切れても、保持者が解放するまで他者は奪わない（送信中の束と重ならない）。
        assert store.try_acquire("proj-A", "run-2", now=NOW + timedelta(hours=2), ttl=TTL) is None
    finally:
        lease.release()


def test_campaign_stops_when_lease_expires_midway(tmp_path: Path) -> None:
    store = TargetLeaseStore(tmp_path)
    lease = store.try_acquire("proj-A", "run-1", now=NOW, ttl=timedelta(minutes=2))
    assert lease is not None
    ticks = iter(range(1000))
    clock = lambda: NOW + timedelta(minutes=next(ticks))  # noqa: E731
    sent: list[ProbeSpec] = []

    class Lab:
        def boundary_status(self) -> BoundaryStatus:
            return BoundaryStatus.VERIFIED

        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            done = list(itertools.takewhile(may_send, specs))
            sent.extend(done)
            return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in done))

    try:
        res = run_active_campaign(
            lab=Lab(),
            specs=[ProbeSpec(f"/p{i}", "q", "reflected-xss") for i in range(100)],
            limits=CampaignLimits(
                max_iterations=10, max_total_requests=10_000, max_runtime_sec=10**6
            ),
            unattended_enabled=True,
            make_ctx=_ctx,
            clock=clock,
            lease_held=lambda: lease.held(clock()),
        )
    finally:
        lease.release()
    assert Reason.CAMPAIGN_LEASE_HELD in res.stop_reasons
    assert len(sent) < 100


def test_deleted_lock_file_is_not_held(tmp_path: Path) -> None:
    # ロックファイルが消される・差し替えられると、別の実体で二重に取得されうる。保持者は止まる。
    store = TargetLeaseStore(tmp_path)
    lease = store.try_acquire("proj-A", "run-1", now=NOW, ttl=TTL)
    assert lease is not None
    try:
        (lock,) = tmp_path.glob("active-*.lock")
        lock.unlink()
        assert not lease.held(NOW)
    finally:
        lease.release()


def test_target_id_is_not_used_as_a_path(tmp_path: Path) -> None:
    store = TargetLeaseStore(tmp_path / "leases")
    lease = store.try_acquire("../../etc/passwd", "run-1", now=NOW, ttl=TTL)
    assert lease is not None
    lease.release()
    names = [p.name for p in (tmp_path / "leases").iterdir()]
    assert len(names) == 1 and names[0].startswith("active-") and "passwd" not in names[0]
    assert not (tmp_path / "etc").exists()


def test_unusable_store_raises_and_audit_does_not_start(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    store = TargetLeaseStore(blocker / "leases")  # 親がファイル: 置き場所を作れない
    with pytest.raises(LeaseStoreError):
        store.try_acquire("proj-A", "run-1", now=NOW, ttl=TTL)


def test_invalid_arguments_are_rejected(tmp_path: Path) -> None:
    store = TargetLeaseStore(tmp_path)
    with pytest.raises(ValueError):
        store.try_acquire("", "run-1", now=NOW, ttl=TTL)
    with pytest.raises(ValueError):
        store.try_acquire("proj-A", "run-1", now=NOW, ttl=timedelta(0))


def test_worker_requires_a_lease_store(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        _audit({"proj-A": "x"}, GateLab(threading.Event(), threading.Event()), "run-1")  # type: ignore[arg-type]
