"""AL-117 / T17・T24（NFR03・NFR04・NFR12）: run の寿命。

- T24: 再起動時に終端化するのは、生存の印（run_leases）が切れた実行中の run だけ。生きている
  ワーカーの run と queued の run は倒さない（G2-F5）。持ち主のいない作業ディレクトリと、それを
  マウントしているコンテナを消し、監査に残す（G2-F4・AL-066 の再起動時の清掃）。
- T17: 実行時間の上限（ポリシーの max_runtime_sec）・ポリシーの失効や取消・取消を検査器の前ごとに
  確かめ、次の検査器を動かさずに止める。completed にしない（G2-F6・G2-F7）。
- 遷移は比較交換（G2-F8）。遷移の時刻は遷移ごとに時計から取る（G2-F9）。

合成リポジトリ・決定的な検査器・docker の代役だけを使う（実 Docker の確認は
test_run_lifecycle_docker.py）。
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters import containers
from aegis_adapters.base import ScanRequest
from aegis_api import boundaries, cli, lifecycle, runs, scan_worker
from aegis_api.db.models import AuditEvent, Finding, Policy, Run, RunLease, ScannerRun
from aegis_api.main import create_app
from aegis_api.runs import LEASE_TTL, RunConflict, cancel, reap_orphans, transition
from aegis_api.scan_worker import claim_run, execute_run, process_queued
from aegis_core.safety import BoundaryStatus
from aegis_core.scanning import ScannerResult
from aegis_core.states import RunStatus
from tests.api_support import FakeClock
from tests.integration.test_scan_worker import ContentScanner, Ctx, _audits, _setup
from tests.lifecycle_support import KillableDocker

pytestmark = pytest.mark.safety


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _set_running(c: Ctx, run_id: uuid.UUID, *, lease: datetime | None, worker: str) -> None:
    """ワーカーが取り出して実行中のまま（印の時刻 lease）を作る。lease=None なら印なし。"""

    with c.db() as db:
        run = db.get(Run, run_id)
        assert run is not None
        run.status = RunStatus.RUNNING.value
        run.started_at = c.h.clock.now - timedelta(minutes=30)
        if lease is not None:
            db.add(RunLease(run_id=run_id, worker_id=worker, heartbeat_at=lease))
        db.commit()


def _execute(c: Ctx, run_id: uuid.UUID, scanners: list[object], **kw: object) -> Run:
    with c.db() as db:
        run = execute_run(
            db,
            run_id=run_id,
            scanners=scanners,  # type: ignore[arg-type]
            work_dir=c.h.settings.work_dir,
            static_boundary=BoundaryStatus.VERIFIED,
            allowed_roots=c.h.settings.allowed_roots,
            actor="worker",
            now=c.h.clock.now,
            clock=kw.pop("clock", c.h.clock),  # type: ignore[arg-type]
            **kw,  # type: ignore[arg-type]
        )
        db.expunge(run)
        return run


def _set_policy(c: Ctx, **values: object) -> None:
    with c.db() as db:
        pol = db.scalars(select(Policy)).one()
        for k, v in values.items():
            setattr(pol, k, v)
        db.commit()


def _stop_reasons(c: Ctx) -> list[str]:
    rows = _audits(c, "run.stop")
    assert len(rows) == 1, rows
    reasons = json.loads(rows[0].metadata_redacted)["reasons"]
    assert isinstance(reasons, list)
    return reasons


# --- T24: 印の切れた run だけを倒す（G2-F5） ----------------------------------------------


def test_t24_worker_start_reaps_only_expired_leases(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ワーカーの再起動: 印の切れた run は failed、生きている別ワーカーの run は running のまま、
    queued の run は倒さずに実行する。"""

    scanner = ContentScanner()
    monkeypatch.setattr(boundaries, "measure_static_boundary", lambda _s: BoundaryStatus.VERIFIED)
    monkeypatch.setattr(scan_worker, "scanners_for_profile", lambda _p, **_k: [scanner])
    monkeypatch.setattr(cli, "utc_now", ctx.h.clock)
    cfg = ctx.h.settings.data_dir / "config.toml"
    roots = ", ".join(f'"{r}"' for r in ctx.h.settings.allowed_roots)
    cfg.write_text(f"allowed_roots = [{roots}]\n", encoding="utf-8")
    orphan = ctx.start("lease-orphan-1")
    live = ctx.start("lease-live-001")
    queued = ctx.start("lease-queued-1")
    now = ctx.h.clock.now
    _set_running(ctx, orphan, lease=now - LEASE_TTL - timedelta(seconds=1), worker="w-dead-worker")
    _set_running(ctx, live, lease=now, worker="w-live-worker")
    assert cli.main(["--data-dir", str(ctx.h.settings.data_dir), "worker", "--once"]) == 0
    assert ctx.get(orphan).status == RunStatus.FAILED.value
    assert ctx.get(orphan).error_code == "orphaned_on_restart"
    assert ctx.get(live).status == RunStatus.RUNNING.value
    assert ctx.get(queued).status == RunStatus.COMPLETED.value  # 倒さずに実行した
    reaps = _audits(ctx, "run.reap")
    assert [r.entity_id for r in reaps] == [str(orphan)]
    assert json.loads(reaps[0].metadata_redacted)["lease"] == "expired"


def test_t24_serve_restart_during_live_scan_keeps_the_run(ctx: Ctx) -> None:
    """検査の途中で serve を再起動しても、生きているワーカーの run は倒されず完了する。

    以前は serve の起動で実行中の run を failed にし、ワーカーの結果は捨てられた。
    """

    apps: list[object] = []

    def restart_serve() -> None:
        app = create_app(
            ctx.h.settings,
            clock=FakeClock(ctx.h.clock.now + timedelta(seconds=5)),
            static_boundary=BoundaryStatus.VERIFIED,
        )
        apps.append(app)
        app.state.engine.dispose()

    run_id = ctx.start()
    run = _execute(ctx, run_id, [ContentScanner(on_scan=restart_serve), ContentScanner("b")])
    assert apps, "serve を再起動した"
    assert run.status == RunStatus.COMPLETED.value
    assert _audits(ctx, "run.reap") == []


def test_t24_crashed_worker_run_is_reaped_after_lease_expiry(ctx: Ctx) -> None:
    run_id = ctx.start()
    t0 = ctx.h.clock.now
    with ctx.db() as db:
        assert claim_run(db, run_id, actor="w", now=t0, worker_id="w-crashed-worker") is not None
    # ワーカーはここで落ちた（印は更新されない）
    with ctx.db() as db:
        assert reap_orphans(db, actor="system", now=t0 + LEASE_TTL / 2) == []
        db.commit()
    assert ctx.get(run_id).status == RunStatus.POLICY_CHECK.value
    with ctx.db() as db:
        later = t0 + LEASE_TTL + timedelta(seconds=1)
        assert reap_orphans(db, actor="system", now=later) == [run_id]
        db.commit()
    run = ctx.get(run_id)
    assert run.status == RunStatus.FAILED.value and run.error_code == "orphaned_on_restart"
    assert run.ended_at is not None and run.started_at is not None
    assert run.ended_at >= run.started_at


def test_t24_future_lease_is_treated_as_expired(ctx: Ctx) -> None:
    """印の時刻が now + LEASE_TTL より未来なら期限切れとみなして倒す（AL-101 再レビュー R2-N2）。

    以前は 1 年後の印の run が、その時刻まで実行中のまま残った（時計が後ろへ跳んだ直後に
    ワーカーが落ちた場合など）。許容幅の中の未来の印（時計の小さなずれ）は倒さない。
    """

    now = ctx.h.clock.now
    far = ctx.start("lease-future-01")
    near = ctx.start("lease-future-02")
    _set_running(ctx, far, lease=now + timedelta(days=365), worker="w-future-worker")
    _set_running(ctx, near, lease=now + LEASE_TTL / 2, worker="w-skewed-worker")
    with ctx.db() as db:
        assert reap_orphans(db, actor="system", now=now) == [far]
        db.commit()
    assert ctx.get(far).status == RunStatus.FAILED.value
    assert ctx.get(far).error_code == "orphaned_on_restart"
    assert ctx.get(near).status == RunStatus.RUNNING.value
    reaps = _audits(ctx, "run.reap")
    assert [r.entity_id for r in reaps] == [str(far)]
    assert json.loads(reaps[0].metadata_redacted)["lease"] == "future"


def test_heartbeat_keeps_lease_fresh_while_scanning(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch
) -> None:
    """長い検査器の実行中も監視スレッドが印を更新し、孤児清掃に倒されない。"""

    monkeypatch.setattr(runs, "HEARTBEAT_INTERVAL", 0.05)
    reaped: list[list[uuid.UUID]] = []

    def slow() -> None:
        ctx.h.clock.advance(seconds=LEASE_TTL.total_seconds() * 2)
        time.sleep(0.5)  # この間に監視スレッドが新しい時刻で印を更新する
        with ctx.db() as db:
            reaped.append(reap_orphans(db, actor="system", now=ctx.h.clock.now))
            db.commit()

    run_id = ctx.start()
    _set_policy(ctx, expires_at=ctx.h.clock.now + timedelta(days=1), max_runtime_sec=86400)
    run = _execute(ctx, run_id, [ContentScanner(on_scan=slow)])
    assert reaped == [[]]
    assert run.status == RunStatus.COMPLETED.value


# --- T24: 残った作業ディレクトリとコンテナ（G2-F4・AL-066 NFR03） --------------------------


def _stale_workspace(work_dir: Path, kind: str = "scan") -> tuple[Path, uuid.UUID]:
    ident = uuid.uuid4()
    ws = work_dir / f"{kind}-{ident}-{uuid.uuid4().hex[:12]}"
    (ws / "snapshot").mkdir(parents=True)
    (ws / "snapshot" / "app.py").write_text("SECRET_SOURCE_COPY = 1\n")
    return ws, ident


def test_t24_startup_removes_stale_workspace_and_only_its_containers(ctx: Ctx) -> None:
    work = ctx.h.settings.work_dir
    fake = KillableDocker(work.parent)
    stale, stale_id = _stale_workspace(work)
    stale_verify, verify_id = _stale_workspace(work, "verify")
    stray = work / "unrelated-dir"
    stray.mkdir()
    live_id = uuid.uuid4()
    stale_c = containers.container_name("semgrep")
    verify_c = containers.container_name("test")
    live_c = containers.container_name("trivy")
    other_c = containers.container_name("probe")
    with lifecycle.workspace(work, "scan", live_id) as live:
        (live / "snapshot").mkdir(parents=True)
        fake.set_containers(
            {
                stale_c: [stale / "snapshot"],
                verify_c: [stale_verify / "base"],
                live_c: [live / "snapshot"],
                other_c: [Path("/elsewhere/data")],
            }
        )
        with ctx.db() as db:
            report = lifecycle.startup_cleanup(
                db,
                work_dir=work,
                actor="worker",
                now=ctx.h.clock.now,
                container_runtime=fake.binary,
            )
            db.commit()
        # 生きている run の作業ディレクトリとそのコンテナには触れない
        assert live.is_dir()
        assert sorted(fake.stops()) == sorted([stale_c, verify_c])
        assert fake.cleanup_calls(stale_c) == [
            ["kill", stale_c],
            ["rm", "-f", stale_c],
            ["container", "inspect", "--format", "{{.State.Status}}", stale_c],
        ]
    assert not stale.exists() and not stale_verify.exists()
    assert not (work / (stale.name + lifecycle.LOCK_SUFFIX)).exists()
    assert stray.is_dir()  # 名前の形が違うものは消さない
    assert sorted(report.containers_removed) == sorted([stale_c, verify_c])
    assert report.docker_error is None
    cleaned = {
        (a.entity_type, a.entity_id, a.outcome) for a in _audits(ctx, "runtime.workspace_cleanup")
    }
    assert cleaned == {("run", str(stale_id), "success"), ("repair", str(verify_id), "success")}
    stopped = _audits(ctx, "runtime.container_cleanup")
    assert {(a.entity_type, a.entity_id, a.outcome) for a in stopped} == {
        ("run", str(stale_id), "success"),
        ("repair", str(verify_id), "success"),
    }
    assert json.loads(stopped[0].metadata_redacted)["problem"] is None


def test_t24_startup_cleanup_without_docker_still_removes_workspace(ctx: Ctx) -> None:
    work = ctx.h.settings.work_dir
    stale, stale_id = _stale_workspace(work)
    with ctx.db() as db:
        report = lifecycle.startup_cleanup(
            db,
            work_dir=work,
            actor="system",
            now=ctx.h.clock.now,
            container_runtime=str(work.parent / "no-such-docker"),
        )
        db.commit()
    assert report.docker_error == "docker_unavailable"
    assert not stale.exists()
    errors = _audits(ctx, "runtime.container_cleanup")
    assert [(a.outcome, json.loads(a.metadata_redacted)["reason"]) for a in errors] == [
        ("error", "docker_unavailable")
    ]
    assert [a.entity_id for a in _audits(ctx, "runtime.workspace_cleanup")] == [str(stale_id)]


def test_t24_serve_start_cleans_stale_workspace(ctx: Ctx) -> None:
    work = ctx.h.settings.work_dir
    fake = KillableDocker(work.parent)
    stale, _ = _stale_workspace(work)
    name = containers.container_name("semgrep")
    fake.set_containers({name: [stale / "snapshot"]})
    app = create_app(
        ctx.h.settings,
        clock=ctx.h.clock,
        static_boundary=BoundaryStatus.VERIFIED,
        container_runtime=fake.binary,
    )
    app.state.engine.dispose()
    assert not stale.exists()
    assert fake.stops() == [name]
    assert len(_audits(ctx, "runtime.workspace_cleanup")) == 1


def test_t24_quiet_start_writes_no_audit(ctx: Ctx) -> None:
    """清掃するものが無ければ監査に何も書かない（docker も呼ばない）。"""

    work = ctx.h.settings.work_dir
    fake = KillableDocker(work.parent)
    with ctx.db() as db:
        lifecycle.startup_cleanup(
            db, work_dir=work, actor="system", now=ctx.h.clock.now, container_runtime=fake.binary
        )
        db.commit()
    assert fake.calls() == []
    assert _audits(ctx, "runtime.workspace_cleanup") == []
    assert _audits(ctx, "runtime.container_cleanup") == []


def test_worker_workspace_is_locked_while_running(ctx: Ctx) -> None:
    """検査中の作業ディレクトリは占有されていて、別プロセスの起動時の清掃は消さない。"""

    seen: list[bool] = []

    def cleanup_now() -> None:
        with ctx.db() as db:
            rep = lifecycle.startup_cleanup(
                db,
                work_dir=ctx.h.settings.work_dir,
                actor="system",
                now=ctx.h.clock.now,
                container_runtime="/nonexistent/docker",
            )
            db.commit()
        seen.append(rep.workspaces_removed == [])

    run_id = ctx.start()
    run = _execute(ctx, run_id, [ContentScanner(on_scan=cleanup_now)])
    assert seen == [True]
    assert run.status == RunStatus.COMPLETED.value
    assert not any(ctx.h.settings.work_dir.glob("scan-*"))


# --- T17: 実行時間の上限・失効・取消で止める（G2-F6・G2-F7） ---------------------------------


def test_t17_max_runtime_stops_before_next_scanner(ctx: Ctx) -> None:
    _set_policy(ctx, max_runtime_sec=60)
    second = ContentScanner("second")
    run_id = ctx.start()
    run = _execute(
        ctx, run_id, [ContentScanner(on_scan=lambda: ctx.h.clock.advance(seconds=61)), second]
    )
    assert second.seen == []
    assert run.status == RunStatus.FAILED.value and run.error_code == "max_runtime_exceeded"
    assert "timeout" in _stop_reasons(ctx)
    with ctx.db() as db:
        assert db.scalars(select(ScannerRun)).all() == []
        assert db.scalars(select(Finding)).all() == []
    assert not any(ctx.h.settings.work_dir.glob("scan-*"))


def test_t17_timeout_in_last_scanner_is_not_completed(ctx: Ctx) -> None:
    _set_policy(ctx, max_runtime_sec=60)
    run_id = ctx.start()
    run = _execute(ctx, run_id, [ContentScanner(on_scan=lambda: ctx.h.clock.advance(seconds=61))])
    assert run.status == RunStatus.FAILED.value and run.error_code == "max_runtime_exceeded"


def test_t17_policy_expiry_mid_run_stops(ctx: Ctx) -> None:
    _set_policy(ctx, max_runtime_sec=86400)  # 時間の上限ではなく失効で止まることを確かめる
    second = ContentScanner("second")
    run_id = ctx.start()
    run = _execute(
        ctx, run_id, [ContentScanner(on_scan=lambda: ctx.h.clock.advance(hours=2)), second]
    )
    assert second.seen == []
    assert run.status == RunStatus.FAILED.value and run.error_code == "stopped_by_policy"
    reasons = _stop_reasons(ctx)
    assert "policy_expired" in reasons
    assert _audits(ctx, "run.stop")[0].outcome == "denied"


def test_t17_policy_revoked_mid_run_stops(ctx: Ctx) -> None:
    second = ContentScanner("second")

    def revoke() -> None:
        _set_policy(ctx, revoked_at=ctx.h.clock.now)

    run_id = ctx.start()
    run = _execute(ctx, run_id, [ContentScanner(on_scan=revoke), second])
    assert second.seen == []
    assert run.status == RunStatus.FAILED.value and run.error_code == "stopped_by_policy"
    assert "policy_revoked" in _stop_reasons(ctx)


def test_t17_cancel_between_scanners_stops(ctx: Ctx) -> None:
    run_id = ctx.start()
    second = ContentScanner("second")

    def cancel_now() -> None:
        with ctx.db() as other:
            run = other.get(Run, run_id)
            assert run is not None
            cancel(other, run, actor="user", now=ctx.h.clock.now, reason="user")
            other.commit()

    run = _execute(ctx, run_id, [ContentScanner(on_scan=cancel_now), second])
    assert second.seen == []  # 以前は残りの検査器も全部動かしていた
    assert run.status == RunStatus.CANCELED.value
    assert _stop_reasons(ctx) == ["cancel_requested"]


class _ContainerScanner:
    """固定の上限 300 秒のコンテナ（docker の代役で眠る）を 1 つ動かす検査器。"""

    name = "sleeper"

    def __init__(self, fake: KillableDocker) -> None:
        self.fake = fake
        self.names: list[str] = []

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "sleeper-1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        name = containers.container_name("sleeper")
        self.names.append(name)
        containers.run_container(
            [self.fake.binary, "run", "--rm", "--name", name, "img"], name, timeout=300
        )
        raise RuntimeError("container was stopped")


def test_t17_remaining_time_caps_scanner_container(ctx: Ctx, tmp_path: Path) -> None:
    """コンテナの時間切れは run の残り時間（2 秒）まで縮み、その後は時間切れとして止める。"""

    _set_policy(ctx, max_runtime_sec=2)
    fake = KillableDocker(tmp_path)
    scanner = _ContainerScanner(fake)
    second = ContentScanner("second")
    base, t0 = ctx.h.clock.now, time.monotonic()

    def real_time() -> datetime:
        return base + timedelta(seconds=time.monotonic() - t0)

    run_id = ctx.start()
    run = _execute(ctx, run_id, [scanner, second], clock=real_time)
    assert time.monotonic() - t0 < 20  # 固定の上限（300 秒）までは待たない
    assert fake.stops() == scanner.names  # 時間切れのコンテナは止めて消す
    assert second.seen == []
    assert run.status == RunStatus.FAILED.value and run.error_code == "max_runtime_exceeded"


def test_t17_cancel_kills_running_container(
    ctx: Ctx, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """取消は動いている検査器のコンテナを止める（監視スレッドが見つけて kill）。"""

    monkeypatch.setattr(runs, "HEARTBEAT_INTERVAL", 0.1)
    fake = KillableDocker(tmp_path)
    scanner = _ContainerScanner(fake)
    second = ContentScanner("second")
    run_id = ctx.start()

    def cancel_later() -> None:
        time.sleep(0.5)
        with ctx.db() as other:
            run = other.get(Run, run_id)
            assert run is not None
            cancel(other, run, actor="user", now=ctx.h.clock.now, reason="user")
            other.commit()

    t = threading.Thread(target=cancel_later)
    t0 = time.monotonic()
    t.start()
    run = _execute(ctx, run_id, [scanner, second])
    t.join()
    assert time.monotonic() - t0 < 20  # 眠るコンテナ（30 秒）の終わりを待たない
    assert fake.stops()[:1] == scanner.names
    assert second.seen == []
    assert run.status == RunStatus.CANCELED.value and run.error_code == "user"


# --- 比較交換と時刻（G2-F8・G2-F9） ------------------------------------------------------


def test_transition_is_compare_and_swap(ctx: Ctx) -> None:
    run_id = ctx.start()
    with ctx.db() as stale_db, ctx.db() as worker_db:
        stale = stale_db.get(Run, run_id)
        assert stale is not None and stale.status == "queued"
        assert claim_run(worker_db, run_id, actor="w", now=ctx.h.clock.now) is not None
        # 古い読み取りのままの遷移は失敗する（以前は黙って上書きし、監査の from も誤っていた）
        with pytest.raises(RunConflict):
            transition(stale_db, stale, RunStatus.CANCELED, actor="user", now=ctx.h.clock.now)
        assert stale.status == "queued"  # 失敗した遷移は手元の状態も変えない
        # 取消は最新の状態を読み直して取り消す。監査の from は実際の遷移元
        cancel(stale_db, stale, actor="user", now=ctx.h.clock.now, reason="user")
        stale_db.commit()
    assert ctx.get(run_id).status == RunStatus.CANCELED.value
    last = json.loads(_audits(ctx, "run.transition")[-1].metadata_redacted)
    assert (last["from"], last["to"]) == ("policy_check", "canceled")


def test_cancel_lost_race_to_terminal_is_409(ctx: Ctx, monkeypatch: pytest.MonkeyPatch) -> None:
    """API が読み込んだ後にワーカーが run を終えたら、取消は 409（以前は 500）。"""

    from aegis_api.routes import runs as runs_route

    run_id = ctx.start()
    real_cancel = runs_route.cancel

    def finish_first(db: object, run: Run, **kw: object) -> None:
        with ctx.db() as other:
            r = other.get(Run, run_id)
            assert r is not None
            r.status = RunStatus.COMPLETED.value
            r.started_at = r.ended_at = ctx.h.clock.now
            other.commit()
        real_cancel(db, run, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(runs_route, "cancel", finish_first)
    r = ctx.h.client.post(
        f"/api/v1/runs/{run_id}/cancel",
        json={"reason": "user"},
        headers=ctx.h.write_headers(ctx.csrf),
    )
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "run_terminal"
    assert ctx.get(run_id).status == RunStatus.COMPLETED.value


def test_worker_transitions_take_time_from_clock(ctx: Ctx) -> None:
    """遷移ごとに時計を読む（以前は 1 回だけで ended_at == started_at だった）。"""

    base = ctx.h.clock.now
    ticks = iter(range(1, 10_000))

    def ticking() -> datetime:
        return base + timedelta(seconds=next(ticks))

    run_id = ctx.start()
    with ctx.db() as db:
        done = process_queued(
            db,
            scanner_factory=lambda _p: [ContentScanner()],
            work_dir=ctx.h.settings.work_dir,
            static_boundary=BoundaryStatus.VERIFIED,
            allowed_roots=ctx.h.settings.allowed_roots,
            actor="worker",
            clock=ticking,
        )
    assert [d.status for d in done] == ["completed"]
    run = ctx.get(run_id)
    assert run.started_at is not None and run.ended_at is not None
    assert run.ended_at > run.started_at
    times = [a.timestamp for a in _audits(ctx, "run.transition")]
    assert times == sorted(times) and len(set(times)) == len(times)


def test_claim_records_worker_lease(ctx: Ctx) -> None:
    run_id = ctx.start()
    with ctx.db() as db:
        assert claim_run(db, run_id, actor="w", now=ctx.h.clock.now, worker_id="w-test-worker")
    with ctx.db() as db:
        lease = db.get(RunLease, run_id)
        assert lease is not None
        assert lease.worker_id == "w-test-worker" and lease.heartbeat_at == ctx.h.clock.now


def test_reap_audit_has_no_queued_runs(ctx: Ctx) -> None:
    """queued の run は何度起動しても倒されない（以前は serve の起動ごとに failed にした）。"""

    run_id = ctx.start()
    for _ in range(2):
        app = create_app(ctx.h.settings, clock=ctx.h.clock, static_boundary=BoundaryStatus.VERIFIED)
        app.state.engine.dispose()
    assert ctx.get(run_id).status == RunStatus.QUEUED.value
    with ctx.db() as db:
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "run.reap")).all() == []


def test_lock_file_is_not_a_symlink_target(ctx: Ctx, tmp_path: Path) -> None:
    """清掃はロックファイルのシンボリックリンクを辿らない（作業ディレクトリの外を開かない）。"""

    work = ctx.h.settings.work_dir
    stale, _ = _stale_workspace(work)
    target = tmp_path / "outside.txt"
    target.write_text("keep")
    os.symlink(target, work / (stale.name + lifecycle.LOCK_SUFFIX))
    with ctx.db() as db:
        lifecycle.startup_cleanup(
            db,
            work_dir=work,
            actor="system",
            now=ctx.h.clock.now,
            container_runtime="/nonexistent/docker",
        )
        db.commit()
    assert target.read_text() == "keep"
    assert stale.is_dir()  # ロックを確かめられないものは消さない（fail-closed）
