"""AL-122（AL-101 G7-F2・G3-F8）: 能動検査の再検証の PASS 条件と、送信の壁。

- G7-F2（AL-054 H-1 の残り）: 修正後が全要求に 5xx・404 を返す、対象の入口が消えた、対照には
  答えるが確認の要求には 5xx を返す、のいずれも PASS にしない（UNKNOWN）。修正後の双子は
  PASS のまま。
- G3-F8: 再検証も連続検査と同じ壁（登録・所有確認・ポリシー・無人実行の設定・リース・停止要求・
  時間上限・測った境界）を通す。止まった側があれば何も判定しない（合格にしない）。

修正後の代役は、テストの中で起動するループバック（127.0.0.1）の合成スタブだけ。外部には送らない。
"""

from __future__ import annotations

import http.server
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab, _Handler  # noqa: E402
from vulnlab.inprocess_lab import InProcessTestLab  # noqa: E402

from aegis_adapters.active_lab import LabBoundaryNotVerifiedError  # noqa: E402
from aegis_adapters.active_reverify import (  # noqa: E402
    MAX_REVERIFY_SPECS,
    ReverifyStoppedError,
    control_specs,
    reverify_active_fix,
)
from aegis_adapters.active_tester import (  # noqa: E402
    CONTROL_CLASS,
    ProbeSpec,
    is_control_value,
)
from aegis_api.active_lease import TargetLeaseStore  # noqa: E402
from aegis_api.active_worker import run_active_reverify  # noqa: E402
from aegis_core.safety import (  # noqa: E402
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    Reason,
    SafetyContext,
)
from aegis_core.states import VerificationResult  # noqa: E402
from aegis_core.verification import VerificationReason  # noqa: E402

pytestmark = pytest.mark.safety

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
KEY = ("/xss_vuln", "q", "reflected-xss")
XSS = ProbeSpec(*KEY)
SQLI = ProbeSpec("/sqli_vuln", "id", "sql-injection")


def _ctx(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="dyn",
            allowed_operations=frozenset({Operation.START_DYNAMIC_SCAN}),
            expires_at=NOW + timedelta(hours=1),
        ),
        requested_profile="dyn",
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
        human_approved=False,
        now=now,
    )


GATE: dict[str, Any] = {
    "make_ctx": _ctx,
    "clock": lambda: NOW,
    "unattended_enabled": True,
    "lease_held": lambda: True,
}


# --- 修正後の代役: ループバックの合成スタブ ----------------------------------------------------


class _AllStatus(http.server.BaseHTTPRequestHandler):
    status = 500

    def log_message(self, *a: object) -> None:
        pass

    def do_GET(self) -> None:
        body = b"stub"
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


class _ControlOnly(_Handler):
    """対照の値の形（数字の列）の入力には修正後の双子として答え、それ以外の入力には 500
    （対象のコードを通っていない）。AL-122 再レビュー: 対照の値は実行ごとの乱数なので、
    旧来の固定値 `1` ではなく形で見分ける代役にした（対照の応答は双子と同じになる）。"""

    patched = True

    def _route(self, route: str) -> None:
        values = [v for vs in parse_qs(urlparse(self.path).query).values() for v in vs]
        if not all(is_control_value(v) for v in values):
            self._send(500, "stub")
            return
        super()._route(route)


class _RouteRemoved(_Handler):
    """修正後の双子から、対象の入口（/xss_vuln）だけを消した版（404）。他の入口は動く。"""

    patched = True

    def _route(self, route: str) -> None:
        if route == "/xss_vuln":
            self._send(404, "not found")
            return
        super()._route(route)


@contextmanager
def stub(handler: type[http.server.BaseHTTPRequestHandler]) -> Iterator[str]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def _all(status: int) -> type[http.server.BaseHTTPRequestHandler]:
    return type(f"_All{status}", (_AllStatus,), {"status": status})


def _reverify(candidate_url: str, **kw: Any) -> Any:
    with VulnLab() as before:
        return reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_lab=InProcessTestLab(before.base_url),
            candidate_lab=InProcessTestLab(candidate_url),
            patch_approved=True,
            **{**GATE, **kw},
        )


# --- G7-F2: PASS 条件 ---------------------------------------------------------------------


def test_patched_twin_still_passes() -> None:
    with VulnLab(patched=True) as after:
        v = _reverify(after.base_url)
    assert v.result is VerificationResult.PASS and v.reasons == (VerificationReason.OK,)


@pytest.mark.parametrize("status", [500, 502, 503])
def test_candidate_answering_everything_with_5xx_is_not_pass(status: int) -> None:
    # AL-101 G7-F2 の再現（probe/h1_500.py）: 修正前は 1 件の悪用成立、修正後は全要求に 5xx。
    # 全送信に応答があり所見も無いので、AL-056 までは PASS だった。
    with stub(_all(status)) as url:
        v = _reverify(url)
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_CONTROL_MISMATCH in v.reasons
    assert VerificationReason.CANDIDATE_TARGET_ERROR in v.reasons


def test_candidate_answering_everything_with_404_is_not_pass() -> None:
    with stub(_all(404)) as url:
        v = _reverify(url)
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_CONTROL_MISMATCH in v.reasons
    assert VerificationReason.CANDIDATE_TARGET_ERROR in v.reasons


def test_candidate_with_target_route_removed_is_not_pass() -> None:
    # 他の入口は動くが、対象の入口だけが消えた（404）。
    with stub(_RouteRemoved) as url:
        v = _reverify(url)
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_CONTROL_MISMATCH in v.reasons
    assert VerificationReason.CANDIDATE_TARGET_ERROR in v.reasons


def test_candidate_answering_control_but_5xx_to_probes_is_not_pass() -> None:
    # 対照の要求（固定の値）には正常に答え、確認の要求には 5xx。対照だけでは見抜けない形。
    with stub(_ControlOnly) as url:
        v = _reverify(url)
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_TARGET_ERROR in v.reasons
    assert VerificationReason.CANDIDATE_CONTROL_MISMATCH not in v.reasons


def test_control_requests_are_sent_first_per_entry_and_are_not_findings() -> None:
    # AL-122 再レビュー（N1・N2）: 入口ごとに 2 つの乱数の値（両側で同じ）。旧来は固定値 1 本。
    specs = [XSS, ProbeSpec("/xss_vuln", "q", "sql-injection"), SQLI]
    vals = ("123456789012", "210987654321")
    assert control_specs(specs, vals) == [
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value=vals[0]),
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value=vals[1]),
        ProbeSpec("/sqli_vuln", "id", CONTROL_CLASS, value=vals[0]),
        ProbeSpec("/sqli_vuln", "id", CONTROL_CLASS, value=vals[1]),
    ]
    with VulnLab() as before, VulnLab(patched=True) as after:
        b = InProcessTestLab(before.base_url)
        c = InProcessTestLab(after.base_url)
        v = reverify_active_fix(
            target_key=KEY,
            specs=specs,
            baseline_lab=b,
            candidate_lab=c,
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.PASS
    sent_values = tuple(s.value for s in b.sent[:2])
    assert tuple(sorted(sent_values)) == v.control_values and len(set(sent_values)) == 2
    assert all(is_control_value(x) for x in sent_values)
    for lab in (b, c):
        assert lab.sent == [*control_specs(specs, sent_values), *specs]


def test_control_values_are_random_per_run_and_recorded() -> None:
    # AL-122 再レビュー（N2）: 公開の固定値ではなく、再検証ごとに secrets で作る値。判定に残す。
    seen = []
    for _ in range(2):
        with VulnLab() as before, VulnLab(patched=True) as after:
            b = InProcessTestLab(before.base_url)
            c = InProcessTestLab(after.base_url)
            v = reverify_active_fix(
                target_key=KEY,
                specs=[XSS],
                baseline_lab=b,
                candidate_lab=c,
                patch_approved=True,
                **GATE,
            )
        assert v.result is VerificationResult.PASS
        sent = [s for s in b.sent if s.cls == CONTROL_CLASS]
        assert [s.value for s in sent] == [s.value for s in c.sent if s.cls == CONTROL_CLASS]
        assert tuple(sorted(s.value for s in sent)) == v.control_values
        assert len(v.control_values) == 2 and "1" not in v.control_values
        seen.append(v.control_values)
    assert seen[0] != seen[1]


@pytest.mark.parametrize(
    "extra",
    [
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value="123456789012"),
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS),
        ProbeSpec("/xss_vuln", "q", "reflected-xss", value="123456789012"),
    ],
)
def test_caller_cannot_choose_control_values(extra: ProbeSpec) -> None:
    # 対照の値は再検証が自分で作る。呼び出し側が対照の spec・値を渡せば、何も送らずに拒否する。
    with VulnLab() as before, VulnLab(patched=True) as after:
        b = InProcessTestLab(before.base_url)
        c = InProcessTestLab(after.base_url)
        with pytest.raises(ValueError):
            reverify_active_fix(
                target_key=KEY,
                specs=[XSS, extra],
                baseline_lab=b,
                candidate_lab=c,
                patch_approved=True,
                **GATE,
            )
    assert b.sent == [] and c.sent == [] and b.boundary_calls == 0


# --- G3-F8: 再検証も連続検査と同じ壁を通す ---------------------------------------------------


def _expired(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    ctx = _ctx(boundary, now)
    assert ctx.policy is not None
    return replace(ctx, policy=replace(ctx.policy, expires_at=NOW - timedelta(seconds=1)))


def _unregistered(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    return replace(_ctx(boundary, now), target_registered=False)


def _not_owned(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    return replace(_ctx(boundary, now), owner_attested=False)


def _lying(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    # 渡された境界を無視して VERIFIED と主張する make_ctx。測った値で判定されなければならない。
    return _ctx(BoundaryStatus.VERIFIED, now)


@pytest.mark.parametrize(
    "kw",
    [
        {"make_ctx": _expired},
        {"make_ctx": _unregistered},
        {"make_ctx": _not_owned},
        {"unattended_enabled": False},
        {"lease_held": lambda: False},
        {"cancel": lambda: True},
    ],
    ids=["policy-expired", "unregistered", "not-owned", "unattended-off", "lease-lost", "cancel"],
)
def test_reverify_gate_stops_before_any_send(kw: dict[str, Any]) -> None:
    with VulnLab() as before, VulnLab(patched=True) as after:
        b = InProcessTestLab(before.base_url)
        c = InProcessTestLab(after.base_url)
        with pytest.raises(ReverifyStoppedError) as ei:
            reverify_active_fix(
                target_key=KEY,
                specs=[XSS],
                baseline_lab=b,
                candidate_lab=c,
                patch_approved=True,
                **{**GATE, **kw},
            )
    assert ei.value.side == "baseline"
    assert b.sent == [] and c.sent == []


def test_reverify_stops_when_time_limit_passes() -> None:
    # 時計が時間上限を超えて進む。送信の前に止まり、判定を返さない。
    ticks = iter([NOW, *[NOW + timedelta(seconds=120)] * 50])
    with VulnLab() as before, VulnLab(patched=True) as after:
        b = InProcessTestLab(before.base_url)
        c = InProcessTestLab(after.base_url)
        with pytest.raises(ReverifyStoppedError) as ei:
            reverify_active_fix(
                target_key=KEY,
                specs=[XSS, SQLI],
                baseline_lab=b,
                candidate_lab=c,
                patch_approved=True,
                **{**GATE, "clock": lambda: next(ticks), "max_runtime_sec": 60},
            )
    assert Reason.TIMEOUT in ei.value.reasons
    assert b.sent == [] and c.sent == []


@pytest.mark.parametrize("status", [s for s in BoundaryStatus if s is not BoundaryStatus.VERIFIED])
def test_lying_make_ctx_cannot_override_measured_boundary(status: BoundaryStatus) -> None:
    with VulnLab() as before, VulnLab(patched=True) as after:
        b = InProcessTestLab(before.base_url, lambda: status)
        c = InProcessTestLab(after.base_url)
        with pytest.raises(LabBoundaryNotVerifiedError):
            reverify_active_fix(
                target_key=KEY,
                specs=[XSS],
                baseline_lab=b,
                candidate_lab=c,
                patch_approved=True,
                **{**GATE, "make_ctx": _lying},
            )
    assert b.sent == [] and c.sent == []


def test_too_many_specs_are_refused_before_any_send() -> None:
    n = MAX_REVERIFY_SPECS + 1
    specs = [ProbeSpec(f"/xss_vuln{i}", "q", "reflected-xss") for i in range(n)]
    with VulnLab() as before:
        b = InProcessTestLab(before.base_url)
        with pytest.raises(ValueError):
            reverify_active_fix(
                target_key=KEY,
                specs=specs,
                baseline_lab=b,
                candidate_lab=InProcessTestLab(before.base_url),
                patch_approved=True,
                **GATE,
            )
    assert b.sent == [] and b.boundary_calls == 0


def _worker(leases: TargetLeaseStore, b: InProcessTestLab, c: InProcessTestLab, **kw: Any) -> Any:
    return run_active_reverify(
        target_id="t-1",
        run_key=kw.pop("run_key", "reverify-1"),
        target_key=KEY,
        specs=[XSS, SQLI],
        baseline_lab=b,
        candidate_lab=c,
        patch_approved=True,
        make_ctx=_ctx,
        clock=lambda: NOW,
        unattended_enabled=True,
        leases=leases,
        **kw,
    )


def test_worker_reverify_takes_the_target_lease(tmp_path: Path) -> None:
    leases = TargetLeaseStore(tmp_path)
    with VulnLab() as before, VulnLab(patched=True) as after:
        b = InProcessTestLab(before.base_url)
        c = InProcessTestLab(after.base_url)
        out = _worker(leases, b, c)
    assert out.acquired and out.verdict is not None
    assert out.verdict.result is VerificationResult.PASS
    # 終われば解放される（次の再検証が取れる）
    again = leases.try_acquire("t-1", "next", now=NOW, ttl=timedelta(seconds=60))
    assert again is not None
    again.release()


def test_worker_reverify_does_not_start_while_lease_held_elsewhere(tmp_path: Path) -> None:
    leases = TargetLeaseStore(tmp_path)
    other = leases.try_acquire("t-1", "campaign-x", now=NOW, ttl=timedelta(hours=1))
    assert other is not None
    try:
        with VulnLab() as before, VulnLab(patched=True) as after:
            b = InProcessTestLab(before.base_url)
            c = InProcessTestLab(after.base_url)
            out = _worker(leases, b, c)
    finally:
        other.release()
    assert not out.acquired and out.verdict is None
    assert out.skipped_reason is Reason.CAMPAIGN_LEASE_HELD
    assert b.sent == [] and c.sent == [] and b.boundary_calls == 0


def test_worker_reverify_requires_a_lease_store() -> None:
    with VulnLab() as app:
        lab = InProcessTestLab(app.base_url)
        with pytest.raises(TypeError):
            _worker(object(), lab, lab)  # type: ignore[arg-type]
    assert lab.sent == []
