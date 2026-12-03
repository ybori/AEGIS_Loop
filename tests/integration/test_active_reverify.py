"""能動検査での修正の再検証の実測（AL-037 / ADR-020）。

合成アプリの「脆弱版」を修正前、「修正後の双子」（同じ path で安全版を返す）を修正後に見立て、
同じプローブを両方に再生する。修正前に悪用が成立し、修正後は成立せず、新たな悪用も無く、
両側とも全ての送信が対象に届いたときだけ PASS になることを確かめる
（AL-056: 届かない対象は UNKNOWN）。
"""

from __future__ import annotations

import socket
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab  # noqa: E402
from vulnlab.inprocess_lab import InProcessTestLab  # noqa: E402

from aegis_adapters.active_lab import LabBoundaryNotVerifiedError  # noqa: E402
from aegis_adapters.active_reverify import probe_manifest_digest, reverify_active_fix  # noqa: E402
from aegis_adapters.active_tester import (  # noqa: E402
    ActiveFinding,
    ActiveRunResult,
    ProbeSend,
    ProbeSpec,
    run_active_tester,
)
from aegis_core.safety import (  # noqa: E402
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    SafetyContext,
)
from aegis_core.states import VerificationResult  # noqa: E402
from aegis_core.verification import VerificationReason  # noqa: E402

pytestmark = pytest.mark.safety

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


def _ctx(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    """登録・所有確認済み、能動検査を許すポリシーが有効な文脈（AL-122: 再検証も同じ壁を通す）。"""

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


# AL-122: 再検証は連続検査と同じ壁（登録・所有・ポリシー・無人実行の設定・リース・停止要求）を通す。
GATE: dict[str, Any] = {
    "make_ctx": _ctx,
    "clock": lambda: NOW,
    "unattended_enabled": True,
    "lease_held": lambda: True,
}

KEY = ("/xss_vuln", "q", "reflected-xss")
XSS = ProbeSpec(*KEY)
SQLI = ProbeSpec("/sqli_vuln", "id", "sql-injection")


@contextmanager
def closed_port_url() -> Iterator[str]:
    """bind だけして listen しないソケット。保持している間、接続は必ず拒否される。"""

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    try:
        yield f"http://127.0.0.1:{s.getsockname()[1]}"
    finally:
        s.close()


def test_fail_when_still_exploitable_after_fix() -> None:
    # 修正後も同じ脆弱な対象なら「まだ悪用可」で FAIL。
    with VulnLab() as app:
        v = reverify_active_fix(
            target_key=("/xss_vuln", "q", "reflected-xss"),
            specs=[XSS],
            baseline_lab=InProcessTestLab(app.base_url),
            candidate_lab=InProcessTestLab(app.base_url),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.REPRO_STILL_FAILS in v.reasons


def test_pass_when_candidate_is_patched_twin() -> None:
    # 修正後を「修正後の双子」（同じ path で安全版）で近似し、同じプローブを同じ path に再生する。
    # AL-056 以前は path の異なる安全版に別のプローブを当て、共通のダイジェストを両側に渡していた
    # （比較が成立しない書き方）。いまは両側で実際に再生したプローブからダイジェストを計算する。
    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_lab=InProcessTestLab(before.base_url),
            candidate_lab=InProcessTestLab(after.base_url),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.PASS
    assert v.reasons == (VerificationReason.OK,)


def test_digest_is_order_independent() -> None:
    a = [ProbeSpec("/a", "q", "reflected-xss"), ProbeSpec("/b", "id", "sql-injection")]
    assert probe_manifest_digest(a) == probe_manifest_digest(a[::-1])
    assert probe_manifest_digest(a) != probe_manifest_digest([a[0]])


# --- AL-056: 到達できない対象を合格にしない -------------------------------------------------


def test_candidate_unreachable_is_not_pass() -> None:
    # 修正前は悪用が成立、修正後は接続拒否。AL-056 以前は「所見なし」= PASS だった。
    with VulnLab() as app, closed_port_url() as closed:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_lab=InProcessTestLab(app.base_url),
            candidate_lab=InProcessTestLab(closed),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons


def test_baseline_unreachable_is_not_pass() -> None:
    with VulnLab(patched=True) as after, closed_port_url() as closed:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_lab=InProcessTestLab(closed),
            candidate_lab=InProcessTestLab(after.base_url),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.BASELINE_UNREACHABLE in v.reasons


def test_both_unreachable_is_not_pass() -> None:
    with closed_port_url() as a, closed_port_url() as b:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_lab=InProcessTestLab(a),
            candidate_lab=InProcessTestLab(b),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert {
        VerificationReason.BASELINE_UNREACHABLE,
        VerificationReason.CANDIDATE_UNREACHABLE,
    } <= set(v.reasons)


class PartialReachLab(InProcessTestLab):
    """実際の検査器を使い、2 本目の送信を「応答なし」に差し替える代役（テスト専用）。"""

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        res = super().run_probes(specs, may_send=may_send)
        sends = tuple(
            ProbeSend(s.spec, reached=False) if i == 1 else s for i, s in enumerate(res.sends)
        )
        return ActiveRunResult(findings=res.findings, sends=sends)


def test_partial_reachability_on_candidate_is_not_pass() -> None:
    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_lab=InProcessTestLab(before.base_url),
            candidate_lab=PartialReachLab(after.base_url),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons


def test_partial_reachability_on_baseline_is_not_pass() -> None:
    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_lab=PartialReachLab(before.base_url),
            candidate_lab=InProcessTestLab(after.base_url),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.BASELINE_UNREACHABLE in v.reasons


def test_different_replayed_probes_are_not_pass() -> None:
    # 修正後の側だけ 1 本少なく再生するラボ。各側で実際に再生したプローブからダイジェストを
    # 計算するので、不一致を検出できる（AL-056 以前は同じ値を両側に渡しており常に一致した）。
    class FirstOnlyLab(InProcessTestLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            return super().run_probes(list(specs)[:1], may_send=may_send)

    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_lab=InProcessTestLab(before.base_url),
            candidate_lab=FirstOnlyLab(after.base_url),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.REPRO_MANIFEST_MISMATCH in v.reasons


def test_side_with_no_probes_sent_is_not_pass() -> None:
    # 修正後に 1 本も送らない（例: 全て未対応のクラスに差し替え）。所見なしでも PASS にしない。
    class SendsNothingLab(InProcessTestLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            return super().run_probes([], may_send=may_send)

    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_lab=InProcessTestLab(before.base_url),
            candidate_lab=SendsNothingLab(after.base_url),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.NO_PROBES_REPLAYED in v.reasons


def test_lab_without_reach_info_is_rejected() -> None:
    # 所見のリストだけを返す（到達の有無が分からない）ラボは再検証に使えない。
    class LegacyLab(InProcessTestLab):
        def run_probes(  # type: ignore[override]
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> list[ActiveFinding]:
            return run_active_tester(self.base_url, specs)

    with VulnLab() as before, VulnLab(patched=True) as after, pytest.raises(TypeError):
        reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_lab=LegacyLab(before.base_url),
            candidate_lab=InProcessTestLab(after.base_url),
            patch_approved=True,
            **GATE,
        )


def test_still_exploitable_with_partial_reach_stays_fail() -> None:
    # 届いた送信で悪用が成立したなら、一部に届かなくても確定的な不合格（FAIL）のまま。
    with VulnLab() as app:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_lab=InProcessTestLab(app.base_url),
            candidate_lab=PartialReachLab(app.base_url),  # 同じ対象。2 本目だけ応答なしに差し替える
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.REPRO_STILL_FAILS in v.reasons
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons


# --- AL-058: 送る直前にそのラボの境界を測る。VERIFIED でなければ送らず、判定も返さない ----------


@pytest.mark.parametrize("status", [s for s in BoundaryStatus if s is not BoundaryStatus.VERIFIED])
def test_baseline_lab_boundary_not_verified_sends_nothing(status: BoundaryStatus) -> None:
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
                **GATE,
            )
    assert b.sent == [] and c.sent == []


def test_candidate_lab_boundary_not_verified_sends_nothing_there() -> None:
    with VulnLab() as before, VulnLab(patched=True) as after:
        b = InProcessTestLab(before.base_url)
        c = InProcessTestLab(after.base_url, lambda: BoundaryStatus.FAILED)
        with pytest.raises(LabBoundaryNotVerifiedError):
            reverify_active_fix(
                target_key=KEY,
                specs=[XSS],
                baseline_lab=b,
                candidate_lab=c,
                patch_approved=True,
                **GATE,
            )
    assert c.sent == [] and c.boundary_calls == 1


def test_boundary_lost_midway_stops_replay_before_next_send() -> None:
    # AL-122: 送信ごとに測り直す（束の最初の送信は束の前の測定）。2 回目の測定で失われたら、
    # 2 本目から先は送らない（AL-058 では束ごとの測定で、1 束 = DEFAULT_SENDS_PER_CHECK 本を
    # 送った）。
    calls = iter([BoundaryStatus.VERIFIED])
    specs = [ProbeSpec(f"/xss_vuln{i}", "q", "reflected-xss") for i in range(25)]
    with VulnLab() as before, VulnLab(patched=True) as after:
        b = InProcessTestLab(before.base_url, lambda: next(calls, BoundaryStatus.FAILED))
        with pytest.raises(LabBoundaryNotVerifiedError):
            reverify_active_fix(
                target_key=KEY,
                specs=specs,
                baseline_lab=b,
                candidate_lab=InProcessTestLab(after.base_url),
                patch_approved=True,
                **GATE,
            )
    assert len(b.sent) == 1 and b.boundary_calls == 2


def test_url_string_is_not_accepted_as_a_lab() -> None:
    with VulnLab() as app, pytest.raises(TypeError):
        reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_lab=app.base_url,  # type: ignore[arg-type]
            candidate_lab=app.base_url,  # type: ignore[arg-type]
            patch_approved=True,
            **GATE,
        )
