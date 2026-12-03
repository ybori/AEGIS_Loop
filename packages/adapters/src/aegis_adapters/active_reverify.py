"""能動検査での修正の再検証（AL-037 / ADR-020, ADR-024）。

同じ ProbeSpec 群を、修正前（baseline）と修正後（candidate）の隔離対象に固定検査器で
再生し、確認済み所見の集合を比較する。判定は core.verification.verify_active_fix（純粋）が行う。
プローブのマニフェストは ProbeSpec の正規化ダイジェストで、同一プローブ再生の担保にする。

AL-056: マニフェストのダイジェストは、各側で**実際に再生した**プローブから別々に計算する
（渡した specs から 1 回だけ計算して両側に使うと、比較が常に一致して意味を持たない）。
また、送信ごとの到達の有無を判定に渡し、対象に届かなかった側がある再検証を PASS にしない。

AL-058（AL-054 M-1）: 修正前・修正後の宛先 URL と検査器を受け取らない。境界を測った隔離ラボ
（`ActiveLab`）を各側 1 つずつ受け取る。

AL-122（AL-101 G3-F8・G7-F2）:
- 送信は連続検査と同じ壁を通す。各側を `run_active_campaign`（反復 1 回・送信上限 = 送る数）で
  送るので、登録・所有確認・ポリシー（`make_ctx` の文脈を `campaign_step` で判定）、無人実行の
  設定（`unattended_enabled`）、排他リース（`lease_held`）、停止要求（`cancel`）、時間上限、
  送信上限、送信ごとの境界の測定（測った値だけで判定）が効く。spec の数は MAX_REVERIFY_SPECS まで。
  途中で止まった側があれば判定を返さない（境界なら LabBoundaryNotVerifiedError、それ以外は
  ReverifyStoppedError。どちらも PASS にならない）。製品から呼ぶ入口（リースの取得つき）は
  `aegis_api.active_worker.run_active_reverify`。
- 各側で、入口（path・param）ごとに 1 本の無害な対照の要求（`CONTROL_CLASS`、固定の値）を先に送り、
  状態コードを記録する。対照の応答の種類が修正前と違う（入口が消えた・全要求が 5xx など）、
  対象の入口への確認が 5xx・新たな 404 になった修正後は PASS にしない（`verify_active_fix`）。
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from datetime import datetime

from aegis_core.campaign import DEFAULT_SENDS_PER_CHECK, CampaignLimits
from aegis_core.safety import DEFAULT_MAX_RUNTIME_SEC, BoundaryStatus, Reason, SafetyContext
from aegis_core.verification import ActiveFixInput, Verdict, verify_active_fix

from .active_campaign import run_active_campaign
from .active_lab import ActiveLab, LabBoundaryNotVerifiedError, SendGate, require_lab
from .active_tester import CONTROL_CLASS, ActiveFinding, ActiveRunResult, ProbeSend, ProbeSpec

# 1 回の再検証で再生する spec の上限（対照の要求を除く）。超えれば送らずに ValueError。
MAX_REVERIFY_SPECS = 200

# 再検証の各側が最後まで送り終えたときの停止理由（これ以外で止まったら判定を返さない）。
_COMPLETED = frozenset({Reason.ITERATION_LIMIT, Reason.REQUEST_LIMIT})


class ReverifyStoppedError(RuntimeError):
    """再検証の送信が停止条件（境界以外）で途中で止まった。判定を返さない（合格にしない）。"""

    def __init__(self, side: str, reasons: Sequence[Reason]) -> None:
        self.side = side
        self.reasons = tuple(reasons)
        super().__init__(f"{side} replay stopped: {', '.join(r.value for r in self.reasons)}")


def probe_manifest_digest(specs: Sequence[ProbeSpec]) -> str:
    """ProbeSpec 群の順序に依らない安定ダイジェスト。再生内容が一致することの担保に使う。"""

    items = sorted({(s.path, s.param, s.cls, s.method) for s in specs})
    blob = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    return "probe-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:32]


def control_specs(specs: Sequence[ProbeSpec]) -> list[ProbeSpec]:
    """入口（path・param）ごとに 1 本の無害な対照の要求（初出順・重複なし）。"""

    entries = dict.fromkeys((s.path, s.param) for s in specs)
    return [ProbeSpec(path, param, CONTROL_CLASS) for path, param in entries]


def _confirmed(result: ActiveRunResult) -> frozenset[tuple[str, str, str]]:
    return frozenset((f.path, f.param, f.cls) for f in result.findings)


class _CollectingLab:
    """ラボの結果（所見と送信ごとの記録）をそのまま集める包み。境界の測定・送信はラボのまま。"""

    def __init__(self, inner: ActiveLab) -> None:
        self._inner = inner
        self.findings: list[ActiveFinding] = []
        self.sends: list[ProbeSend] = []

    def boundary_status(self) -> BoundaryStatus:
        return self._inner.boundary_status()

    def run_probes(self, specs: Sequence[ProbeSpec], *, may_send: SendGate) -> ActiveRunResult:
        out = self._inner.run_probes(specs, may_send=may_send)
        if isinstance(out, ActiveRunResult):
            self.findings.extend(out.findings)
            self.sends.extend(out.sends)
        return out


def _run(
    lab: ActiveLab,
    specs: Sequence[ProbeSpec],
    side: str,
    *,
    make_ctx: Callable[[BoundaryStatus, datetime], SafetyContext],
    clock: Callable[[], datetime],
    unattended_enabled: bool,
    cancel: Callable[[], bool],
    lease_held: Callable[[], bool],
    max_runtime_sec: int,
) -> ActiveRunResult:
    """対照の要求と specs を、連続検査と同じ壁（run_active_campaign）を通して 1 回だけ送る。

    途中で止まれば判定の材料にしない（境界なら LabBoundaryNotVerifiedError、それ以外は
    ReverifyStoppedError）。到達の有無が分からない結果は TypeError（checked_run）。
    """

    planned = [*control_specs(specs), *specs]
    rec = _CollectingLab(lab)
    result = run_active_campaign(
        lab=rec,
        specs=planned,
        limits=CampaignLimits(
            max_iterations=1,
            max_total_requests=max(1, len(planned)),
            max_runtime_sec=max_runtime_sec,
            sends_per_check=DEFAULT_SENDS_PER_CHECK,
        ),
        unattended_enabled=unattended_enabled,
        make_ctx=make_ctx,
        clock=clock,
        cancel=cancel,
        lease_held=lease_held,
    )
    stops = set(result.stop_reasons)
    if Reason.BOUNDARY_NOT_VERIFIED in stops:
        raise LabBoundaryNotVerifiedError(f"{side} lab boundary is not verified; not sent")
    if result.iterations < 1 or not stops <= _COMPLETED:
        raise ReverifyStoppedError(side, result.stop_reasons)
    return ActiveRunResult(findings=tuple(rec.findings), sends=tuple(rec.sends))


def _controls(result: ActiveRunResult) -> tuple[tuple[tuple[str, str], int | None], ...]:
    return tuple(
        ((s.spec.path, s.spec.param), s.status if s.reached else None)
        for s in result.sends
        if s.spec.cls == CONTROL_CLASS
    )


def _target_statuses(result: ActiveRunResult, key: tuple[str, str, str]) -> tuple[int | None, ...]:
    return tuple(
        s.status if s.reached else None
        for s in result.sends
        if (s.spec.path, s.spec.param, s.spec.cls) == key
    )


def reverify_active_fix(
    *,
    target_key: tuple[str, str, str],
    specs: Sequence[ProbeSpec],
    baseline_lab: ActiveLab,
    candidate_lab: ActiveLab,
    patch_approved: bool,
    make_ctx: Callable[[BoundaryStatus, datetime], SafetyContext],
    clock: Callable[[], datetime],
    unattended_enabled: bool,
    lease_held: Callable[[], bool],
    cancel: Callable[[], bool] = lambda: False,
    max_runtime_sec: int = DEFAULT_MAX_RUNTIME_SEC,
) -> Verdict:
    """修正前後の隔離ラボに同じプローブを再生し、悪用が成立しなくなったかを判定する。

    make_ctx は対象の登録・所有確認・ポリシーの文脈（境界はラボで測った値に置き換える）。
    lease_held は対象の排他リースを保持しているか（製品は active_worker.run_active_reverify）。
    """

    baseline_lab = require_lab(baseline_lab)
    candidate_lab = require_lab(candidate_lab)
    if len(specs) > MAX_REVERIFY_SPECS:
        raise ValueError(f"too many specs for one re-verification (max {MAX_REVERIFY_SPECS})")

    def run(lab: ActiveLab, side: str) -> ActiveRunResult:
        return _run(
            lab,
            specs,
            side,
            make_ctx=make_ctx,
            clock=clock,
            unattended_enabled=unattended_enabled,
            cancel=cancel,
            lease_held=lease_held,
            max_runtime_sec=max_runtime_sec,
        )

    baseline = run(baseline_lab, "baseline")
    candidate = run(candidate_lab, "candidate")
    return verify_active_fix(
        ActiveFixInput(
            target_key=target_key,
            baseline_confirmed=_confirmed(baseline),
            candidate_confirmed=_confirmed(candidate),
            probe_manifest_digest_baseline=probe_manifest_digest(baseline.replayed),
            probe_manifest_digest_candidate=probe_manifest_digest(candidate.replayed),
            patch_approved=patch_approved,
            baseline_probes_sent=len(baseline.sends),
            baseline_probes_reached=baseline.reached_count,
            candidate_probes_sent=len(candidate.sends),
            candidate_probes_reached=candidate.reached_count,
            baseline_control_statuses=_controls(baseline),
            candidate_control_statuses=_controls(candidate),
            baseline_target_statuses=_target_statuses(baseline, target_key),
            candidate_target_statuses=_target_statuses(candidate, target_key),
        )
    )
