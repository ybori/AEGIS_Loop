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
- 各側で、入口（path・param）ごとに無害な対照の要求（`CONTROL_CLASS`）を先に送り、状態コードと
  応答の要約を記録する。対照の応答が修正前と違う、対象の入口への確認が 5xx・新たな 404 などになった
  修正後は PASS にしない（`verify_active_fix`）。
- 再レビュー（R5 の N1・N2）: 対照の値は公開の固定値ではなく、再検証ごとに `secrets` で作る
  （`new_control_values`、入口ごとに 2 つ、両側で同じ値）。状態コードの種類だけでなく、本文の
  ダイジェスト（値を置き換えたもの）・値を返したか・Location なども比べる。送った値は判定の
  `control_values` に残す。呼び出し側は対照の spec を渡せない（渡せば送らずに ValueError）。
- 3 回目の再レビュー（N-A）: 修正後の対象の入口への確認の応答の要約（検査器が対照と同じ形で作る）も
  判定に渡す。判定が応答に出る表示に頼るクラスでは、確認の応答が対照と完全に同じでなければ PASS に
  しない（`verify_active_fix` の `_target_unobservable`）。
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from datetime import datetime

from aegis_core.campaign import DEFAULT_SENDS_PER_CHECK, CampaignLimits
from aegis_core.safety import DEFAULT_MAX_RUNTIME_SEC, BoundaryStatus, Reason, SafetyContext
from aegis_core.verification import (
    MIN_CONTROLS_PER_ENTRY,
    ActiveFixInput,
    ControlObservation,
    TargetObservation,
    Verdict,
    verify_active_fix,
)

from .active_campaign import run_active_campaign
from .active_lab import ActiveLab, LabBoundaryNotVerifiedError, SendGate, require_lab
from .active_tester import (
    CONTROL_CLASS,
    ActiveFinding,
    ActiveRunResult,
    ProbeSend,
    ProbeSpec,
    is_control_value,
    new_control_values,
)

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


def control_specs(specs: Sequence[ProbeSpec], values: Sequence[str]) -> list[ProbeSpec]:
    """入口（path・param）ごとに、values の各値の無害な対照の要求（入口は初出順・重複なし）。"""

    if len(set(values)) != len(values) or not all(is_control_value(v) for v in values):
        raise ValueError("control values must be distinct benign control values")
    entries = dict.fromkeys((s.path, s.param) for s in specs)
    return [
        ProbeSpec(path, param, CONTROL_CLASS, value=v) for path, param in entries for v in values
    ]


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
    controls: Sequence[str],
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

    planned = [*control_specs(specs, controls), *specs]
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


def _observation(s: ProbeSend) -> ControlObservation:
    entry = (s.spec.path, s.spec.param)
    if not s.reached or s.control is None:
        # 届かない・要約が無い対照は比べられない（status None・空のダイジェスト）
        return ControlObservation(entry=entry, value=s.spec.value, status=None)
    c = s.control
    return ControlObservation(
        entry=entry,
        value=s.spec.value,
        status=s.status,
        content_type=c.content_type,
        body_digest=c.body_digest,
        body_empty=c.body_empty,
        body_reflected=c.body_reflected,
        location_digest=c.location_digest,
        location_reflected=c.location_reflected,
    )


def _controls(result: ActiveRunResult) -> tuple[ControlObservation, ...]:
    return tuple(_observation(s) for s in result.sends if s.spec.cls == CONTROL_CLASS)


def _target_statuses(result: ActiveRunResult, key: tuple[str, str, str]) -> tuple[int | None, ...]:
    return tuple(
        s.status if s.reached else None
        for s in result.sends
        if (s.spec.path, s.spec.param, s.spec.cls) == key
    )


def _target_responses(
    result: ActiveRunResult, key: tuple[str, str, str]
) -> tuple[TargetObservation, ...]:
    """対象の入口への確認の応答の要約（送った順）。届かない・要約が無い送信は比べられない形にする。"""

    out: list[TargetObservation] = []
    for s in result.sends:
        if (s.spec.path, s.spec.param, s.spec.cls) != key:
            continue
        r = s.response
        if not s.reached or r is None:
            out.append(TargetObservation(status=s.status if s.reached else None))
            continue
        out.append(
            TargetObservation(
                status=s.status,
                content_type=r.content_type,
                body_digest=r.body_digest,
                body_empty=r.body_empty,
                body_reflected=r.body_reflected,
                location_digest=r.location_digest,
                location_reflected=r.location_reflected,
            )
        )
    return tuple(out)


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
    対照の値はここで乱数で作る（呼び出し側は選べない）。
    """

    baseline_lab = require_lab(baseline_lab)
    candidate_lab = require_lab(candidate_lab)
    if len(specs) > MAX_REVERIFY_SPECS:
        raise ValueError(f"too many specs for one re-verification (max {MAX_REVERIFY_SPECS})")
    if any(s.cls == CONTROL_CLASS or s.value for s in specs):
        raise ValueError("control specs are added by the re-verification itself")
    controls = new_control_values(MIN_CONTROLS_PER_ENTRY)

    def run(lab: ActiveLab, side: str) -> ActiveRunResult:
        return _run(
            lab,
            specs,
            side,
            controls=controls,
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
            baseline_controls=_controls(baseline),
            candidate_controls=_controls(candidate),
            baseline_target_statuses=_target_statuses(baseline, target_key),
            candidate_target_statuses=_target_statuses(candidate, target_key),
            candidate_target_responses=_target_responses(candidate, target_key),
            redirect_entries=frozenset(
                (s.path, s.param) for s in specs if s.cls == "open-redirect"
            ),
        )
    )
