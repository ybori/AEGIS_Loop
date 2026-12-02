"""能動検査での修正の再検証（AL-037 / ADR-020, ADR-024）。

同じ ProbeSpec 群を、修正前（baseline）と修正後（candidate）の隔離対象に固定検査器で
再生し、確認済み所見の集合を比較する。判定は core.verification.verify_active_fix（純粋）が行う。
プローブのマニフェストは ProbeSpec の正規化ダイジェストで、同一プローブ再生の担保にする。

AL-056: マニフェストのダイジェストは、各側で**実際に再生した**プローブから別々に計算する
（渡した specs から 1 回だけ計算して両側に使うと、比較が常に一致して意味を持たない）。
また、送信ごとの到達の有無を判定に渡し、対象に届かなかった側がある再検証を PASS にしない。

AL-058（AL-054 M-1）: 修正前・修正後の宛先 URL と検査器を受け取らない。境界を測った隔離ラボ
（`ActiveLab`）を各側 1 つずつ受け取り、送る直前（束ごと、高々 DEFAULT_SENDS_PER_CHECK 件）にその
ラボの境界を測る。VERIFIED でなければ送らず `LabBoundaryNotVerifiedError`（判定を返さないので
PASS にならない）。
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence

from aegis_core.campaign import DEFAULT_SENDS_PER_CHECK
from aegis_core.safety import BoundaryStatus
from aegis_core.verification import ActiveFixInput, Verdict, verify_active_fix

from .active_lab import ActiveLab, LabBoundaryNotVerifiedError, checked_run, require_lab
from .active_tester import ActiveFinding, ActiveRunResult, ProbeSend, ProbeSpec


def probe_manifest_digest(specs: Sequence[ProbeSpec]) -> str:
    """ProbeSpec 群の順序に依らない安定ダイジェスト。再生内容が一致することの担保に使う。"""

    items = sorted({(s.path, s.param, s.cls, s.method) for s in specs})
    blob = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    return "probe-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:32]


def _confirmed(result: ActiveRunResult) -> frozenset[tuple[str, str, str]]:
    return frozenset((f.path, f.param, f.cls) for f in result.findings)


def _run(lab: ActiveLab, specs: Sequence[ProbeSpec], side: str) -> ActiveRunResult:
    """束（高々 DEFAULT_SENDS_PER_CHECK 件）ごとに、送る直前にそのラボの境界を測ってから送る。

    途中で境界を失えば残りは送らず LabBoundaryNotVerifiedError（判定を返さない）。
    到達の有無が分からない結果は TypeError（「所見なし」と「届かなかった」を区別できない）。
    """

    findings: list[ActiveFinding] = []
    sends: list[ProbeSend] = []
    pos = 0
    while True:
        status = lab.boundary_status()
        if status is not BoundaryStatus.VERIFIED:
            raise LabBoundaryNotVerifiedError(f"{side} lab boundary is {status.value}; not sent")
        chunk = list(specs[pos : pos + DEFAULT_SENDS_PER_CHECK])
        if chunk:
            out = checked_run(lab, chunk)
            findings.extend(out.findings)
            sends.extend(out.sends)
        pos += len(chunk)
        if pos >= len(specs):
            return ActiveRunResult(findings=tuple(findings), sends=tuple(sends))


def reverify_active_fix(
    *,
    target_key: tuple[str, str, str],
    specs: Sequence[ProbeSpec],
    baseline_lab: ActiveLab,
    candidate_lab: ActiveLab,
    patch_approved: bool,
) -> Verdict:
    """修正前後の隔離ラボに同じプローブを再生し、悪用が成立しなくなったかを判定する。"""

    baseline_lab = require_lab(baseline_lab)
    candidate_lab = require_lab(candidate_lab)
    baseline = _run(baseline_lab, specs, "baseline")
    candidate = _run(candidate_lab, specs, "candidate")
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
        )
    )
