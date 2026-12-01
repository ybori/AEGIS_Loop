"""能動検査での修正の再検証（AL-037 / ADR-020, ADR-024）。

同じ ProbeSpec 群を、修正前（baseline）と修正後（candidate）の隔離対象に固定検査器で
再生し、確認済み所見の集合を比較する。判定は core.verification.verify_active_fix（純粋）が行う。
プローブのマニフェストは ProbeSpec の正規化ダイジェストで、同一プローブ再生の担保にする。

AL-056: マニフェストのダイジェストは、各側で**実際に再生した**プローブから別々に計算する
（渡した specs から 1 回だけ計算して両側に使うと、比較が常に一致して意味を持たない）。
また、送信ごとの到達の有無を判定に渡し、対象に届かなかった側がある再検証を PASS にしない。
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence

from aegis_core.verification import ActiveFixInput, Verdict, verify_active_fix

from .active_tester import ActiveRunResult, ProbeSpec, run_active_probes

# 再検証に使う検査器。到達の有無を返さない検査器（所見のリストだけを返すもの）は受け付けない。
ActiveProbeRunner = Callable[[str, Sequence[ProbeSpec]], ActiveRunResult]


def probe_manifest_digest(specs: Sequence[ProbeSpec]) -> str:
    """ProbeSpec 群の順序に依らない安定ダイジェスト。再生内容が一致することの担保に使う。"""

    items = sorted({(s.path, s.param, s.cls, s.method) for s in specs})
    blob = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    return "probe-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:32]


def _confirmed(result: ActiveRunResult) -> frozenset[tuple[str, str, str]]:
    return frozenset((f.path, f.param, f.cls) for f in result.findings)


def _run(tester: ActiveProbeRunner, url: str, specs: Sequence[ProbeSpec]) -> ActiveRunResult:
    result = tester(url, specs)
    if not isinstance(result, ActiveRunResult):
        # 到達の有無が分からない結果では「所見なし」と「届かなかった」を区別できない。
        raise TypeError("active re-verification needs an ActiveRunResult (with per-send reach)")
    return result


def reverify_active_fix(
    *,
    target_key: tuple[str, str, str],
    specs: Sequence[ProbeSpec],
    baseline_url: str,
    candidate_url: str,
    patch_approved: bool,
    tester: ActiveProbeRunner = run_active_probes,
) -> Verdict:
    """修正前後の隔離対象に同じプローブを再生し、悪用が成立しなくなったかを判定する。"""

    baseline = _run(tester, baseline_url, specs)
    candidate = _run(tester, candidate_url, specs)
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
