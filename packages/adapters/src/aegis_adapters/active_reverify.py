"""能動検査での修正の再検証（AL-037 / ADR-020, ADR-024）。

同じ ProbeSpec 群を、修正前（baseline）と修正後（candidate）の隔離対象に固定検査器で
再生し、確認済み所見の集合を比較する。判定は core.verification.verify_active_fix（純粋）が行う。
プローブのマニフェストは ProbeSpec の正規化ダイジェストで、同一プローブ再生の担保にする。
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence

from aegis_core.verification import ActiveFixInput, Verdict, verify_active_fix

from .active_tester import ActiveFinding, ProbeSpec, run_active_tester


def probe_manifest_digest(specs: Sequence[ProbeSpec]) -> str:
    """ProbeSpec 群の順序に依らない安定ダイジェスト。再生内容が一致することの担保に使う。"""

    items = sorted({(s.path, s.param, s.cls, s.method) for s in specs})
    blob = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    return "probe-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:32]


def _confirmed(findings: Sequence[ActiveFinding]) -> frozenset[tuple[str, str, str]]:
    return frozenset((f.path, f.param, f.cls) for f in findings)


def reverify_active_fix(
    *,
    target_key: tuple[str, str, str],
    specs: Sequence[ProbeSpec],
    baseline_url: str,
    candidate_url: str,
    patch_approved: bool,
    tester: Callable[[str, Sequence[ProbeSpec]], list[ActiveFinding]] = run_active_tester,
) -> Verdict:
    """修正前後の隔離対象に同じプローブを再生し、悪用が成立しなくなったかを判定する。"""

    digest = probe_manifest_digest(specs)
    baseline = _confirmed(tester(baseline_url, specs))
    candidate = _confirmed(tester(candidate_url, specs))
    return verify_active_fix(
        ActiveFixInput(
            target_key=target_key,
            baseline_confirmed=baseline,
            candidate_confirmed=candidate,
            probe_manifest_digest_baseline=digest,
            probe_manifest_digest_candidate=digest,
            patch_approved=patch_approved,
        )
    )
