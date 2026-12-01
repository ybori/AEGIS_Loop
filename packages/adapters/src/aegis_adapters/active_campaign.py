"""無人の能動検査キャンペーン駆動（AL-037 / ADR-012, ADR-024, FR13, NFR12）。

固定検査器（active_tester）を、`campaign_step` の判定の下で連続実行する。毎回の反復の前に
隔離境界を再確認し、境界喪失・資源/回数/時間超過・停止要求・ポリシー失効のいずれかで即停止する。
送信も判定も固定ツール。二重実行防止のリースは呼び出し側（core.campaign.acquire_lease）で取る。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime

from aegis_core.campaign import (
    CampaignLimits,
    CampaignProgress,
    campaign_step,
)
from aegis_core.safety import BoundaryStatus, Reason, SafetyContext

from .active_tester import ActiveFinding, ProbeSpec, run_active_tester


@dataclass(frozen=True)
class CampaignResult:
    findings: list[ActiveFinding] = field(default_factory=list)
    iterations: int = 0
    requests_sent: int = 0
    stop_reasons: tuple[Reason, ...] = ()


def run_active_campaign(
    *,
    base_url: str,
    specs: Sequence[ProbeSpec],
    limits: CampaignLimits,
    unattended_enabled: bool,
    boundary_status: Callable[[], BoundaryStatus],
    make_ctx: Callable[[BoundaryStatus, datetime], SafetyContext],
    clock: Callable[[], datetime],
    cancel: Callable[[], bool] = lambda: False,
    tester: Callable[[str, Sequence[ProbeSpec]], list[ActiveFinding]] = run_active_tester,
) -> CampaignResult:
    """停止条件に達するまで固定検査器の反復を回す。確認済みの指摘だけを重複なく集める。"""

    progress = CampaignProgress(
        started_at=clock(),
        iterations_done=0,
        requests_sent=0,
        log_bytes=0,
        cancel_requested=cancel(),
    )
    seen: set[tuple[str, str, str]] = set()
    findings: list[ActiveFinding] = []
    while True:
        now = clock()
        progress = replace(progress, cancel_requested=cancel())
        ctx = make_ctx(boundary_status(), now)
        decision = campaign_step(
            progress, ctx, limits, unattended_enabled=unattended_enabled, now=now
        )
        if not decision.should_continue:
            return CampaignResult(
                findings=findings,
                iterations=progress.iterations_done,
                requests_sent=progress.requests_sent,
                stop_reasons=decision.reasons,
            )
        for f in tester(base_url, specs):
            key = (f.path, f.param, f.cls)
            if key not in seen:
                seen.add(key)
                findings.append(f)
        progress = replace(
            progress,
            iterations_done=progress.iterations_done + 1,
            requests_sent=progress.requests_sent + len(specs),
        )
