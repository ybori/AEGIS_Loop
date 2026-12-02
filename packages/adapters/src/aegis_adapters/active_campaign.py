"""無人の能動検査キャンペーン駆動（AL-037 / ADR-012, ADR-024, FR13, NFR12）。

固定検査器（active_tester）を、`campaign_step` の判定の下で連続実行する。毎回の反復の前に
隔離境界を再確認し、境界喪失・資源/回数/時間超過・停止要求・ポリシー失効のいずれかで即停止する。
送信も判定も固定ツール。二重実行防止のリースは呼び出し側（core.campaign.acquire_lease）で取る。

AL-056: 送信ごとの到達の有無を結果に残す。対象に届かなかった送信（接続拒否・時間切れ・切断）は
spec と回数を記録し、呼び出し側が「届かなかった」と「所見なし」を区別できるようにする。到達を
報告しない検査器（所見のリストだけを返すもの）での送信は「到達不明」として数える。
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

from .active_tester import ActiveFinding, ActiveRunResult, ProbeSpec, run_active_probes

# 検査器: 到達の有無つき（ActiveRunResult）を推奨。所見のリストだけを返すものは到達不明として扱う。
CampaignTester = Callable[[str, Sequence[ProbeSpec]], ActiveRunResult | list[ActiveFinding]]


@dataclass(frozen=True)
class CampaignResult:
    findings: list[ActiveFinding] = field(default_factory=list)
    iterations: int = 0
    requests_sent: int = 0
    stop_reasons: tuple[Reason, ...] = ()
    # AL-056: 送信ごとの到達。sends_* は実際に送った回数（予定数の requests_sent とは別）。
    sends_reached: int = 0
    sends_unreached: int = 0
    sends_reach_unknown: int = 0  # 到達を報告しない検査器での反復の予定送信数
    unreached_specs: tuple[ProbeSpec, ...] = ()  # 1 回以上届かなかった spec（初出順・重複なし）

    @property
    def all_sends_reached(self) -> bool:
        """1 回以上送り、全ての送信が対象に届いたか。偽なら「所見なし」を検査済みと読まない。"""

        return (
            self.sends_reached > 0 and self.sends_unreached == 0 and self.sends_reach_unknown == 0
        )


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
    tester: CampaignTester = run_active_probes,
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
    reached = unreached = reach_unknown = 0
    unreached_specs: dict[ProbeSpec, None] = {}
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
                sends_reached=reached,
                sends_unreached=unreached,
                sends_reach_unknown=reach_unknown,
                unreached_specs=tuple(unreached_specs),
            )
        out = tester(base_url, specs)
        if isinstance(out, ActiveRunResult):
            batch = list(out.findings)
            for send in out.sends:
                if send.reached:
                    reached += 1
                else:
                    unreached += 1
                    unreached_specs.setdefault(send.spec, None)
        else:
            batch = list(out)
            reach_unknown += len(specs)
        for f in batch:
            key = (f.path, f.param, f.cls)
            if key not in seen:
                seen.add(key)
                findings.append(f)
        progress = replace(
            progress,
            iterations_done=progress.iterations_done + 1,
            requests_sent=progress.requests_sent + len(specs),
        )
