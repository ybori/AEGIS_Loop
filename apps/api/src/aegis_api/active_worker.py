"""無人の能動検査オーケストレーション（AL-037 / ADR-012, ADR-024, ADR-020）。

登録済み自己所有対象（隔離ラボ内）に対し、部品を一本に配線する:
  排他リース取得 → 隔離境界の確認 → （AI 計画 or 総当たり）で ProbeSpec → 連続検査 →
  確認済み所見を未検証 SARIF ではなく「確認済み」SARIF にして返す（既存の AL-044 取り込みへ）。

安全境界（設定で無効化不可）は下位の `campaign_step` が常時強制する。AI は候補の提案だけで、
送信・判定・宛先は固定ツール。計画が無ければ総当たり（基準線）。SARIF 取り込みは呼び出し側が行う。
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from aegis_adapters.active_campaign import CampaignResult, CampaignTester, run_active_campaign
from aegis_adapters.active_plan import enumerate_specs, plan_to_specs
from aegis_adapters.active_sarif import active_findings_to_sarif
from aegis_adapters.active_tester import ProbeSpec, run_active_probes
from aegis_core.campaign import CampaignLimits, LeaseError, acquire_lease, release_lease
from aegis_core.safety import BoundaryStatus, Reason, SafetyContext


@dataclass(frozen=True)
class AuditOutcome:
    acquired: bool
    campaign: CampaignResult | None = None
    sarif: dict[str, object] | None = None
    skipped_reason: Reason | None = None
    specs_planned: int = 0
    active_leases: Mapping[str, str] = field(default_factory=dict)


def run_unattended_active_audit(
    *,
    target_id: str,
    run_key: str,
    base_url: str,
    endpoints: Sequence[tuple[str, str]],
    limits: CampaignLimits,
    unattended_enabled: bool,
    boundary_status: Callable[[], BoundaryStatus],
    make_ctx: Callable[[BoundaryStatus, datetime], SafetyContext],
    clock: Callable[[], datetime],
    active_leases: Mapping[str, str],
    plan_candidates: Sequence[object] | None = None,
    cancel: Callable[[], bool] = lambda: False,
    tester: CampaignTester = run_active_probes,
) -> AuditOutcome:
    """無人能動検査を 1 対象分まとめて回す。リース保持中の対象は開始しない。

    tester は既定で同一プロセスの固定検査器。隔離ラボでは対象 netns 内で動かす実装
    （aegis_api.active_netns.run_active_probes_in_netns）を渡す。

    AL-056: 対象に届かなかった送信は campaign の sends_unreached / unreached_specs に残る。
    確認済み所見が 0 件でも、campaign.all_sends_reached が偽なら「検査して所見なし」ではない。
    """

    # 二重実行防止: 対象ごとの排他リース。
    try:
        leases = acquire_lease(active_leases, target_id, run_key)
    except LeaseError:
        return AuditOutcome(
            acquired=False, skipped_reason=Reason.CAMPAIGN_LEASE_HELD, active_leases=active_leases
        )

    # 計画があれば固定語彙に検証して絞る。無ければ既知 endpoint の総当たり（基準線）。
    specs: list[ProbeSpec] = (
        plan_to_specs(plan_candidates)
        if plan_candidates is not None
        else enumerate_specs(endpoints)
    )

    try:
        campaign = run_active_campaign(
            base_url=base_url,
            specs=specs,
            limits=limits,
            unattended_enabled=unattended_enabled,
            boundary_status=boundary_status,
            make_ctx=make_ctx,
            clock=clock,
            cancel=cancel,
            tester=tester,
        )
    finally:
        leases = release_lease(leases, target_id, run_key)

    sarif = active_findings_to_sarif(campaign.findings)
    return AuditOutcome(
        acquired=True,
        campaign=campaign,
        sarif=sarif,
        specs_planned=len(specs),
        active_leases=leases,
    )
