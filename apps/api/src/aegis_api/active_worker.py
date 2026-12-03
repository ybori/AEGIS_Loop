"""無人の能動検査オーケストレーション（AL-037 / ADR-012, ADR-024, ADR-020）。

登録済み自己所有対象（隔離ラボ内）に対し、部品を一本に配線する:
  排他リース取得 → （AI 計画 or 総当たり）で ProbeSpec →
  連続検査（送信ごとにラボの境界を測る、AL-122）→
  確認済み所見を未検証 SARIF ではなく「確認済み」SARIF にして返す（既存の AL-044 取り込みへ）。

安全境界（設定で無効化不可）は下位の `campaign_step` が常時強制する。AI は候補の提案だけで、
送信・判定・宛先は固定ツール。計画が無ければ総当たり（基準線）。SARIF 取り込みは呼び出し側が行う。

AL-058（AL-054 M-1・M-3）:
- 宛先 URL・境界のコールバック・検査器を受け取らない。境界を測る対象と送る対象が同じになるよう、
  隔離ラボ（製品では `boundary_check.docker_app_lab` が渡す `AppLab`）を 1 つ受け取る。同じプロセス
  （ホストの網）から送る既定の検査器は無い。
- 対象ごとの排他は `active_lease.TargetLeaseStore`（ファイルロック。プロセス・スレッドを
  またいで原子的）。リースを失う・期限が切れると、次の送信の前に止まる
  （CAMPAIGN_LEASE_HELD。AL-069 で束の前から送信ごとに）。

AL-122（AL-101 G3-F8）: 能動検査での修正の再検証も、同じ排他リースを取ってから送る
（`run_active_reverify`）。送信は `active_reverify.reverify_active_fix` が連続検査と同じ壁
（`run_active_campaign`）を通して行う。

この関数は API・CLI から呼ばれない（能動検査は未配線。AL-058 の時点）。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from aegis_adapters.active_campaign import CampaignResult, run_active_campaign
from aegis_adapters.active_lab import ActiveLab, require_lab
from aegis_adapters.active_plan import enumerate_specs, ids_to_specs
from aegis_adapters.active_reverify import reverify_active_fix
from aegis_adapters.active_sarif import active_findings_to_sarif
from aegis_adapters.active_tester import ProbeSpec
from aegis_core.campaign import CampaignLimits
from aegis_core.safety import DEFAULT_MAX_RUNTIME_SEC, BoundaryStatus, Reason, SafetyContext
from aegis_core.verification import Verdict

from .active_lease import TargetLeaseStore

# リースの期限 = 連続検査の時間上限 + 余裕（束の途中で時間上限に達しても、その束を終えられる幅）。
LEASE_MARGIN = timedelta(minutes=10)


@dataclass(frozen=True)
class AuditOutcome:
    acquired: bool
    campaign: CampaignResult | None = None
    sarif: dict[str, object] | None = None
    skipped_reason: Reason | None = None
    specs_planned: int = 0


def run_unattended_active_audit(
    *,
    target_id: str,
    run_key: str,
    lab: ActiveLab,
    endpoints: Sequence[tuple[str, str]],
    limits: CampaignLimits,
    unattended_enabled: bool,
    make_ctx: Callable[[BoundaryStatus, datetime], SafetyContext],
    clock: Callable[[], datetime],
    leases: TargetLeaseStore,
    plan_candidates: Sequence[object] | None = None,
    cancel: Callable[[], bool] = lambda: False,
) -> AuditOutcome:
    """無人能動検査を 1 対象分まとめて回す。リース保持中の対象は開始しない。

    lab は境界を測ったラボ。送信はこのラボの中からだけ行い、境界も同じラボで送信ごとに測る
    （AL-122）。

    plan_candidates（AI の計画、未信頼）は `{"entry": "E002", "probe": "sql-injection"}` の
    id の組だけ（ADR-032 / AL-091）。entry は endpoints（人が登録した入口）の順に振った
    id（E001…）。path・URL・ペイロードの文字列は受け付けない（`active_plan.ids_to_specs`）。

    AL-056: 対象に届かなかった送信は campaign の sends_unreached / unreached_specs に残る。
    確認済み所見が 0 件でも、campaign.all_sends_reached が偽なら「検査して所見なし」ではない。
    """

    lab = require_lab(lab)
    if not isinstance(leases, TargetLeaseStore):
        raise TypeError("a TargetLeaseStore is required for the per-target lease")

    # 二重実行防止: 対象ごとの排他リース（原子的・プロセス間）。
    lease = leases.try_acquire(
        target_id,
        run_key,
        now=clock(),
        ttl=timedelta(seconds=max(1, limits.max_runtime_sec)) + LEASE_MARGIN,
    )
    if lease is None:
        return AuditOutcome(acquired=False, skipped_reason=Reason.CAMPAIGN_LEASE_HELD)

    with lease:
        # 計画があれば id の組（登録済みの入口の id × カタログの id）に検証して絞る（ADR-032:
        # AI は path を書けない）。無ければ登録済みの入口の総当たり（基準線）。
        specs: list[ProbeSpec] = (
            ids_to_specs(plan_candidates, endpoints)
            if plan_candidates is not None
            else enumerate_specs(endpoints)
        )
        campaign = run_active_campaign(
            lab=lab,
            specs=specs,
            limits=limits,
            unattended_enabled=unattended_enabled,
            make_ctx=make_ctx,
            clock=clock,
            cancel=cancel,
            lease_held=lambda: lease.held(clock()),
        )

    sarif = active_findings_to_sarif(campaign.findings)
    return AuditOutcome(
        acquired=True,
        campaign=campaign,
        sarif=sarif,
        specs_planned=len(specs),
    )


@dataclass(frozen=True)
class ReverifyOutcome:
    acquired: bool
    verdict: Verdict | None = None
    skipped_reason: Reason | None = None


def run_active_reverify(
    *,
    target_id: str,
    run_key: str,
    target_key: tuple[str, str, str],
    specs: Sequence[ProbeSpec],
    baseline_lab: ActiveLab,
    candidate_lab: ActiveLab,
    patch_approved: bool,
    make_ctx: Callable[[BoundaryStatus, datetime], SafetyContext],
    clock: Callable[[], datetime],
    unattended_enabled: bool,
    leases: TargetLeaseStore,
    cancel: Callable[[], bool] = lambda: False,
    max_runtime_sec: int = DEFAULT_MAX_RUNTIME_SEC,
) -> ReverifyOutcome:
    """能動検査での修正の再検証を、対象の排他リースを取ってから行う（AL-122 / AL-101 G3-F8）。

    リース保持中の対象（連続検査・別の再検証が実行中）は開始しない。送信は
    `reverify_active_fix`（連続検査と同じ壁: 登録・所有確認・ポリシー・無人実行の設定・リース・
    停止要求・時間・送信上限・送信ごとの境界の測定）。途中で止まれば例外（判定を返さない）。
    """

    baseline_lab = require_lab(baseline_lab)
    candidate_lab = require_lab(candidate_lab)
    if not isinstance(leases, TargetLeaseStore):
        raise TypeError("a TargetLeaseStore is required for the per-target lease")
    lease = leases.try_acquire(
        target_id,
        run_key,
        now=clock(),
        # 修正前・修正後の 2 側を、それぞれ時間上限まで送りうる
        ttl=timedelta(seconds=2 * max(1, max_runtime_sec)) + LEASE_MARGIN,
    )
    if lease is None:
        return ReverifyOutcome(acquired=False, skipped_reason=Reason.CAMPAIGN_LEASE_HELD)
    with lease:
        verdict = reverify_active_fix(
            target_key=target_key,
            specs=specs,
            baseline_lab=baseline_lab,
            candidate_lab=candidate_lab,
            patch_approved=patch_approved,
            make_ctx=make_ctx,
            clock=clock,
            unattended_enabled=unattended_enabled,
            lease_held=lambda: lease.held(clock()),
            cancel=cancel,
            max_runtime_sec=max_runtime_sec,
        )
    return ReverifyOutcome(acquired=True, verdict=verdict)
