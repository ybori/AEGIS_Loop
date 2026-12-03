"""無人の能動検査キャンペーンの可否判定とリース（AL-037 / ADR-012, ADR-024, FR13, NFR12）。

スコープ B の登録済み対象に対する能動検査は、利用者が `unattended_active_testing` を有効にした
場合に限り、実行ごとの人間承認なしで連続実行できる（ADR-012）。ただし次は常時強制で、設定で
無効化できない:
- 隔離境界（VM か コンテナラボ）が VERIFIED でなければ新規・継続とも停止（境界喪失で即停止）。
- 宛先固定・資源/時間/回数上限・停止要求（キルスイッチ）。
- 二重実行防止: 対象ごとに排他リースを取り、別キーの実行中は開始しない。

この判定は純粋関数。実際のループ・コンテナ起動・停止は worker 側。boundary 再評価と資源判定は
既存の `stop_reasons`（START_DYNAMIC_SCAN）に委譲し、キャンペーン固有の上限だけここで足す。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from enum import StrEnum

from .safety import (
    DEFAULT_MAX_LOG_BYTES,
    DEFAULT_MAX_RUNTIME_SEC,
    Operation,
    Reason,
    RunUsage,
    SafetyContext,
    stop_reasons,
)


class CampaignVerdict(StrEnum):
    CONTINUE = "continue"
    STOP = "stop"


# AL-058（M-2）: 送信の束の大きさ（隔離境界を測り直す間隔の送信数）。1 回の測定のあとに送るのは
# 高々この数で、送信上限の残りでさらに切る。隔離ラボでの送信は使い捨てコンテナ 1 つで束ねて行い、
# 境界の測定もプローブのコンテナを起動するため、測定は送信ごとではなく上限付きの束ごとにしている。
# AL-069: 軽い停止条件（送信上限・停止要求・時間・ポリシー失効・リース）は束の前に加えて、
# 束の中の各送信の直前にも確かめる（コンテナを起動しない）。束の大きさが効くのは境界喪失の検知遅れ
# だけ（喪失後の送信は高々 1 束）。
# AL-122（AL-101 G3-F2）: 境界も束の 2 本目以降の各送信の直前に測り直す
# （`active_campaign._SendGate`）。
# 束の大きさは、検査器のコンテナ 1 つで送る数だけを決める（境界喪失後の送信は 0 本）。
# 呼び出し側が大きな値を渡しても MAX_SENDS_PER_CHECK で頭打ちにする。
DEFAULT_SENDS_PER_CHECK = 10
MAX_SENDS_PER_CHECK = 25


@dataclass(frozen=True)
class CampaignLimits:
    max_iterations: int
    max_total_requests: int
    max_runtime_sec: int = DEFAULT_MAX_RUNTIME_SEC
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES
    sends_per_check: int = DEFAULT_SENDS_PER_CHECK

    def effective_sends_per_check(self) -> int:
        """1 回の判定のあとに送ってよい最大数（1 以上 MAX_SENDS_PER_CHECK 以下に丸める）。"""

        return max(1, min(int(self.sends_per_check), MAX_SENDS_PER_CHECK))


@dataclass(frozen=True)
class CampaignProgress:
    started_at: datetime
    iterations_done: int
    requests_sent: int
    log_bytes: int
    cancel_requested: bool
    ai_cost_spent: Decimal = Decimal(0)


@dataclass(frozen=True)
class CampaignDecision:
    verdict: CampaignVerdict
    reasons: tuple[Reason, ...] = ()

    @property
    def should_continue(self) -> bool:
        return self.verdict is CampaignVerdict.CONTINUE


def campaign_step(
    progress: CampaignProgress,
    ctx: SafetyContext,
    limits: CampaignLimits,
    *,
    unattended_enabled: bool,
    now: datetime | None = None,
    lease_held: bool = True,
) -> CampaignDecision:
    """次の送信の束を実行してよいか。停止理由が一つでもあれば STOP（全理由を列挙）。

    AL-058: 反復の前だけでなく、送信の束（高々 limits.effective_sends_per_check() 件）の
    前ごとに呼ぶ。lease_held が偽（排他リースを失った・期限切れ）なら CAMPAIGN_LEASE_HELD で止める。
    AL-069: 束の中の各送信の直前にも呼ぶ（境界は束の前に測った値を渡す）。
    """

    reasons: list[Reason] = []
    if not unattended_enabled:
        reasons.append(Reason.UNATTENDED_DISABLED)
    if not lease_held:
        reasons.append(Reason.CAMPAIGN_LEASE_HELD)
    if limits.max_iterations <= 0 or progress.iterations_done >= limits.max_iterations:
        reasons.append(Reason.ITERATION_LIMIT)
    if limits.max_total_requests <= 0 or progress.requests_sent >= limits.max_total_requests:
        reasons.append(Reason.REQUEST_LIMIT)

    # 既存の停止判定（境界喪失・時間・ログ・停止要求・ポリシー失効・宛先/プロファイル）を委譲。
    usage = RunUsage(
        started_at=progress.started_at,
        log_bytes=progress.log_bytes,
        ai_cost_spent=progress.ai_cost_spent,
        cancel_requested=progress.cancel_requested,
    )
    eval_ctx = ctx if now is None else _with_now(ctx, now)
    reasons.extend(
        stop_reasons(
            usage,
            eval_ctx,
            Operation.START_DYNAMIC_SCAN,
            max_runtime_sec=limits.max_runtime_sec,
            max_log_bytes=limits.max_log_bytes,
        )
    )
    deduped = tuple(dict.fromkeys(reasons))
    if deduped:
        return CampaignDecision(CampaignVerdict.STOP, deduped)
    return CampaignDecision(CampaignVerdict.CONTINUE)


def _with_now(ctx: SafetyContext, now: datetime) -> SafetyContext:
    from dataclasses import replace

    return replace(ctx, now=now)


# --- 二重実行防止リース -------------------------------------------------------------------


class LeaseError(Exception):
    """対象が別キーのキャンペーンに実行中（二重実行防止）。"""


def acquire_lease(active: Mapping[str, str], target_id: str, run_key: str) -> dict[str, str]:
    """対象ごとのリース表を変換し、更新後の表を返す（純粋関数）。

    同じ run_key の再取得は冪等（同じ map を返す）。別キーが保持中なら LeaseError。

    注意（AL-058 / AL-054 M-3）: これは表の変換で、排他（ロック）ではない。渡した表は更新されず、
    同じ表を見る 2 つの呼び出しは互いの保持を見られない。実行の排他には
    aegis_api.active_lease.TargetLeaseStore（プロセス・スレッドをまたぐ原子的なリース）を使う。
    """

    held = active.get(target_id)
    if held is not None and held != run_key:
        raise LeaseError(f"target {target_id} is leased by another campaign run")
    return {**active, target_id: run_key}


def release_lease(active: Mapping[str, str], target_id: str, run_key: str) -> dict[str, str]:
    """自分が保持しているリースだけ解放する（別キーのものは触らない）。"""

    if active.get(target_id) == run_key:
        return {k: v for k, v in active.items() if k != target_id}
    return dict(active)
