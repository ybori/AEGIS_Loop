"""無人の能動検査キャンペーン駆動（AL-037 / ADR-012, ADR-024, FR13, NFR12）。

固定検査器（active_tester）を、`campaign_step` の判定の下で連続実行する。境界喪失・
資源/回数/時間超過・停止要求・ポリシー失効・リース喪失のいずれかで止まる。
送信も判定も固定ツール。

AL-058（AL-054 M-1・M-2）:
- 宛先 URL・境界のコールバック・検査器を別々に受け取らない。境界を測ったラボ（`ActiveLab`）を
  1 つ受け取り、境界の測定も送信も同じラボから行う（任意の宛先へ送れない）。
- 停止条件は反復の間だけでなく、送信の束の前ごとに確かめる。1 束は高々
  `limits.effective_sends_per_check()` 件（既定 10・最大 25）で、送信上限の残りでさらに切る。
  よって送信数は max_total_requests を超えず、境界を失ってから送るのは高々 1 束（測定の直後に
  失われた場合）に限られる。境界は束ごとにラボで測り直す（AL-122 で送信ごとに改めた。下記）。

AL-069: コンテナを起動しない軽い停止条件（送信上限・停止要求・時間・ポリシー失効・リース）は、
ラボが各送信の直前に問う `may_send` で確かめる（束の前の判定に加えて、束の中の 1 本ごと）。
止まるべきなら次の送信の前に止まり、その束の残りは送らない。

AL-122（AL-101 G3-F1・G3-F2）:
- 境界も送信ごとに測る。束の最初の送信は束の前の測定（その後に送信は無い）を使い、2 本目以降は
  各送信の直前にラボで測り直す。どの 2 本の送信の間にも境界の測定が 1 回ある。境界を失えば、
  失った後の最初の送信の前に止まる（AL-069 の「境界喪失の検知遅れは高々 1 束」を改める。
  docs/adr/ADR-024 の追記 2026-12-03 AL-122）。束の大きさは検査器のコンテナ 1 つで送る数だけを
  決める。
- 測った境界はライブラリ自身が強制する。呼び出し側の `make_ctx` が返す文脈の `boundaries` は使わず、
  このラボで測った値（DYNAMIC_CONTAINER）だけに置き換えて判定する。測った値が VERIFIED でなければ
  `make_ctx` が何を返しても BOUNDARY_NOT_VERIFIED で止める（送らない）。

AL-056: 送信ごとの到達の有無を結果に残す。対象に届かなかった送信（接続拒否・時間切れ・切断）は
spec と回数を記録し、呼び出し側が「届かなかった」と「所見なし」を区別できるようにする。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime

from aegis_core.campaign import (
    CampaignDecision,
    CampaignLimits,
    CampaignProgress,
    CampaignVerdict,
    campaign_step,
)
from aegis_core.safety import BoundaryKind, BoundaryStatus, Reason, SafetyContext

from .active_lab import ActiveLab, checked_run, require_lab
from .active_tester import ActiveFinding, ProbeSpec


@dataclass(frozen=True)
class CampaignResult:
    findings: list[ActiveFinding] = field(default_factory=list)
    iterations: int = 0
    # AL-058/AL-069: 送ってよいと許可した数（may_send が真を返した数）。実際の送信数
    # （sends_reached + sends_unreached）はこれ以下（checked_run が確かめる）。送信上限はこの数で
    # 数えるため、ラボが何を返しても max_total_requests を超えない。
    requests_sent: int = 0
    stop_reasons: tuple[Reason, ...] = ()
    # AL-056: 送信ごとの到達。
    sends_reached: int = 0
    sends_unreached: int = 0
    unreached_specs: tuple[ProbeSpec, ...] = ()  # 1 回以上届かなかった spec（初出順・重複なし）
    # AL-058/AL-122: ラボで境界を測った回数（束の前と、束の 2 本目以降の各送信の前）
    boundary_checks: int = 0

    @property
    def all_sends_reached(self) -> bool:
        """1 回以上送り、全ての送信が対象に届いたか。偽なら「所見なし」を検査済みと読まない。"""

        return self.sends_reached > 0 and self.sends_unreached == 0


class _SendGate:
    """束の中の各送信の直前に呼ぶ判定（AL-069・AL-122）。

    停止要求・時計・リース・送信上限を `decide`（`campaign_step`）で判定し直す。束の最初の送信は
    束の前に測った境界（boundary）を使い、2 本目以降は送る直前に `measure`（ラボの境界の測定）で
    測り直す（AL-122。軽い判定で止まる場合は測らない）。一度止めたら以後は許可しない。
    許可した数を `granted`、測った回数を `measured` に数える。
    """

    def __init__(
        self,
        *,
        batch_start: CampaignProgress,
        batch_size: int,
        boundary: BoundaryStatus,
        measure: Callable[[], BoundaryStatus],
        decide: Callable[[CampaignProgress, BoundaryStatus, datetime], CampaignDecision],
        clock: Callable[[], datetime],
        cancel: Callable[[], bool],
    ) -> None:
        self._start = batch_start
        self._size = batch_size
        self._boundary = boundary
        self._measure = measure
        self._decide = decide
        self._clock = clock
        self._cancel = cancel
        self.granted = 0
        self.measured = 0
        self.stop_reasons: tuple[Reason, ...] = ()

    def __call__(self, _spec: ProbeSpec) -> bool:
        if self.stop_reasons or self.granted >= self._size:
            return False
        progress = replace(
            self._start,
            cancel_requested=self._cancel(),
            requests_sent=self._start.requests_sent + self.granted,
        )
        # 軽い判定（境界は直前の値）。止まるべきなら測らずに止める。
        decision = self._decide(progress, self._boundary, self._clock())
        if decision.should_continue and self.granted > 0:
            # 直前の送信の後に測り直す（どの 2 本の送信の間にも測定を 1 回置く）。
            self._boundary = self._measure()
            self.measured += 1
            decision = self._decide(progress, self._boundary, self._clock())
        if not decision.should_continue:
            self.stop_reasons = decision.reasons
            return False
        self.granted += 1
        return True


def run_active_campaign(
    *,
    lab: ActiveLab,
    specs: Sequence[ProbeSpec],
    limits: CampaignLimits,
    unattended_enabled: bool,
    make_ctx: Callable[[BoundaryStatus, datetime], SafetyContext],
    clock: Callable[[], datetime],
    cancel: Callable[[], bool] = lambda: False,
    lease_held: Callable[[], bool] = lambda: True,
) -> CampaignResult:
    """停止条件に達するまで、ラボの中から固定検査器を送る。確認済みの指摘だけを重複なく集める。

    1 反復 = specs を先頭から最後まで 1 巡。各束の前に、ラボの境界をいま測り、停止要求・時計・
    リースとあわせて `campaign_step` で判定する。止まるべきなら次の束は送らない。
    束の中では、各送信の直前に停止要求・時計・リース・送信上限を `campaign_step` で判定し直し
    （AL-069）、2 本目以降は境界もラボで測り直す（AL-122）。止まるべきならその送信も束の残りも
    送らない。

    AL-122: 判定に使う境界は、このラボで測った値だけ。`make_ctx` が返す文脈の `boundaries` は
    `{DYNAMIC_CONTAINER: 測った値}` に置き換え、測った値が VERIFIED でなければ必ず止める。
    登録・所有確認・ポリシーは `make_ctx` の文脈で判定する（呼び出し側が DB 等から組み立てる）。
    """

    lab = require_lab(lab)
    per_check = limits.effective_sends_per_check()
    started = clock()
    progress = CampaignProgress(
        started_at=started,
        iterations_done=0,
        requests_sent=0,
        log_bytes=0,
        cancel_requested=cancel(),
    )
    seen: set[tuple[str, str, str]] = set()
    findings: list[ActiveFinding] = []
    reached = unreached = checks = 0
    unreached_specs: dict[ProbeSpec, None] = {}
    pos = 0  # 現在の反復で次に送る spec の位置

    def decide(p: CampaignProgress, boundary: BoundaryStatus, at: datetime) -> CampaignDecision:
        # AL-122（G3-F1）: 呼び出し側の文脈の境界は使わず、このラボで測った値だけで判定する。
        ctx = replace(make_ctx(boundary, at), boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary})
        decision = campaign_step(
            p,
            ctx,
            limits,
            unattended_enabled=unattended_enabled,
            now=at,
            lease_held=lease_held(),
        )
        if boundary is not BoundaryStatus.VERIFIED and (
            decision.should_continue or Reason.BOUNDARY_NOT_VERIFIED not in decision.reasons
        ):
            # campaign_step が境界を見落とす変更があっても、測った値が VERIFIED でなければ送らない。
            return CampaignDecision(
                CampaignVerdict.STOP,
                tuple(dict.fromkeys((*decision.reasons, Reason.BOUNDARY_NOT_VERIFIED))),
            )
        return decision

    while True:
        now = clock()
        progress = replace(progress, cancel_requested=cancel())
        status = lab.boundary_status()  # 送る直前に、送るラボそのものを測る
        checks += 1
        decision = decide(progress, status, now)
        if not decision.should_continue:
            return CampaignResult(
                findings=findings,
                iterations=progress.iterations_done,
                requests_sent=progress.requests_sent,
                stop_reasons=decision.reasons,
                sends_reached=reached,
                sends_unreached=unreached,
                unreached_specs=tuple(unreached_specs),
                boundary_checks=checks,
            )
        remaining = limits.max_total_requests - progress.requests_sent  # campaign_step で > 0
        chunk = list(specs[pos : pos + min(per_check, remaining)])
        gate = _SendGate(
            batch_start=progress,
            batch_size=len(chunk),
            boundary=status,
            measure=lab.boundary_status,  # 送るラボそのものを、2 本目以降の各送信の前に測る
            decide=decide,
            clock=clock,
            cancel=cancel,
        )
        if chunk:
            out = checked_run(lab, chunk, gate)
            checks += gate.measured
            for send in out.sends:
                if send.reached:
                    reached += 1
                else:
                    unreached += 1
                    unreached_specs.setdefault(send.spec, None)
            for f in out.findings:
                key = (f.path, f.param, f.cls)
                if key not in seen:
                    seen.add(key)
                    findings.append(f)
        if gate.stop_reasons:
            # 束の途中で止まった。送った分（許可した分）だけを数え、残りは送っていない。
            return CampaignResult(
                findings=findings,
                iterations=progress.iterations_done,
                requests_sent=progress.requests_sent + gate.granted,
                stop_reasons=gate.stop_reasons,
                sends_reached=reached,
                sends_unreached=unreached,
                unreached_specs=tuple(unreached_specs),
                boundary_checks=checks,
            )
        pos += len(chunk)
        done_iteration = pos >= len(specs)
        if done_iteration:
            pos = 0
        progress = replace(
            progress,
            iterations_done=progress.iterations_done + (1 if done_iteration else 0),
            requests_sent=progress.requests_sent + gate.granted,
        )
