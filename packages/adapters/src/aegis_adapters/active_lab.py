"""能動検査の送信元を「境界を測った隔離ラボ」に結び付ける型（AL-058 / ADR-012, ADR-024）。

AL-054 M-1: 以前の連続検査・無人実行・再検証は任意の `base_url` と、宛先と無関係な境界の
コールバック `boundary_status` を受け取り、検査器の既定値は同じプロセス（ホストの網）から送る
`run_active_probes` だった。境界を測ったラボとは別の宛先へ、ホストから攻撃ペイロードを送れた。

いまは呼び出し側が渡すのは **ラボのオブジェクト 1 つ** だけで、境界の測定（`boundary_status`）と
送信（`run_probes`）は同じラボから行う。宛先 URL は引数に無く、ラボが自分の対象から組み立てる。
製品の実装は `aegis_api.boundary_check.AppLab`（`docker_app_lab` が起動した
`--network none` の対象と、その netns に参加する検査器）。同じプロセスから送る実装は
テスト専用（tests/ 配下）で、製品の既定値にしない。

AL-069: ラボは各送信の直前に呼び出し側の `may_send(spec)` を問い、偽なら残りを送らない
（停止要求・時間・ポリシー失効・リース・送信上限を送信ごとに反映する）。`checked_run` が問い合わせを
包み、許可は渡した束の範囲（同じ spec は渡した数まで）に限り、一度拒否したら以後は許可しない。
結果に許可していない送信があれば LabContractError（問い合わせを無視するラボを使わせない）。
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence
from typing import Protocol, runtime_checkable

from aegis_core.safety import BoundaryStatus

from .active_tester import ActiveRunResult, ProbeSpec

# 送信の直前に呼ぶ判定。真なら送ってよい、偽ならその spec も残りも送らない。
SendGate = Callable[[ProbeSpec], bool]


@runtime_checkable
class ActiveLab(Protocol):
    """境界を測った隔離ラボ。送信はこのラボの中から、このラボの対象へだけ行う。"""

    def boundary_status(self) -> BoundaryStatus:
        """このラボ（この対象の netns）の隔離境界をいま測った結果。"""
        ...

    def run_probes(self, specs: Sequence[ProbeSpec], *, may_send: SendGate) -> ActiveRunResult:
        """このラボの対象へ固定検査器を送り、確認済み所見と送信ごとの到達を返す。

        各送信の直前に may_send(spec) を呼び、偽ならその spec も残りも送らずに返す（AL-069）。
        送っていない spec は結果の sends にも所見にも載せない。
        """
        ...


class LabBoundaryNotVerifiedError(RuntimeError):
    """送信の直前に測ったラボの境界が VERIFIED でない（送らない。合格にもしない）。"""


class LabContractError(RuntimeError):
    """ラボの結果が約束に反する（渡していない spec の送信・渡した数を超える送信・到達の欠落）。"""


def require_lab(lab: object) -> ActiveLab:
    """ラボの型を実行時にも確かめる（URL 文字列やコールバックを渡させない）。"""

    if isinstance(lab, str) or not isinstance(lab, ActiveLab):
        raise TypeError("an isolated lab object (boundary_status + run_probes) is required")
    return lab


def checked_run(
    lab: ActiveLab, specs: Sequence[ProbeSpec], may_send: SendGate | None = None
) -> ActiveRunResult:
    """ラボで送り、結果が許可した送信の範囲に収まることを確かめる。

    may_send（上流の判定。無ければ常に許可）は、ラボが各送信の直前に問う判定を包んで渡す:
    - 渡した specs に無い spec、または渡した数を超える同じ spec の問い合わせは LabContractError。
    - 一度拒否したら、以後の問い合わせは上流に問わずに拒否する（止まったら再開しない）。
    結果の sends は、許可した送信の範囲（同じ spec は許可した数まで）でなければ LabContractError
    （問い合わせを無視して送った・拒否された送信を報告した）。送信上限の判定を壊さないため。
    到達の有無を返さない結果（所見のリストだけ）は受け付けない（AL-056: 「届かなかった」と
    「所見なし」を区別できないため）。
    """

    allowed = Counter(specs)
    granted: Counter[ProbeSpec] = Counter()
    closed = False

    def gate(spec: ProbeSpec) -> bool:
        nonlocal closed
        if granted[spec] >= allowed[spec]:
            closed = True
            raise LabContractError("lab asked to send a spec outside the requested batch")
        if closed:
            return False
        if may_send is not None and not may_send(spec):
            closed = True
            return False
        granted[spec] += 1
        return True

    out = lab.run_probes(specs, may_send=gate)
    if not isinstance(out, ActiveRunResult):
        raise TypeError("lab.run_probes must return an ActiveRunResult (with per-send reach)")
    if Counter(s.spec for s in out.sends) - granted:
        raise LabContractError("lab reported sends that were not permitted")
    return out
