"""能動検査の送信元を「境界を測った隔離ラボ」に結び付ける型（AL-058 / ADR-012, ADR-024）。

AL-054 M-1: 以前の連続検査・無人実行・再検証は任意の `base_url` と、宛先と無関係な境界の
コールバック `boundary_status` を受け取り、検査器の既定値は同じプロセス（ホストの網）から送る
`run_active_probes` だった。境界を測ったラボとは別の宛先へ、ホストから攻撃ペイロードを送れた。

いまは呼び出し側が渡すのは **ラボのオブジェクト 1 つ** だけで、境界の測定（`boundary_status`）と
送信（`run_probes`）は同じラボから行う。宛先 URL は引数に無く、ラボが自分の対象から組み立てる。
製品の実装は `aegis_api.boundary_check.AppLab`（`docker_app_lab` が起動した
`--network none` の対象と、その netns に参加する検査器）。同じプロセスから送る実装は
テスト専用（tests/ 配下）で、製品の既定値にしない。
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from aegis_core.safety import BoundaryStatus

from .active_tester import ActiveRunResult, ProbeSpec


@runtime_checkable
class ActiveLab(Protocol):
    """境界を測った隔離ラボ。送信はこのラボの中から、このラボの対象へだけ行う。"""

    def boundary_status(self) -> BoundaryStatus:
        """このラボ（この対象の netns）の隔離境界をいま測った結果。"""
        ...

    def run_probes(self, specs: Sequence[ProbeSpec]) -> ActiveRunResult:
        """このラボの対象へ固定検査器を送り、確認済み所見と送信ごとの到達を返す。"""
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


def checked_run(lab: ActiveLab, specs: Sequence[ProbeSpec]) -> ActiveRunResult:
    """ラボで送り、結果が渡した specs の範囲に収まることを確かめる。

    到達の有無を返さない結果（所見のリストだけ）は受け付けない（AL-056: 「届かなかった」と
    「所見なし」を区別できないため）。渡していない spec の送信や、渡した数を超える送信は
    送信上限の判定を壊すため LabContractError にする。
    """

    out = lab.run_probes(specs)
    if not isinstance(out, ActiveRunResult):
        raise TypeError("lab.run_probes must return an ActiveRunResult (with per-send reach)")
    allowed = set(specs)
    if len(out.sends) > len(specs) or any(s.spec not in allowed for s in out.sends):
        raise LabContractError("lab reported sends outside the requested specs")
    return out
