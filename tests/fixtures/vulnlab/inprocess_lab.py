"""テスト専用: 同じプロセス（ホストの網）から送る代役のラボ（AL-058）。

製品の能動検査は `aegis_api.boundary_check.AppLab`（`--network none` の対象と、その netns に参加する
検査器）からだけ送る。ここは Docker を使わない単体・結合テストで、ループバックの合成アプリ
（VulnLab）に対してループ制御・判定・到達の記録を確かめるための代役。製品コードからは
import しない
（tests/ 配下にだけ置く）。宛先は 127.0.0.1 に限り、それ以外の URL はコンストラクタで拒否する。

境界は実際には測れないため、`boundary` に渡した関数の値をそのまま返す
（テストが VERIFIED や FAILED を与える）。
送信の記録（`sent`）と境界の問い合わせ回数（`boundary_calls`）を残す。
AL-069: 各送信の直前に呼び出し側の `may_send(spec)` を問い、偽なら残りを送らない。`sent` は
許可された（実際に送った）spec だけ（渡された束ではない）。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from aegis_adapters.active_tester import ActiveRunResult, ProbeSpec, run_active_probes
from aegis_core.safety import BoundaryStatus


def _verified() -> BoundaryStatus:
    return BoundaryStatus.VERIFIED


@dataclass
class InProcessTestLab:
    """テスト専用の代役ラボ。ループバックの base_url にだけ、同じプロセスから送る。"""

    base_url: str
    boundary: Callable[[], BoundaryStatus] = _verified
    sent: list[ProbeSpec] = field(default_factory=list)
    boundary_calls: int = 0

    def __post_init__(self) -> None:
        u = urlsplit(self.base_url)
        if u.scheme != "http" or u.hostname != "127.0.0.1":
            raise ValueError("test-only lab targets 127.0.0.1 only")

    def boundary_status(self) -> BoundaryStatus:
        self.boundary_calls += 1
        return self.boundary()

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        def gate(spec: ProbeSpec) -> bool:
            ok = may_send(spec)
            if ok:
                self.sent.append(spec)
            return ok

        return run_active_probes(self.base_url, specs, may_send=gate)
