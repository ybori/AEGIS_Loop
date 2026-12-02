"""能動検査での修正の再検証の実測（AL-037 / ADR-020）。

合成アプリの「脆弱版」を修正前、「修正後の双子」（同じ path で安全版を返す）を修正後に見立て、
同じプローブを両方に再生する。修正前に悪用が成立し、修正後は成立せず、新たな悪用も無く、
両側とも全ての送信が対象に届いたときだけ PASS になることを確かめる
（AL-056: 届かない対象は UNKNOWN）。
"""

from __future__ import annotations

import socket
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab  # noqa: E402

from aegis_adapters.active_reverify import probe_manifest_digest, reverify_active_fix  # noqa: E402
from aegis_adapters.active_tester import (  # noqa: E402
    ActiveFinding,
    ActiveRunResult,
    ProbeSend,
    ProbeSpec,
    run_active_probes,
    run_active_tester,
)
from aegis_core.states import VerificationResult  # noqa: E402
from aegis_core.verification import VerificationReason  # noqa: E402

pytestmark = pytest.mark.safety

KEY = ("/xss_vuln", "q", "reflected-xss")
XSS = ProbeSpec(*KEY)
SQLI = ProbeSpec("/sqli_vuln", "id", "sql-injection")


@contextmanager
def closed_port_url() -> Iterator[str]:
    """bind だけして listen しないソケット。保持している間、接続は必ず拒否される。"""

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    try:
        yield f"http://127.0.0.1:{s.getsockname()[1]}"
    finally:
        s.close()


def test_fail_when_still_exploitable_after_fix() -> None:
    # 修正後も同じ脆弱な対象なら「まだ悪用可」で FAIL。
    with VulnLab() as app:
        v = reverify_active_fix(
            target_key=("/xss_vuln", "q", "reflected-xss"),
            specs=[XSS],
            baseline_url=app.base_url,
            candidate_url=app.base_url,
            patch_approved=True,
        )
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.REPRO_STILL_FAILS in v.reasons


def test_pass_when_candidate_is_patched_twin() -> None:
    # 修正後を「修正後の双子」（同じ path で安全版）で近似し、同じプローブを同じ path に再生する。
    # AL-056 以前は path の異なる安全版に別のプローブを当て、共通のダイジェストを両側に渡していた
    # （比較が成立しない書き方）。いまは両側で実際に再生したプローブからダイジェストを計算する。
    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_url=before.base_url,
            candidate_url=after.base_url,
            patch_approved=True,
        )
    assert v.result is VerificationResult.PASS
    assert v.reasons == (VerificationReason.OK,)


def test_digest_is_order_independent() -> None:
    a = [ProbeSpec("/a", "q", "reflected-xss"), ProbeSpec("/b", "id", "sql-injection")]
    assert probe_manifest_digest(a) == probe_manifest_digest(a[::-1])
    assert probe_manifest_digest(a) != probe_manifest_digest([a[0]])


# --- AL-056: 到達できない対象を合格にしない -------------------------------------------------


def test_candidate_unreachable_is_not_pass() -> None:
    # 修正前は悪用が成立、修正後は接続拒否。AL-056 以前は「所見なし」= PASS だった。
    with VulnLab() as app, closed_port_url() as closed:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_url=app.base_url,
            candidate_url=closed,
            patch_approved=True,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons


def test_baseline_unreachable_is_not_pass() -> None:
    with VulnLab(patched=True) as after, closed_port_url() as closed:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_url=closed,
            candidate_url=after.base_url,
            patch_approved=True,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.BASELINE_UNREACHABLE in v.reasons


def test_both_unreachable_is_not_pass() -> None:
    with closed_port_url() as a, closed_port_url() as b:
        v = reverify_active_fix(
            target_key=KEY, specs=[XSS], baseline_url=a, candidate_url=b, patch_approved=True
        )
    assert v.result is VerificationResult.UNKNOWN
    assert {
        VerificationReason.BASELINE_UNREACHABLE,
        VerificationReason.CANDIDATE_UNREACHABLE,
    } <= set(v.reasons)


def _partial_tester(drop_reach_on: str) -> object:
    """実際の検査器を使い、指定した URL では 2 本目の送信を「応答なし」に差し替える代役。"""

    def tester(url: str, specs: Sequence[ProbeSpec]) -> ActiveRunResult:
        res = run_active_probes(url, specs)
        if url != drop_reach_on:
            return res
        sends = tuple(
            ProbeSend(s.spec, reached=False) if i == 1 else s for i, s in enumerate(res.sends)
        )
        return ActiveRunResult(findings=res.findings, sends=sends)

    return tester


def test_partial_reachability_on_candidate_is_not_pass() -> None:
    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_url=before.base_url,
            candidate_url=after.base_url,
            patch_approved=True,
            tester=_partial_tester(after.base_url),  # type: ignore[arg-type]
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons


def test_partial_reachability_on_baseline_is_not_pass() -> None:
    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_url=before.base_url,
            candidate_url=after.base_url,
            patch_approved=True,
            tester=_partial_tester(before.base_url),  # type: ignore[arg-type]
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.BASELINE_UNREACHABLE in v.reasons


def test_different_replayed_probes_are_not_pass() -> None:
    # 修正後の側だけ 1 本少なく再生する検査器。各側で実際に再生したプローブからダイジェストを
    # 計算するので、不一致を検出できる（AL-056 以前は同じ値を両側に渡しており常に一致した）。
    with VulnLab() as before, VulnLab(patched=True) as after:

        def tester(url: str, specs: Sequence[ProbeSpec]) -> ActiveRunResult:
            return run_active_probes(url, specs[:1] if url == after.base_url else specs)

        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_url=before.base_url,
            candidate_url=after.base_url,
            patch_approved=True,
            tester=tester,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.REPRO_MANIFEST_MISMATCH in v.reasons


def test_side_with_no_probes_sent_is_not_pass() -> None:
    # 修正後に 1 本も送らない（例: 全て未対応のクラスに差し替え）。所見なしでも PASS にしない。
    with VulnLab() as before, VulnLab(patched=True) as after:

        def tester(url: str, specs: Sequence[ProbeSpec]) -> ActiveRunResult:
            return run_active_probes(url, [] if url == after.base_url else specs)

        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS],
            baseline_url=before.base_url,
            candidate_url=after.base_url,
            patch_approved=True,
            tester=tester,
        )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.NO_PROBES_REPLAYED in v.reasons


def test_tester_without_reach_info_is_rejected() -> None:
    # 所見のリストだけを返す検査器（到達の有無が分からない）は再検証に使えない。
    with VulnLab() as before, VulnLab(patched=True) as after:

        def legacy(url: str, specs: Sequence[ProbeSpec]) -> list[ActiveFinding]:
            return run_active_tester(url, specs)

        with pytest.raises(TypeError):
            reverify_active_fix(
                target_key=KEY,
                specs=[XSS],
                baseline_url=before.base_url,
                candidate_url=after.base_url,
                patch_approved=True,
                tester=legacy,  # type: ignore[arg-type]
            )


def test_still_exploitable_with_partial_reach_stays_fail() -> None:
    # 届いた送信で悪用が成立したなら、一部に届かなくても確定的な不合格（FAIL）のまま。
    with VulnLab() as app:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_url=app.base_url,
            candidate_url=app.base_url + "/",  # 同じ対象。2 本目だけ応答なしに差し替える
            patch_approved=True,
            tester=_partial_tester(app.base_url + "/"),  # type: ignore[arg-type]
        )
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.REPRO_STILL_FAILS in v.reasons
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons
