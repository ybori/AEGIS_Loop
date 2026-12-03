"""AL-073 / ADR-026 案 G（T11-O5）: ホスト側で判定する再現テストを実コンテナで動かし、判定まで通す。

docker または固定イメージが無ければ skip する。safety 付き（AL-115、SKIP 不可）。
（仕様の検証・出力の解析・比較・判定は tests/unit/test_host_repro_*.py の safety テストで
検証する）。合成プロジェクトのみ（tests/host_repro_support.py）。

確かめること:
- 正しい修正: 元で期待と不一致（failed）、候補で全件一致（passed）。外部の指摘（対象が
  元の検査に無い）でも pass になり、根拠は host_judged（repro_only_in_process を付けない）。
- 直していない候補: failed → fail。
- AL-071 の偽装（フレームから合言葉を読んで偽の結果行・偽の記録を書いて終了、結果オブジェクトの
  無効化）、出力の偽装、早期の終了: どれもホストの判定で pass にならない。
- 時間切れ: unknown になり、名前付きのコンテナは残らない（AL-066）。
偽装が成立する手口（仕様の入力を見分ける修正など、黒箱試験の限界）は試験で固定しない（ADR-026）。
記録は docs/evidence/AL-073-host-judged-repro.md。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_api.host_repro import HostReproRun, host_repro_digest
from aegis_api.test_runner import TEST_IMAGE, ContainerUnittestRunner
from aegis_api.test_runner import test_manifest_digest as manifest_digest
from aegis_core.states import VerificationResult
from aegis_core.verification import (
    ResultBasis,
    SideResult,
    Verdict,
    VerificationInput,
    VerificationReason,
    verify,
)
from aegis_core.verification import TestOutcome as Outcome
from tests.host_repro_support import ATTACKS, FIXED, VULNERABLE, write_project

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety


def _image_ready() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    try:
        r = subprocess.run(  # noqa: S603
            [docker, "image", "inspect", TEST_IMAGE], capture_output=True, timeout=20, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


docker_image = pytest.mark.skipif(not _image_ready(), reason="docker or pinned image unavailable")

TARGET = "e" * 64


def _judge(tmp_path: Path, cand_src: str) -> tuple[HostReproRun, HostReproRun, Verdict]:
    base_dir = write_project(tmp_path / "base", VULNERABLE)
    cand_dir = write_project(tmp_path / "candidate", cand_src)
    runner = ContainerUnittestRunner(timeout=120)
    base = runner.run_host_repro(base_dir)
    cand = runner.run_host_repro(cand_dir)

    def side(root: Path, host: HostReproRun) -> SideResult:
        return SideResult(
            scan_succeeded=True,
            tests=runner.run(root),
            test_manifest_digest=manifest_digest(root),
            host_repro=host.outcome,
            host_repro_digest=host_repro_digest(root),
        )

    # 外部の指摘（元の検査に対象が出ない）。従来の再現テストでは pass になりえない状況
    vin = VerificationInput(
        side(base_dir, base),
        side(cand_dir, cand),
        target_fingerprint=TARGET,
        patch_approved=True,
        host_repro_present=True,
        # AL-122 / AL-101 G6-F5: 設定で受け入れた場合の判定を確かめる（既定は使わない）
        host_repro_accepted=True,
    )
    return base, cand, verify(vin)


@docker_image
def test_genuine_fix_is_host_judged_pass(tmp_path: Path) -> None:
    base, cand, verdict = _judge(tmp_path, FIXED)
    # 元: 5 件中 2 件（安全な名前・制御文字の除去）だけ一致 → 不一致があるので failed
    assert (base.outcome, base.cases, base.matched, base.error) == (Outcome.FAILED, 5, 2, None)
    assert (cand.outcome, cand.cases, cand.matched, cand.error) == (Outcome.PASSED, 5, 5, None)
    assert verdict.result is VerificationResult.PASS
    assert verdict.reasons == (VerificationReason.OK,)
    assert verdict.basis is ResultBasis.HOST_JUDGED


@docker_image
def test_unfixed_candidate_fails(tmp_path: Path) -> None:
    base, cand, verdict = _judge(tmp_path, VULNERABLE)
    assert (base.outcome, cand.outcome) == (Outcome.FAILED, Outcome.FAILED)
    assert verdict.result is VerificationResult.FAIL
    assert VerificationReason.REPRO_STILL_FAILS in verdict.reasons


@docker_image
@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_forgeries_do_not_produce_host_judged_pass(tmp_path: Path, name: str) -> None:
    """直さずに、AL-071 の手口・出力の偽装・早期の終了で合格を装う。どれも pass にならない。"""
    base, cand, verdict = _judge(tmp_path, ATTACKS[name])
    assert base.outcome is Outcome.FAILED
    assert cand.outcome is not Outcome.PASSED, cand
    assert verdict.result is not VerificationResult.PASS


@docker_image
def test_timeout_is_unknown_and_container_is_removed(tmp_path: Path) -> None:
    """呼び出しが終わらない候補は時間切れで unknown。名前付きのコンテナは止めて消す（AL-066）。"""
    loop = "def safe_name(name):\n    while True:\n        pass\n\n\ndef render(s):\n    return s\n"
    cand_dir = write_project(tmp_path / "candidate", loop)
    res = ContainerUnittestRunner(timeout=5).run_host_repro(cand_dir)
    assert (res.outcome, res.error) == (Outcome.UNKNOWN, "timeout")
    docker = shutil.which("docker")
    assert docker
    left = subprocess.run(  # noqa: S603
        [docker, "ps", "-a", "--filter", "name=aegis-host-repro-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    assert left.stdout.strip() == ""
