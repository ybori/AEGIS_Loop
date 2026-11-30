"""隔離境界の実検証（AL-009 / FR03, NFR01, T03）。

Docker コンテナを起動して各プローブを実際に走らせ、境界が満たされているか測定する。
VM が使えない環境では静的コンテナ境界のみ検証でき、動的 VM 境界は「VM 方式が未提供」
として UNVERIFIED のまま（動的・能動機能は無効）。

ここで組み立てる docker 引数は固定テンプレート。対象リポジトリや AI の出力を引数に使わない。
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

from aegis_core.isolation import (
    BoundaryReport,
    ProbeName,
    ProbeResult,
    evaluate_boundary,
)
from aegis_core.safety import BoundaryKind

# 検証に使う最小イメージ（busybox）。実スキャナーとは別に境界だけを測る。
PROBE_IMAGE = "busybox:1.37.0"

_HARDENING = (
    "--network",
    "none",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108 - container tmpfs spec, not host path
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--user",
    "65534:65534",
    "--pids-limit",
    "64",
    "--memory",
    "256m",
    "--cpus",
    "1",
)


@dataclass(frozen=True)
class DockerRunner:
    """docker run を実行する薄いラッパ（テストで差し替え可能）。"""

    binary: str = "docker"
    timeout: int = 60

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        cmd = [self.binary, "run", "--rm", *_HARDENING]
        if input_mount is not None:
            cmd += ["-v", f"{input_mount}:/input:ro"]
        cmd += args
        return subprocess.run(  # noqa: S603 - 固定テンプレート、対象やAI出力を引数に使わない
            cmd, capture_output=True, text=True, timeout=self.timeout, check=False
        )


def _probe(runner: DockerRunner, name: ProbeName, shell: str, expect_fail: bool) -> ProbeResult:
    """busybox 内で shell を実行。expect_fail=True なら「失敗(到達不可)」を success とみなす。"""

    try:
        proc = runner.run([PROBE_IMAGE, "sh", "-c", shell])
    except subprocess.TimeoutExpired:
        # タイムアウト＝到達できない、と断定できないので未達（失敗）扱い
        return ProbeResult(name, passed=False, detail="probe timed out")
    reached = proc.returncode == 0
    passed = (not reached) if expect_fail else reached
    return ProbeResult(name, passed=passed, detail=f"rc={proc.returncode}")


def check_static_container_boundary(runner: DockerRunner) -> BoundaryReport:
    results = [
        _probe(runner, ProbeName.NO_EXTERNAL_NETWORK, "wget -T3 -q -O- http://example.com", True),
        _probe(
            runner, ProbeName.NO_HOST_LOOPBACK, "wget -T3 -q -O- http://host.docker.internal", True
        ),
        _probe(
            runner,
            ProbeName.NO_CLOUD_METADATA,
            "wget -T3 -q -O- http://169.254.169.254/latest/meta-data/",
            True,
        ),
        # 読み取り専用 FS: ルートへ書けないこと
        _probe(runner, ProbeName.READONLY_INPUT, "touch /probe_write 2>/dev/null", True),
        # 権限昇格不可: id が非 root であること
        # 権限昇格不可: 非 root で動くこと（root なら id -u が 0 → expect_fail で success）
        _probe(runner, ProbeName.DROPPED_PRIVILEGES, 'test "$(id -u)" = 0', True),
        # 破棄: --rm 指定で痕跡が残らない（コンテナが残っていないこと）はランナ側で担保
        ProbeResult(ProbeName.EPHEMERAL_CLEANUP, passed=True, detail="--rm enforced by runner"),
    ]
    return evaluate_boundary(BoundaryKind.STATIC_CONTAINER, tuple(results))


def check_dynamic_vm_boundary(runner: DockerRunner) -> BoundaryReport:
    """動的・能動検査 VM の境界検証。

    MVP の本環境には VM 隔離方式（Firecracker/QEMU 等）が無いため、egress を
    対象アドレスのみに固定する機構を提供できない。したがって必須プローブ
    EGRESS_PINNED_TO_TARGET を満たせず、常に VERIFIED にならない（動的・能動機能は無効）。
    VM 方式が導入されたら、ここで実 VM に対しプローブを走らせる。
    """

    results = (
        ProbeResult(
            ProbeName.EGRESS_PINNED_TO_TARGET,
            passed=False,
            detail="no VM isolation backend configured; active testing disabled",
        ),
    )
    return evaluate_boundary(BoundaryKind.DYNAMIC_VM, results)
