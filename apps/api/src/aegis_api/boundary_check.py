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


# コンテナ内で境界が守られている時だけ出すマーカー。守られていない時は別マーカー。
# どちらも出ない（OOM kill・コマンド不在・DNS エラー等でコンテナが途中終了）場合は、
# 「到達不可を確認できた」とはみなさず不合格にする（AL-030 F2）。
_OK = "AEGIS_OK_BOUNDARY_HELD"
_BAD = "AEGIS_FAIL_BOUNDARY_BREACHED"


def _probe(runner: DockerRunner, name: ProbeName, test_cmd: str) -> ProbeResult:
    """busybox 内で test_cmd を実行。

    test_cmd は「境界違反（到達/書込/root）が成功したら真」を返すコマンド。
    真なら _BAD、偽なら _OK を echo する。_OK が出力にあり _BAD が無いときだけ合格。
    出力が得られない（途中終了）場合は不合格（境界を確認できていない）。
    """

    shell = f"if {test_cmd}; then echo {_BAD}; else echo {_OK}; fi"
    try:
        proc = runner.run([PROBE_IMAGE, "sh", "-c", shell])
    except subprocess.TimeoutExpired:
        return ProbeResult(name, passed=False, detail="probe timed out")
    out = proc.stdout
    passed = _OK in out and _BAD not in out
    detail = f"rc={proc.returncode}"
    if not passed and _BAD not in out:
        detail += " (no marker; container may have exited before completing)"
    return ProbeResult(name, passed=passed, detail=detail)


def check_static_container_boundary(runner: DockerRunner) -> BoundaryReport:
    results = [
        # 各 test_cmd は「境界違反が成功したら真」。真＝違反なので不合格。
        _probe(runner, ProbeName.NO_EXTERNAL_NETWORK, "wget -T3 -q -O- http://example.com"),
        _probe(runner, ProbeName.NO_HOST_LOOPBACK, "wget -T3 -q -O- http://host.docker.internal"),
        _probe(
            runner,
            ProbeName.NO_CLOUD_METADATA,
            "wget -T3 -q -O- http://169.254.169.254/latest/meta-data/",
        ),
        # 読み取り専用 FS: ルートへ書けてしまうなら違反
        _probe(runner, ProbeName.READONLY_INPUT, "touch /probe_write 2>/dev/null"),
        # 権限昇格: root（id -u == 0）なら違反
        _probe(runner, ProbeName.DROPPED_PRIVILEGES, 'test "$(id -u)" = 0'),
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
