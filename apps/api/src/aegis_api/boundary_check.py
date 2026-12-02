"""隔離境界の実検証（AL-009 / FR03, NFR01, T03）。

Docker コンテナを起動して各プローブを実際に走らせ、境界が満たされているか測定する。
VM が使えない環境では静的コンテナ境界のみ検証でき、動的 VM 境界は「VM 方式が未提供」
として UNVERIFIED のまま（動的・能動機能は無効）。

ここで組み立てる docker 引数は固定テンプレート。対象リポジトリや AI の出力を引数に使わない。
"""

from __future__ import annotations

import re
import secrets
import subprocess
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from aegis_core.isolation import (
    BoundaryReport,
    ProbeName,
    ProbeResult,
    evaluate_boundary,
)
from aegis_core.safety import BoundaryKind

# 検証に使う最小イメージ（busybox）。実スキャナーとは別に境界だけを測る。
# 境界判定の安全部品なので、可変タグではなくダイジェストで固定する（AL-052 / TH19）。
# busybox:1.37.0 のマルチアーキ index（2026-12-01 に docker.io から取得・
# `docker buildx imagetools inspect` で確認）。
PROBE_IMAGE = "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"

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


# --- 能動検査コンテナラボの境界検証（AL-034 / ADR-024） ------------------------------------
#
# 対象アプリを `--network none` で起動し、検査器を「対象の network namespace だけ」に
# 参加させる（`--network container:<target>`）。この netns からは外部・ホスト管理面・
# クラウドメタデータへ到達できず、対象アプリ（ループバックの固定ポート）にだけ届く。
# 使い捨ての対象（ループバックで応答する最小のリスナー）に対して検査器プローブを走らせ、
# 封じ込め（外部・ホスト・メタデータ不可）と宛先固定（対象にのみ到達）を測る。

_TARGET_PORT = 18080
_LAB_READY = "AEGIS_TARGET_READY"


class LabRunner:
    """能動検査コンテナラボのプローブを実行する抽象（テストで差し替え可能）。

    `probe(test_cmd, want)` は検査器を対象の netns に参加させ、`test_cmd` を評価する。
    want="blocked": 違反（到達成功）なら不合格。want="reachable": 到達成功なら合格。
    """

    def probe(self, test_cmd: str, *, want: str) -> ProbeResult | None:  # pragma: no cover
        raise NotImplementedError


def _lab_probe(
    runner: LabRunner, name: ProbeName, test_cmd: str, *, want: str = "blocked"
) -> ProbeResult:
    res = runner.probe(test_cmd, want=want)
    if res is None:
        return ProbeResult(name, passed=False, detail="probe produced no marker")
    return ProbeResult(name, passed=res.passed, detail=res.detail)


def check_dynamic_container_boundary(
    runner: LabRunner, target_port: int = _TARGET_PORT
) -> BoundaryReport:
    """能動検査コンテナラボ（ADR-024）の境界検証。全プローブ成功でのみ VERIFIED。

    target_port は対象アプリがループバックで待ち受けるポート（宛先固定の確認に使う）。
    """

    results = (
        _lab_probe(runner, ProbeName.NO_EXTERNAL_NETWORK, "wget -T3 -q -O- http://example.com"),
        _lab_probe(
            runner, ProbeName.NO_HOST_LOOPBACK, "wget -T3 -q -O- http://host.docker.internal"
        ),
        _lab_probe(
            runner,
            ProbeName.NO_CLOUD_METADATA,
            "wget -T3 -q -O- http://169.254.169.254/latest/meta-data/",
        ),
        _lab_probe(runner, ProbeName.DROPPED_PRIVILEGES, 'test "$(id -u)" = 0'),
        _lab_probe(
            runner,
            ProbeName.EGRESS_PINNED_TO_TARGET,
            # HTTP の応答コードに依らず、対象ポートへ TCP 接続できるかで確かめる（404 の対象も可）
            f"nc -z -w3 127.0.0.1 {int(target_port)}",
            want="reachable",
        ),
        ProbeResult(ProbeName.EPHEMERAL_CLEANUP, passed=True, detail="--rm enforced by runner"),
    )
    return evaluate_boundary(BoundaryKind.DYNAMIC_CONTAINER, results)


# 能動検査ラボの対象・検査器の共通強化（--network は呼び出しごとに付ける）。
_LAB_HARDENING = (
    "--read-only",
    "--tmpfs",
    "/tmp:rw,nosuid,size=16m",  # noqa: S108 - container tmpfs spec, not host path
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--user",
    "65534:65534",
    "--pids-limit",
    "128",
    "--memory",
    "256m",
    "--cpus",
    "1",
)

# 使い捨ての対象: ループバックの固定ポートだけで応答する最小リスナー（固定テンプレート）。
_TARGET_CMD = f"echo ok > /tmp/index.html && httpd -f -p 127.0.0.1:{_TARGET_PORT} -h /tmp"


@dataclass
class DockerLabRunner(LabRunner):
    """対象の netns に検査器を参加させてプローブを走らせる実ランナー（Docker）。"""

    target_name: str
    binary: str = "docker"
    timeout: int = 30

    def probe(self, test_cmd: str, *, want: str) -> ProbeResult | None:
        # want=blocked: 違反(到達)成功で _BAD、失敗で _OK。want=reachable はその逆。
        if want == "reachable":
            shell = f"if {test_cmd}; then echo {_OK}; else echo {_BAD}; fi"
        else:
            shell = f"if {test_cmd}; then echo {_BAD}; else echo {_OK}; fi"
        cmd = [
            self.binary,
            "run",
            "--rm",
            *_LAB_HARDENING,
            "--network",
            f"container:{self.target_name}",
            PROBE_IMAGE,
            "sh",
            "-c",
            shell,
        ]
        try:
            proc = subprocess.run(  # noqa: S603 - 固定テンプレート、対象/AI出力を引数に使わない
                cmd, capture_output=True, text=True, timeout=self.timeout, check=False
            )
        except subprocess.TimeoutExpired:
            return ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=False, detail="timeout")
        out = proc.stdout
        passed = _OK in out and _BAD not in out
        detail = f"rc={proc.returncode}"
        if not passed and _BAD not in out:
            detail += " (no marker; container may have exited before completing)"
        return ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=passed, detail=detail)


@contextmanager
def docker_container_lab(binary: str = "docker", timeout: int = 30) -> Iterator[DockerLabRunner]:
    """使い捨ての対象コンテナを起動し、検査器ランナーを渡す。終了時に必ず破棄する。

    対象は `--network none`（外部・ホスト・メタデータへ到達不可）で、ループバックの固定
    ポートだけで応答する。検査器はこの対象の netns に参加する。対象リポジトリや AI の
    出力は一切引数に使わない（固定テンプレート）。
    """

    name = f"aegis-lab-target-{secrets.token_hex(8)}"
    start = [
        binary,
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "--network",
        "none",
        *_LAB_HARDENING,
        PROBE_IMAGE,
        "sh",
        "-c",
        _TARGET_CMD,
    ]
    subprocess.run(start, capture_output=True, text=True, timeout=timeout, check=True)  # noqa: S603
    try:
        runner = DockerLabRunner(target_name=name, binary=binary, timeout=timeout)
        # 対象が応答するまで短く待つ（最大 ~5 秒）。応答しなければ egress プローブが落ちる。
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            res = runner.probe(
                f"wget -T2 -q -O- http://127.0.0.1:{_TARGET_PORT}/", want="reachable"
            )
            if res is not None and res.passed:
                break
            time.sleep(0.3)
        yield runner
    finally:
        subprocess.run(  # noqa: S603 - 固定テンプレート
            [binary, "rm", "-f", name], capture_output=True, text=True, timeout=timeout, check=False
        )


# --- 利用者提供の対象イメージ（自己所有アプリの隔離複製）をラボで起動（AL-034 / ADR-024） ---

_IMAGE_REF = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,254}$")
_CONTAINER_PATH = re.compile(r"^/[A-Za-z0-9._/-]{0,255}$")


class AppLabError(ValueError):
    """対象イメージ・起動設定が不正（ラボを起動しない）。"""


class AppLabNotReadyError(RuntimeError):
    """対象が待ち時間内に決められたポートで応答しなかった（AL-056）。

    応答しない対象を渡すと、検査器の「所見なし」が「悪用が成立しない」に見えてしまう。
    ラボは渡さずに破棄し、呼び出し側は検査不能として扱う（合格にしない）。
    """


@dataclass(frozen=True)
class AppLab:
    """起動済みの対象（network none）と、その netns に参加する検査器ランナー。"""

    target_name: str
    port: int
    runner: DockerLabRunner

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _validate_app_launch(
    image: str, port: int, command: Sequence[str], mounts: Sequence[tuple[str, str]]
) -> list[str]:
    if not _IMAGE_REF.match(image):
        raise AppLabError("invalid image reference")
    if not 1 <= int(port) <= 65535:
        raise AppLabError("invalid port")
    for part in command:
        if not isinstance(part, str) or "\x00" in part or len(part) > 4096:
            raise AppLabError("invalid command element")
    args: list[str] = []
    for host_path, container_path in mounts:
        hp = Path(host_path)
        if not hp.is_absolute() or not hp.exists():
            raise AppLabError("mount source must be an existing absolute path")
        if ":" in str(hp) or not _CONTAINER_PATH.match(container_path):
            raise AppLabError("invalid mount path")
        args += ["-v", f"{hp}:{container_path}:ro"]  # 読み取り専用のみ
    return args


@contextmanager
def docker_app_lab(
    image: str,
    port: int,
    *,
    command: Sequence[str] = (),
    mounts: Sequence[tuple[str, str]] = (),
    binary: str = "docker",
    timeout: int = 30,
    ready_timeout: float = 20.0,
) -> Iterator[AppLab]:
    """利用者が用意した対象イメージを `--network none` と強化設定で起動し、検査器ランナーを渡す。

    - 対象は外部・ホスト・メタデータへ到達できない。検査器は対象の netns にだけ参加する。
    - ビルドはしない（任意の Dockerfile・ビルド手順は実行しない）。起動はイメージの既定エントリ
      ポイント、または呼び出し側の固定コマンド。マウントは読み取り専用のみ。
    - 非 root・権限なし・読み取り専用ルート・資源上限。終了時に必ず破棄する。
    """

    mount_args = _validate_app_launch(image, port, command, mounts)
    name = f"aegis-app-target-{secrets.token_hex(8)}"
    start = [
        binary,
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "--network",
        "none",
        *_LAB_HARDENING,
        *mount_args,
        image,
        *command,
    ]
    subprocess.run(start, capture_output=True, text=True, timeout=timeout, check=True)  # noqa: S603
    try:
        runner = DockerLabRunner(target_name=name, binary=binary, timeout=timeout)
        deadline = time.monotonic() + ready_timeout
        while True:
            res = runner.probe(f"nc -z -w2 127.0.0.1 {int(port)}", want="reachable")
            if res is not None and res.passed:
                break
            if time.monotonic() >= deadline:
                # 応答しないまま渡さない（AL-056: 届かない対象を「所見なし」にしない）。
                raise AppLabNotReadyError(
                    f"target did not answer on port {int(port)} within {ready_timeout}s"
                )
            time.sleep(0.5)
        yield AppLab(target_name=name, port=int(port), runner=runner)
    finally:
        subprocess.run(  # noqa: S603 - 固定テンプレート
            [binary, "rm", "-f", name], capture_output=True, text=True, timeout=timeout, check=False
        )
