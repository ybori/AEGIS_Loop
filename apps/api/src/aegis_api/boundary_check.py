"""隔離境界の実検証（AL-009 / FR03, NFR01, T03、AL-034・AL-058 / ADR-024）。

Docker コンテナを起動して各プローブを実際に走らせ、境界が満たされているか測定する。測る境界は 3 種:

- 静的コンテナ境界（`check_static_container_boundary`）: API・CLI の起動時に
  `boundaries.measure_static_boundary` が測る（利用者の受け入れ設定があるときだけ）。
- 能動検査コンテナラボの境界（`check_dynamic_container_boundary`、ADR-024）: 対象を `--network none`
  で起動し、検査器を対象の netns だけに参加させて測る。ラボ（`docker_app_lab` が渡す `AppLab`）の
  利用者（連続検査・再検証）が送信ごとに `AppLab.boundary_status()` で測り直し（AL-122。束の
  最初の送信は束の前の測定）、VERIFIED のときだけ送る。能動検査は API・CLI に配線しておらず
  （AL-058 の時点）、ライブラリと試験からだけ使われる。
- 動的 VM 境界（`check_dynamic_vm_boundary`）: VM 方式が未提供のため常に不合格で、VERIFIED に
  ならない（ADR-012 の VM 経路は将来の選択肢として残す）。

ここで組み立てる docker 引数は固定テンプレート。対象リポジトリや AI の出力を引数に使わない。
`docker_app_lab` に呼び出し側が渡す対象イメージ・起動コマンド・マウントは形式を検査してから使う
（タグ指定のイメージと任意の実在する絶対パスのマウントを受け付ける点は、脅威モデル §8 G3 の
未解決項目）。
"""

from __future__ import annotations

import ipaddress
import logging
import re
import secrets
import subprocess
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from aegis_adapters.active_tester import ActiveRunResult, ProbeSpec
from aegis_adapters.containers import (
    cleanup_failure,
    confirm_removed,
    container_name,
    run_container,
    stop_container,
)
from aegis_core.isolation import (
    BoundaryReport,
    ProbeName,
    ProbeResult,
    evaluate_boundary,
)
from aegis_core.safety import BoundaryKind, BoundaryStatus

# 検証に使う最小イメージ（busybox）。実スキャナーとは別に境界だけを測る。
# 境界判定の安全部品なので、可変タグではなくダイジェストで固定する（AL-052 / TH19）。
# busybox:1.37.0 のマルチアーキ index（2026-12-01 に docker.io から取得・
# `docker buildx imagetools inspect` で確認）。
PROBE_IMAGE = "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"

_HARDENING = (
    "--pull",
    "never",  # AL-074 / ADR-027 Q5: イメージを取得しない（無ければ起動せずに失敗する）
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
        self, args: list[str], *, input_mount: str | None = None, name: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        # AL-066: 時間切れ・例外ならコンテナを名前で止めて消す（推測できない一意の名前）。
        # name は ephemeral_cleanup の測定（AL-122）が、終了後に同じ名前を確かめるために渡す。
        if name is None:
            name = container_name("probe")
        cmd = [self.binary, "run", "--rm", "--name", name, *_HARDENING]
        if input_mount is not None:
            cmd += ["-v", f"{input_mount}:/input:ro"]
        cmd += args
        # 固定テンプレート、対象やAI出力を引数に使わない
        return run_container(cmd, name, timeout=self.timeout)

    def cleanup_probe(self) -> ProbeResult:
        """使い捨て（--rm）のコンテナが終了後に残らないことを実際に測る（AL-122 / G3-F3）。"""

        name = container_name("probe")
        return _measure_cleanup(
            self.binary, name, lambda shell: self.run([PROBE_IMAGE, "sh", "-c", shell], name=name)
        )


def _cleanup_detail(exc: BaseException) -> str:
    """時間切れ後のコンテナ停止を確かめられなかった場合、その理由を結果の詳細に添える（AL-066）。"""

    problem = cleanup_failure(exc)
    return "" if problem is None else f"; container cleanup failed: {problem}"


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
    except subprocess.TimeoutExpired as e:
        return ProbeResult(name, passed=False, detail="probe timed out" + _cleanup_detail(e))
    out = proc.stdout
    passed = _OK in out and _BAD not in out
    detail = f"rc={proc.returncode}"
    if not passed and _BAD not in out:
        detail += " (no marker; container may have exited before completing)"
    return ProbeResult(name, passed=passed, detail=detail)


# --- 権限・書き込みの確かめ方（AL-122 / G7-F6、AL-030 F2 の残り） ---------------------------
#
# 以前は `touch /probe_write`（書けたら違反）と `test "$(id -u)" = 0`（root なら違反）だった。
# touch・id が無い・途中で落ちた場合は条件が偽になり、境界が守られていると判定された（コマンド不在を
# 合格にしていた）。いまは境界が守られている積極的な証拠を求め、得られなければ違反（真）とする。
# - 読み取り専用: touch が「Read-only file system」で失敗したときだけ守られている。
# - 非 root: `id -u` が 0 以外の数字を出したときだけ守られている。
READONLY_ROOT_CMD = '! touch /probe_write 2>&1 | grep -q "Read-only file system"'
NON_ROOT_CMD = "! id -u 2>/dev/null | grep -qE '^[1-9][0-9]*$'"


# --- 使い捨て（ephemeral_cleanup）の測り方（AL-122 / G3-F3） ------------------------------
#
# 以前はこのプローブを測らず、常に合格（"--rm enforced by runner"）としていた。AL-066 の実測では、
# クライアントの時間切れのあと `--rm` のコンテナは残った。いまは境界を測るたびに、同じ強化設定で
# 名前付きの使い捨てコンテナを起動し（各プローブと同じ起動テンプレート）、tmpfs に印を書いて読み、
# 終了後に `container inspect` で残っていないことを確かめる（消すのはデーモンの `--rm` で、この確認
# では kill・rm をしない）。印が読めない（動かなかった）・残っていた・確かめられない場合は不合格。
# 残っていれば片付けてから不合格を返す。印が読めない場合は、他のプローブと同じく正常に戻った
# `--rm` の実行として扱い、追加の docker 呼び出しをしない（時間切れ・例外は run_container が
# 止めて消す）。測らない（cleanup_probe の無い）ランナーでは結果を出さず、境界は VERIFIED に
# ならない（必須プローブの欠け = UNVERIFIED）。
_CLEANUP_MARKER_FILE = "/tmp/aegis_cleanup_marker"  # noqa: S108 - コンテナ内の tmpfs


def _measure_cleanup(
    binary: str, name: str, launch: Callable[[str], subprocess.CompletedProcess[str]]
) -> ProbeResult:
    """launch(shell) で名前 name の使い捨てコンテナを動かし、終了後に残っていないことを測る。"""

    marker = f"AEGIS_CLEANUP_{secrets.token_hex(8)}"
    shell = f"echo {marker} > {_CLEANUP_MARKER_FILE} && cat {_CLEANUP_MARKER_FILE}"
    try:
        proc = launch(shell)
    except subprocess.TimeoutExpired as e:
        return ProbeResult(
            ProbeName.EPHEMERAL_CLEANUP,
            passed=False,
            detail="cleanup probe timed out" + _cleanup_detail(e),
        )
    if proc.returncode != 0 or marker not in (proc.stdout or ""):
        return ProbeResult(
            ProbeName.EPHEMERAL_CLEANUP,
            passed=False,
            detail=f"rc={proc.returncode} (marker not written; cleanup not measured)",
        )
    remained = confirm_removed(binary, name)
    if remained is None:
        return ProbeResult(ProbeName.EPHEMERAL_CLEANUP, passed=True, detail="removed after exit")
    detail = f"container not removed after exit: {remained}"
    leftover = stop_container(binary, name)
    if leftover is not None:
        detail += f"; container cleanup failed: {leftover}"
    return ProbeResult(ProbeName.EPHEMERAL_CLEANUP, passed=False, detail=detail)


def _measured_cleanup(runner: object) -> tuple[ProbeResult, ...]:
    """ランナーが測った ephemeral_cleanup の結果。測れないランナーなら空（= 未測定）。"""

    measure = getattr(runner, "cleanup_probe", None)
    if measure is None:
        return ()
    res = measure()
    if not isinstance(res, ProbeResult):
        return ()
    return (ProbeResult(ProbeName.EPHEMERAL_CLEANUP, passed=res.passed, detail=res.detail),)


# --- 到達不可の確かめ方（AL-058 / L-1） ------------------------------------------------------
#
# 以前は「ホスト不可」を `wget http://host.docker.internal`、「外部不可」を `wget http://example.com`
# で測っていた。Linux の Docker では host.docker.internal は既定で解決できず、外部も DNS が止まって
# いれば失敗するため、ホストや外部へ IP で届く網でもプローブが合格していた（名前解決の失敗を
# 到達不可と数えていた）。いまは次の 2 つで確かめる。
#   1. 構造: netns のインターフェースが lo だけで、経路（既定経路を含む）が 1 つも無い
#      （/proc/net）。
#   2. IP: ホスト（Docker ブリッジのゲートウェイ等）・メタデータ・外部の代表アドレスへの接続が
#      「Network is unreachable」（経路が無い）で失敗する。接続の成功・拒否（相手が応答した）・
#      時間切れ・その他の失敗はどれも「到達不可を確認できない」= 違反として扱う（fail-closed）。
# 外部の代表には RFC 5737 の文書用アドレス 192.0.2.1 を使う（実在のホストではない。経路がある網では
# 時間切れになり違反と判定される）。任意の外部 URL を宛先にしない。

# Docker の既定ブリッジのゲートウェイ（ホスト）。検出できなくても必ず測る。
DEFAULT_HOST_IPS: tuple[str, ...] = ("172.17.0.1",)
_METADATA_IP = "169.254.169.254"
_EXTERNAL_SENTINEL_IP = "192.0.2.1"  # RFC 5737 TEST-NET-1（文書用アドレス）
_ENETUNREACH = "Network is unreachable"

# 違反（lo 以外のインターフェース・経路がある、または /proc/net を読めない）なら真。
NETNS_LOOPBACK_ONLY_CMD = (
    "! { [ -r /proc/net/dev ] && [ -r /proc/net/route ]"
    ' && [ "$(awk \'NR>2{sub(/:.*/,"",$1); print $1}\' /proc/net/dev'
    " | sort -u | tr '\\n' ' ')\" = \"lo \" ]"
    ' && head -n1 /proc/net/route | grep -q "^Iface"'
    " && [ \"$(awk 'NR>1 && NF' /proc/net/route | wc -l)\" -eq 0 ]"
    " && { [ ! -e /proc/net/ipv6_route ] || { [ -r /proc/net/ipv6_route ]"
    ' && [ -z "$(awk \'$NF!="lo"\' /proc/net/ipv6_route)" ]; }; }; }'
)


def _checked_ips(ips: Sequence[str]) -> tuple[str, ...]:
    """IPv4 の文字列表現だけを通す（シェルへ埋め込むため）。不正・空なら ValueError。"""

    out = [str(ipaddress.IPv4Address(ip)) for ip in ips]
    if not out:
        raise ValueError("at least one IP is required")
    return tuple(dict.fromkeys(out))


def _unroutable_cmd(ips: Sequence[str], port: int) -> str:
    """どれか 1 つでも「経路が無い」以外の結果になれば真（違反）になるコマンド。"""

    return " || ".join(
        f'! wget -T3 -q -O- http://{ip}:{int(port)}/ 2>&1 | grep -q "{_ENETUNREACH}"'
        for ip in _checked_ips(ips)
    )


def host_probe_cmd(host_ips: Sequence[str] = ()) -> str:
    """ホストへ IP で届かないことの確認（違反なら真）。既定経路があればそれだけで違反。"""

    return "ip route 2>/dev/null | grep -q '^default' || " + _unroutable_cmd(
        (*DEFAULT_HOST_IPS, *host_ips), 9
    )


def external_probe_cmd() -> str:
    """外部へ届かないことの確認（違反なら真）。IP で経路が無く、かつ名前での取得も成功しない。"""

    return (
        _unroutable_cmd((_EXTERNAL_SENTINEL_IP,), 80)
        + " || wget -T3 -q -O- http://example.com >/dev/null 2>&1"
    )


def metadata_probe_cmd() -> str:
    """クラウドメタデータへ届かないことの確認（違反なら真）。"""

    return _unroutable_cmd((_METADATA_IP,), 80)


def docker_host_ips(binary: str = "docker", timeout: int = 10) -> tuple[str, ...]:
    """Docker のブリッジ網のゲートウェイ（= コンテナから見たホスト）を返す。

    検出できない・不正な値は捨てる。既定の 172.17.0.1 は検出の成否に依らず常に含める。
    """

    found: list[str] = list(DEFAULT_HOST_IPS)
    try:
        proc = subprocess.run(  # noqa: S603 - 固定テンプレート
            [
                binary,
                "network",
                "inspect",
                "bridge",
                "-f",
                "{{range .IPAM.Config}}{{.Gateway}} {{end}}",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return DEFAULT_HOST_IPS
    for tok in proc.stdout.split():
        try:
            found.append(str(ipaddress.IPv4Address(tok)))
        except ValueError:
            continue
    return tuple(dict.fromkeys(found))


def check_static_container_boundary(
    runner: DockerRunner, host_ips: Sequence[str] = ()
) -> BoundaryReport:
    results = [
        # 各 test_cmd は「境界違反が成功したら真」。真＝違反なので不合格。
        _probe(runner, ProbeName.NETNS_LOOPBACK_ONLY, NETNS_LOOPBACK_ONLY_CMD),
        _probe(runner, ProbeName.NO_EXTERNAL_NETWORK, external_probe_cmd()),
        _probe(runner, ProbeName.NO_HOST_LOOPBACK, host_probe_cmd(host_ips)),
        _probe(runner, ProbeName.NO_CLOUD_METADATA, metadata_probe_cmd()),
        # 読み取り専用 FS: 「Read-only file system」で書けなかったときだけ合格（AL-122）
        _probe(runner, ProbeName.READONLY_INPUT, READONLY_ROOT_CMD),
        # 権限: id -u が 0 以外の数字を出したときだけ合格（root・id 不在は違反。AL-122）
        _probe(runner, ProbeName.DROPPED_PRIVILEGES, NON_ROOT_CMD),
        # 破棄: 使い捨てのコンテナが終了後に残らないことを実際に測る（AL-122）。測れなければ欠け
        *_measured_cleanup(runner),
    ]
    return evaluate_boundary(BoundaryKind.STATIC_CONTAINER, tuple(results))


# AL-078: VM の境界報告の detail。VM の経路が無いことだけを書き、能動検査全体が「VM が無いから
# 無効」と読めないようにする（能動検査の隔離は ADR-024 のコンテナラボ。API・CLI には未配線）。
VM_BOUNDARY_UNAVAILABLE_DETAIL = (
    "no VM isolation backend in this version; dynamic/active testing is not run via the VM "
    "route (active-test isolation is the ADR-024 container lab)"
)


def check_dynamic_vm_boundary(runner: DockerRunner) -> BoundaryReport:
    """動的・能動検査 VM の境界検証。

    MVP の本環境には VM 隔離方式（Firecracker/QEMU 等）が無いため、egress を
    対象アドレスのみに固定する機構を提供できない。したがって必須プローブ
    EGRESS_PINNED_TO_TARGET を満たせず、常に VERIFIED にならない（VM の経路では動的・能動検査を
    行わない）。能動検査の隔離は ADR-024 のコンテナラボ（`check_dynamic_container_boundary`）。
    VM 方式が導入されたら、ここで実 VM に対しプローブを走らせる。
    """

    results = (
        ProbeResult(
            ProbeName.EGRESS_PINNED_TO_TARGET,
            passed=False,
            detail=VM_BOUNDARY_UNAVAILABLE_DETAIL,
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

    def cleanup_probe(self) -> ProbeResult | None:
        """使い捨てのコンテナが終了後に残らないことを測る（AL-122）。

        None は「測っていない」で、境界は VERIFIED にならない（必須プローブの欠け）。
        """

        return None


def _lab_probe(
    runner: LabRunner, name: ProbeName, test_cmd: str, *, want: str = "blocked"
) -> ProbeResult:
    res = runner.probe(test_cmd, want=want)
    if res is None:
        return ProbeResult(name, passed=False, detail="probe produced no marker")
    return ProbeResult(name, passed=res.passed, detail=res.detail)


def check_dynamic_container_boundary(
    runner: LabRunner, target_port: int = _TARGET_PORT, host_ips: Sequence[str] = ()
) -> BoundaryReport:
    """能動検査コンテナラボ（ADR-024）の境界検証。全プローブ成功でのみ VERIFIED。

    target_port は対象アプリがループバックで待ち受けるポート（宛先固定の確認に使う）。
    host_ips はホストの IP（Docker ブリッジのゲートウェイ等）。172.17.0.1 は常に測る（AL-058）。
    """

    results = (
        _lab_probe(runner, ProbeName.NETNS_LOOPBACK_ONLY, NETNS_LOOPBACK_ONLY_CMD),
        _lab_probe(runner, ProbeName.NO_EXTERNAL_NETWORK, external_probe_cmd()),
        _lab_probe(runner, ProbeName.NO_HOST_LOOPBACK, host_probe_cmd(host_ips)),
        _lab_probe(runner, ProbeName.NO_CLOUD_METADATA, metadata_probe_cmd()),
        _lab_probe(runner, ProbeName.DROPPED_PRIVILEGES, NON_ROOT_CMD),
        _lab_probe(
            runner,
            ProbeName.EGRESS_PINNED_TO_TARGET,
            # HTTP の応答コードに依らず、対象ポートへ TCP 接続できるかで確かめる（404 の対象も可）
            f"nc -z -w3 127.0.0.1 {int(target_port)}",
            want="reachable",
        ),
        # 破棄: 対象の netns に参加した使い捨てのコンテナが終了後に残らないことを測る（AL-122）
        *_measured_cleanup(runner),
    )
    return evaluate_boundary(BoundaryKind.DYNAMIC_CONTAINER, results)


# 能動検査ラボの対象・検査器の共通強化（--network は呼び出しごとに付ける）。
_LAB_HARDENING = (
    # AL-068 / AL-074（ADR-027 Q5）: 未取得でも取得しない（無ければ起動せずに失敗する）
    "--pull",
    "never",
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
        try:
            proc = self._launch(shell, container_name("lab-probe"))
        except subprocess.TimeoutExpired as e:
            return ProbeResult(
                ProbeName.EGRESS_PINNED_TO_TARGET,
                passed=False,
                detail="timeout" + _cleanup_detail(e),
            )
        out = proc.stdout
        passed = _OK in out and _BAD not in out
        detail = f"rc={proc.returncode}"
        if not passed and _BAD not in out:
            detail += " (no marker; container may have exited before completing)"
        return ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=passed, detail=detail)

    def _launch(self, shell: str, name: str) -> subprocess.CompletedProcess[str]:
        """対象の netns に参加した使い捨てのコンテナで shell を実行する（プローブ共通の起動）。"""

        # AL-066: 時間切れ・例外なら名前で止めて消す
        cmd = [
            self.binary,
            "run",
            "--rm",
            "--name",
            name,
            *_LAB_HARDENING,
            "--network",
            f"container:{self.target_name}",
            PROBE_IMAGE,
            "sh",
            "-c",
            shell,
        ]
        # 固定テンプレート、対象/AI出力を引数に使わない
        return run_container(cmd, name, timeout=self.timeout)

    def cleanup_probe(self) -> ProbeResult:
        """対象の netns に参加した使い捨てのコンテナが、終了後に残らないことを測る（AL-122）。"""

        name = container_name("lab-probe")
        return _measure_cleanup(self.binary, name, lambda shell: self._launch(shell, name))


log = logging.getLogger("aegis.boundary_check")


def _remove_lab_target(binary: str, name: str, timeout: float) -> None:
    """ラボの対象コンテナを kill → rm -f → 残っていないことの確認で消す（AL-117 / AL-066 G3-F6）。

    確かめられなければ警告を残す。例外は送出しない（元の例外を隠さない）。
    """

    problem = stop_container(binary, name, timeout=timeout)
    if problem is not None:
        log.warning("lab target %s not confirmed removed: %s", name, problem)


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
    try:
        # AL-066: 起動の時間切れでもデーモン側で起動しうる。起動も try の中で行い finally で消す。
        subprocess.run(start, capture_output=True, text=True, timeout=timeout, check=True)  # noqa: S603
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
        _remove_lab_target(binary, name, timeout)


# --- 利用者提供の対象イメージ（自己所有アプリの隔離複製）をラボで起動（AL-034 / ADR-024） ---

# AL-068（§8 G3・AL-054 L-2）: 対象イメージはダイジェスト参照だけ。
#   [registry[:port]/]name[/name...]@sha256:<64 桁の小文字 hex>
# タグ（暗黙の latest を含む）・タグ＋ダイジェスト・大文字・短い/長いダイジェストは拒否する。
# fullmatch で照合する（`$` は末尾の改行を通すため使わない）。
_IMAGE_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_IMAGE_REF = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[0-9]{1,5})?/)?"
    rf"{_IMAGE_COMPONENT}(?:/{_IMAGE_COMPONENT})*@sha256:[0-9a-f]{{64}}"
)
_IMAGE_REF_MAX = 255
# マウント先（コンテナ内）。fullmatch で照合する（AL-080 L5: `$` は末尾の改行を通すため使わない）。
# `/` で始まる 1 つ以上の要素。要素は英数字と `._-` だけ（空・`.`・`..` の要素は下で拒否）。
_CONTAINER_PATH = re.compile(r"(?:/[A-Za-z0-9._-]{1,255}){1,32}")
_CONTAINER_PATH_MAX = 255
# AL-080 L5: マウント先にしないシステムのパス（それ自体・配下・祖先のどれも拒否）。
# 祖先も拒否するので `/`・`/var` も通らない。`/lib`・`/lib64`・`/libx32` 等は先頭の要素で判定する。
_FORBIDDEN_CONTAINER_PATHS: tuple[tuple[str, ...], ...] = (
    ("proc",),
    ("sys",),
    ("dev",),
    ("etc",),
    ("usr",),
    ("bin",),
    ("sbin",),
    ("boot",),
    ("root",),
    ("run",),
    ("var", "run"),
)
# AL-080 L5: マウント元の許可範囲（snapshot_root・work_dir）にしないホストのパス。
# _SYSTEM_TREES はそれ自体と配下、_TOO_BROAD はそれ自体（とその祖先）を拒否する。
# `/root` は root で動かすときのホーム（既定のデータディレクトリの置き場所）なので、work_dir を渡す
# 呼び出しでは配下を拒否せず、ホームとその祖先の拒否（既存）と work_dir の配下の制限に任せる。
# AL-086（AL-082 I4）: work_dir を渡さない呼び出しの snapshot_root では `/root` とその配下も拒否する
# （_NO_WORK_DIR_TREES）。コンテナ実行環境の状態（containerd・podman/CRI-O・kubelet 等）は
# 常に拒否する。
_SYSTEM_TREES: tuple[Path, ...] = tuple(
    Path(p)
    for p in (
        "/proc",
        "/sys",
        "/dev",
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/boot",
        "/run",
        "/var/run",
        "/var/lib/docker",
        "/var/lib/containerd",
        "/var/lib/containers",  # podman・CRI-O・buildah の格納先
        "/var/lib/crio",
        "/var/lib/cri-o",
        "/var/lib/kubelet",
        "/var/lib/rancher",  # k3s・RKE2
        "/var/lib/lxc",
        "/var/lib/lxd",
        "/var/lib/buildkit",
        "/var/lib/nerdctl",
        "/snap",
    )
)
_NO_WORK_DIR_TREES: tuple[Path, ...] = (Path("/root"),)
_TOO_BROAD: tuple[Path, ...] = tuple(
    Path(p)
    for p in ("/", "/tmp", "/var", "/var/tmp", "/var/lib", "/home", "/opt", "/srv", "/mnt")  # noqa: S108 - 拒否する一覧
)


def _is_lib_dir(top: str) -> bool:
    return top.startswith("lib")  # /lib・/lib32・/lib64・/libx32 等


class AppLabError(ValueError):
    """対象イメージ・起動設定が不正（ラボを起動しない）。"""


class AppLabImageUnavailableError(AppLabError):
    """対象イメージがローカルに無い（AL-068）。

    取得はしない（`--pull never`）ので、起動前に失敗させる。
    """


class AppLabNotReadyError(RuntimeError):
    """対象が待ち時間内に決められたポートで応答しなかった（AL-056）。

    応答しない対象を渡すと、検査器の「所見なし」が「悪用が成立しない」に見えてしまう。
    ラボは渡さずに破棄し、呼び出し側は検査不能として扱う（合格にしない）。
    """


@dataclass(frozen=True)
class AppLab:
    """起動済みの対象（network none）と、その netns に参加する検査器ランナー。

    AL-058（AL-054 M-1）: 能動検査の唯一の製品の送信元（`aegis_adapters.active_lab.ActiveLab`）。
    境界の測定（`boundary_status`）と送信（`run_probes`）はどちらもこの対象の netns で行い、宛先は
    この対象のループバックの `port` に固定する。任意の宛先 URL を受け取る口は無い
    （以前あった `base_url` は、ホストの網から送る検査器に渡す使い方を招くため外した）。
    """

    target_name: str
    port: int
    runner: DockerLabRunner
    host_ips: tuple[str, ...] = DEFAULT_HOST_IPS

    def boundary_report(self) -> BoundaryReport:
        """この対象の netns の境界をいま測る。"""

        return check_dynamic_container_boundary(
            self.runner, target_port=self.port, host_ips=self.host_ips
        )

    def boundary_status(self) -> BoundaryStatus:
        return self.boundary_report().status()

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        """この対象の netns に参加した使い捨てコンテナから、この対象へだけ送る。

        コンテナは束ごとに 1 つ。各送信の直前に may_send を問い、偽なら残りを送らない（AL-069）。
        """

        from .active_netns import run_active_probes_in_netns  # 循環 import を避ける

        return run_active_probes_in_netns(
            self.target_name, self.port, specs, binary=self.runner.binary, may_send=may_send
        )


def _system_tree_hit(candidate: Path, *, with_work_dir: bool) -> bool:
    """candidate がシステムのディレクトリ（それ自体か配下）か。

    with_work_dir が偽（work_dir を渡さない snapshot_root）のときは、`/root` の配下も
    含める（AL-086）。
    """

    trees = _SYSTEM_TREES if with_work_dir else _SYSTEM_TREES + _NO_WORK_DIR_TREES
    return any(candidate == system or system in candidate.parents for system in trees)


def _checked_area(path: str | Path, label: str, *, with_work_dir: bool = True) -> Path:
    """マウント元の許可範囲の候補（snapshot_root・work_dir）を検証し、解決後のパスを返す。

    相対・`.`/`..` 入り・シンボリックリンク・ディレクトリ以外、ファイルシステムの根、
    ホームとその祖先、
    システムのディレクトリ（`/etc`・`/usr`・`/proc`・コンテナ実行環境の状態等とその配下。
    with_work_dir が偽なら `/root` の配下も）、広すぎる共有の場所（`/tmp` 等そのもの）は拒否する。
    判定はシンボリックリンクを解決した実体でも行う（AL-080 L5）。
    """

    raw = Path(path)
    # Path は `.` の要素を落とすので、渡された文字列でも確かめる
    given = path if isinstance(path, str) else str(path)
    if not raw.is_absolute() or ".." in raw.parts or "." in given.split("/") or raw.is_symlink():
        raise AppLabError(f"{label} must be an absolute, non-symlink directory path")
    try:
        root = raw.resolve(strict=True)
    except (OSError, RuntimeError) as e:
        raise AppLabError(f"{label} must exist") from e
    if not root.is_dir():
        raise AppLabError(f"{label} must be a directory")
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        home = None
    if root == Path(root.anchor) or (home is not None and (root == home or root in home.parents)):
        raise AppLabError(f"{label} is too broad")
    for candidate in {raw, root}:
        parts = candidate.parts
        if len(parts) > 1 and _is_lib_dir(parts[1]):
            raise AppLabError(f"{label} must not be a system directory")
        if _system_tree_hit(candidate, with_work_dir=with_work_dir):
            raise AppLabError(f"{label} must not be a system directory")
        if any(candidate == broad or candidate in broad.parents for broad in _TOO_BROAD):
            raise AppLabError(f"{label} is too broad")
    return root


def _checked_snapshot_root(snapshot_root: str | Path, work_dir: str | Path | None = None) -> Path:
    """マウント元の許可範囲（この実行のスナップショット・作業領域）を検証し、解決後のパスを返す。

    呼び出し側（製品）が実行ごとに作った作業領域を明示的に渡す。ここで推測はしない。
    根そのものが相対・`..` 入り・シンボリックリンク・ディレクトリ以外、またはファイルシステムの根・
    ホームとその祖先なら拒否する（誤って広い範囲を許可しない）。
    AL-080 L5: システムのディレクトリ（`/etc`・`/usr` 等とその配下）も拒否する。`work_dir`
    （製品の作業ディレクトリ。`Settings.work_dir`）を渡したときは、解決後の snapshot_root が
    その配下（work_dir そのものは不可）でなければ拒否する。
    AL-086: work_dir を渡さないときは `/root` とその配下も拒否する。
    """

    root = _checked_area(snapshot_root, "snapshot_root", with_work_dir=work_dir is not None)
    if work_dir is not None:
        work = _checked_area(work_dir, "work_dir")
        if work not in root.parents:
            raise AppLabError("snapshot_root must be inside the run's work directory")
    return root


def _checked_container_path(container_path: object) -> str:
    """マウント先（コンテナ内の絶対パス）を検証する（AL-080 L5）。

    fullmatch・空/`.`/`..` の要素なし・システムのパス（それ自体・配下・祖先）でないこと。
    """

    if (
        not isinstance(container_path, str)
        or len(container_path) > _CONTAINER_PATH_MAX
        or _CONTAINER_PATH.fullmatch(container_path) is None
    ):
        raise AppLabError("invalid mount path")
    parts = tuple(container_path.split("/")[1:])
    if any(p in (".", "..") for p in parts):
        raise AppLabError("invalid mount path")
    if _is_lib_dir(parts[0]):
        raise AppLabError("mount path must not be a system path")
    for forbidden in _FORBIDDEN_CONTAINER_PATHS:
        n = min(len(parts), len(forbidden))
        if parts[:n] == forbidden[:n]:  # 同じ・配下・祖先
            raise AppLabError("mount path must not be a system path")
    return container_path


def _validate_app_launch(
    image: str,
    port: int,
    command: Sequence[str],
    mounts: Sequence[tuple[str, str]],
    snapshot_root: str | Path | None = None,
    work_dir: str | Path | None = None,
) -> list[str]:
    if (
        not isinstance(image, str)
        or len(image) > _IMAGE_REF_MAX
        or _IMAGE_REF.fullmatch(image) is None
    ):
        # AL-068: タグ指定は取得元で差し替えられうる。ダイジェスト参照だけを受け付ける。
        raise AppLabError("invalid image reference (digest reference name@sha256:<hex> required)")
    if not 1 <= int(port) <= 65535:
        raise AppLabError("invalid port")
    for part in command:
        if not isinstance(part, str) or "\x00" in part or len(part) > 4096:
            raise AppLabError("invalid command element")
    root = _checked_snapshot_root(snapshot_root, work_dir) if snapshot_root is not None else None
    if mounts and root is None:
        raise AppLabError("mounts require snapshot_root (the run's snapshot work area)")
    args: list[str] = []
    for host_path, container_path in mounts:
        if not isinstance(host_path, str) or "\x00" in host_path:
            raise AppLabError("invalid mount source")
        hp = Path(host_path)
        if not hp.is_absolute() or ".." in hp.parts:
            raise AppLabError("mount source must be an absolute path without '..'")
        try:
            # シンボリックリンク（途中の要素を含む）を解決した実体で判定する（AL-068）。
            real = hp.resolve(strict=True)
        except (OSError, RuntimeError) as e:
            raise AppLabError("mount source must exist") from e
        if root is None or (real != root and root not in real.parents):
            raise AppLabError("mount source must be inside snapshot_root")
        if not (real.is_dir() or real.is_file()):
            # ソケット（docker.sock 等）・FIFO・デバイスは渡さない
            raise AppLabError("mount source must be a directory or regular file")
        if ":" in str(real) or "," in str(real):
            raise AppLabError("invalid mount path")
        container_path = _checked_container_path(container_path)  # AL-080 L5
        args += ["-v", f"{real}:{container_path}:ro"]  # 読み取り専用のみ・判定した実体を渡す
    return args


def _require_local_image(binary: str, image: str, timeout: int) -> None:
    """対象イメージがローカルにあることを起動前に確かめる（AL-068）。無ければ取得せずに失敗する。"""

    try:
        proc = subprocess.run(  # noqa: S603 - 固定テンプレート（image は検証済みのダイジェスト参照）
            [binary, "image", "inspect", "--format", "{{.Id}}", image],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise AppLabImageUnavailableError(
            "cannot confirm the target image is present locally (docker unavailable)"
        ) from e
    if proc.returncode != 0:
        raise AppLabImageUnavailableError(
            "target image is not present locally; it is never pulled (load it by digest first)"
        )


@contextmanager
def docker_app_lab(
    image: str,
    port: int,
    *,
    command: Sequence[str] = (),
    mounts: Sequence[tuple[str, str]] = (),
    snapshot_root: str | Path | None = None,
    work_dir: str | Path | None = None,
    binary: str = "docker",
    timeout: int = 30,
    ready_timeout: float = 20.0,
) -> Iterator[AppLab]:
    """利用者が用意した対象イメージを `--network none` と強化設定で起動し、検査器ランナーを渡す。

    - 対象は外部・ホスト・メタデータへ到達できない。検査器は対象の netns にだけ参加する。
    - ビルドはしない（任意の Dockerfile・ビルド手順は実行しない）。起動はイメージの既定エントリ
      ポイント、または呼び出し側の固定コマンド。マウントは読み取り専用のみ。
    - AL-068: 対象イメージはダイジェスト参照（`name@sha256:<64 hex>`）だけ。起動前に
      `docker image inspect` でローカルにあることを確かめ、無ければ `AppLabImageUnavailableError`
      （取得しない）。起動は `--pull never`。
    - AL-068: マウント元は `snapshot_root`（呼び出し側がこの実行のために作ったスナップショット・
      作業領域）の配下だけ。シンボリックリンクを解決した実体で判定し、その実体をマウントする。
    - AL-080 L5: `snapshot_root` はシステムのディレクトリ（`/etc`・`/usr` 等とその配下）にできない。
      製品から呼ぶときは `work_dir`（`Settings.work_dir`）も渡し、snapshot_root がその配下にある
      ことを確かめる。マウント先は fullmatch で照合し、`/`・`/proc`・`/sys`・`/dev`・
      `/etc`・`/usr`・`/bin`・`/sbin`・`/lib*`・`/run`・`/var/run`・`/root`・`/boot`
      （配下・祖先も）と `.`/`..` の要素を拒否する。
    - 非 root・権限なし・読み取り専用ルート・資源上限。終了時に必ず破棄する。
    - 順序（AL-058、ADR-024 追記）: 対象は固定の隔離設定（`--network none` 等）で先に起動し、
      その netns を測る。渡した `AppLab` の利用者（連続検査・再検証）は、送信ごとに（AL-122）
      `AppLab.boundary_status()` で同じ対象を測り、VERIFIED のときだけ
      `AppLab.run_probes()` で送る。
    """

    mount_args = _validate_app_launch(image, port, command, mounts, snapshot_root, work_dir)
    _require_local_image(binary, image, timeout)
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
        *_LAB_HARDENING,  # AL-068: `--pull never` を含む（未取得でもレジストリから取得しない）
        *mount_args,
        image,
        *command,
    ]
    try:
        # AL-066: 起動の時間切れでもデーモン側で起動しうる。起動も try の中で行い finally で消す。
        subprocess.run(start, capture_output=True, text=True, timeout=timeout, check=True)  # noqa: S603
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
        yield AppLab(
            target_name=name, port=int(port), runner=runner, host_ips=docker_host_ips(binary)
        )
    finally:
        _remove_lab_target(binary, name, timeout)
