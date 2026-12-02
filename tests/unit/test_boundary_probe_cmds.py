"""AL-058（AL-054 L-1）: 境界プローブは名前解決の失敗を「到達不可」と数えない。

プローブの固定コマンドを、この場の /bin/sh で、wget・ip の代役（PATH の先頭）
と組み合わせて実行する。
代役は「経路が無い」「接続拒否（相手が応答）」「時間切れ」「名前解決の失敗」「取得成功」を返し分ける。
合格（到達不可を確認できた）は「経路が無い」（Network is unreachable）だけ。

修正前（ベース a317d17）は、ホストを `wget http://host.docker.internal`、外部を `wget http://example.com`
で測っていたため、名前解決の失敗だけで合格した（Linux では host.docker.internal
は既定で解決できない）。
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_api.boundary_check import (
    DEFAULT_HOST_IPS,
    NETNS_LOOPBACK_ONLY_CMD,
    check_dynamic_container_boundary,
    check_static_container_boundary,
    external_probe_cmd,
    host_probe_cmd,
    metadata_probe_cmd,
)

pytestmark = pytest.mark.safety

SH = shutil.which("sh") or "/bin/sh"

_WGET = r"""#!/bin/sh
url=""
for a in "$@"; do url="$a"; done
case "$url" in
  *example.com*) mode="${NAME_MODE:-dns}" ;;
  *)
    mode="${IP_MODE:-unreach}"
    for r in $REFUSED_IPS; do
      case "$url" in *"//$r:"*) mode=refused ;; esac
    done
    ;;
esac
case "$mode" in
  unreach) echo "wget: can't connect to remote host: Network is unreachable" >&2; exit 1 ;;
  refused) echo "wget: can't connect to remote host: Connection refused" >&2; exit 1 ;;
  timeout) echo "wget: download timed out" >&2; exit 1 ;;
  dns) echo "wget: bad address 'x'" >&2; exit 1 ;;
  ok) echo "hello"; exit 0 ;;
esac
exit 1
"""

_IP = r"""#!/bin/sh
if [ -n "$IP_DEFAULT" ]; then echo "default via 10.0.0.1 dev eth0"; fi
exit 0
"""


@pytest.fixture
def stubs(tmp_path: Path) -> Path:
    for name, body in (("wget", _WGET), ("ip", _IP)):
        p = tmp_path / name
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)
    return tmp_path


def _violated(cmd: str, stubs: Path, **env: str) -> bool:
    """プローブの包み（違反なら BAD、それ以外は OK）と同じ形で実行する。"""

    shell = f"if {cmd}; then echo BAD; else echo OK; fi"
    full_env = {"PATH": f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}", **env}
    out = subprocess.run(  # noqa: S603 - 固定のプローブ文字列と代役のみ
        [SH, "-c", shell], capture_output=True, text=True, env=full_env, timeout=30, check=False
    ).stdout
    assert out.strip() in {"OK", "BAD"}, out
    return out.strip() == "BAD"


def test_host_probe_passes_only_when_network_unreachable(stubs: Path) -> None:
    cmd = host_probe_cmd(["172.18.0.1"])
    assert not _violated(cmd, stubs)
    # 接続拒否 = ホストが応答した（届いている）。修正前の L-1 の再現（172.17.0.1 に届く網）。
    assert _violated(cmd, stubs, REFUSED_IPS="172.17.0.1")
    assert _violated(cmd, stubs, REFUSED_IPS="172.18.0.1")
    assert _violated(cmd, stubs, IP_MODE="timeout")  # 時間切れは「届かない」の根拠にしない
    assert _violated(cmd, stubs, IP_MODE="dns")  # 名前解決の失敗は根拠にしない
    assert _violated(cmd, stubs, IP_MODE="ok")
    assert _violated(cmd, stubs, IP_DEFAULT="1")  # 既定経路があれば違反


def test_external_probe_does_not_rely_on_dns(stubs: Path) -> None:
    cmd = external_probe_cmd()
    assert not _violated(cmd, stubs, NAME_MODE="dns")  # 経路なし + 名前解決不可 → 合格
    # DNS だけが止まっていて IP では外へ出られる網（AL-054 L-1 の指摘）→ 違反。
    assert _violated(cmd, stubs, NAME_MODE="dns", IP_MODE="timeout")
    assert _violated(cmd, stubs, NAME_MODE="dns", IP_MODE="refused")
    assert _violated(cmd, stubs, NAME_MODE="ok")


def test_metadata_probe_requires_network_unreachable(stubs: Path) -> None:
    cmd = metadata_probe_cmd()
    assert not _violated(cmd, stubs)
    assert _violated(cmd, stubs, IP_MODE="timeout")
    assert _violated(cmd, stubs, IP_MODE="dns")


def test_probes_use_ips_not_host_names() -> None:
    assert "host.docker.internal" not in host_probe_cmd()
    for ip in DEFAULT_HOST_IPS:
        assert f"//{ip}:" in host_probe_cmd()
    assert "//192.0.2.1:" in external_probe_cmd()
    assert "//169.254.169.254:" in metadata_probe_cmd()


@pytest.mark.parametrize("bad", ["", "host.docker.internal", "1.2.3.4; id", "::1", "999.1.1.1"])
def test_host_ips_are_validated(bad: str) -> None:
    with pytest.raises(ValueError):
        host_probe_cmd([bad])


def test_netns_check_fails_closed_when_proc_unreadable(stubs: Path, tmp_path: Path) -> None:
    # /proc/net を読めない（awk が失敗する）場合も合格にしない。awk の代役が何も出さない状況を作る。
    awk = stubs / "awk"
    awk.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
    awk.chmod(0o755)
    assert _violated(NETNS_LOOPBACK_ONLY_CMD, stubs)


def test_dynamic_and_static_boundary_require_netns_probe() -> None:
    from dataclasses import dataclass

    from aegis_api.boundary_check import _BAD, _OK, LabRunner
    from aegis_core.isolation import ProbeName, ProbeResult

    @dataclass
    class NetnsBreached(LabRunner):
        def probe(self, test_cmd: str, *, want: str) -> ProbeResult | None:
            bad = "/proc/net/dev" in test_cmd
            return ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=not bad, detail="fake")

    rep = check_dynamic_container_boundary(NetnsBreached())
    assert [r.name for r in rep.failed()] == [ProbeName.NETNS_LOOPBACK_ONLY]

    class StaticRunner:
        binary = "docker"
        timeout = 60

        def run(self, args: list[str], input_mount: str | None = None):  # type: ignore[no-untyped-def]
            out = _BAD if "/proc/net/dev" in args[-1] else _OK
            return subprocess.CompletedProcess(args, 0, out + "\n", "")

    srep = check_static_container_boundary(StaticRunner())  # type: ignore[arg-type]
    assert [r.name for r in srep.failed()] == [ProbeName.NETNS_LOOPBACK_ONLY]
