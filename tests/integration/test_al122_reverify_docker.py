"""AL-122 再レビュー（N1）: 実ラボ（network none の対象と netns の検査器）での再検証の PASS 条件。

修正前・修正後をそれぞれ `docker_app_lab` で起動し、`reverify_active_fix` で同じプローブと、
実行ごとの乱数の無害な対照の要求を送る。対照の応答の要約は netns の検査器の中で作られ、
ホストが形を検査してから比べる。
- 合成アプリの修正後の双子（同じ path で安全版を返す）は PASS。
- 全要求に空の 200 を返す修正後（対象のコードを通らない）は unknown。

対象は合成アプリ（`tests/fixtures/vulnlab`）と、固定の 1 行で起動するループバックのスタブだけ。
外部には送らない。Docker と固定イメージが無ければ skip（safety 付き、SKIP はリリース不可）。
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters.active_reverify import reverify_active_fix
from aegis_adapters.active_tester import ProbeSpec, is_control_value
from aegis_api.active_netns import TESTER_IMAGE
from aegis_api.boundary_check import docker_app_lab
from aegis_core.safety import (
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    SafetyContext,
)
from aegis_core.states import VerificationResult
from tests.integration.test_app_lab_docker import _lab_snapshot, needs_images

pytestmark = pytest.mark.safety

PORT = 18083
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
KEY = ("/xss_vuln", "q", "reflected-xss")
SPECS = [
    ProbeSpec(*KEY),
    ProbeSpec("/sqli_vuln", "id", "sql-injection"),
    ProbeSpec("/redirect_vuln", "next", "open-redirect"),
]

# 修正前: 合成アプリそのもの（serve.py）。
_BEFORE = ["python", "-B", "/app/serve.py", str(PORT)]
# 修正後の双子: 同じ合成アプリを patched=True で待ち受ける固定の 1 行（ループバックだけ）。
_TWIN = (
    "import sys,http.server;sys.path.insert(0,'/app');from app import _Handler;"
    "H=type('P',(_Handler,),{'patched':True});"
    "http.server.ThreadingHTTPServer(('127.0.0.1',int(sys.argv[1])),H).serve_forever()"
)
# 対象のコードを通らない修正後: 全要求に空の 200。
_EMPTY_200 = (
    "import sys,http.server\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    "    def log_message(self,*a): pass\n"
    "    def do_GET(self):\n"
    "        self.send_response(200);self.send_header('Content-Length','0');self.end_headers()\n"
    "http.server.ThreadingHTTPServer(('127.0.0.1',int(sys.argv[1])),H).serve_forever()\n"
)


def _ctx(boundary: BoundaryStatus, at: datetime) -> SafetyContext:
    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="dyn",
            allowed_operations=frozenset({Operation.START_DYNAMIC_SCAN}),
            expires_at=NOW + timedelta(hours=1),
        ),
        requested_profile="dyn",
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
        human_approved=False,
        now=at,
    )


def _reverify(tmp_path: Path, candidate_command: list[str]) -> Any:
    snap, app_dir = _lab_snapshot(tmp_path)
    mounts = [(str(app_dir), "/app")]
    with (
        docker_app_lab(
            TESTER_IMAGE, PORT, command=_BEFORE, mounts=mounts, snapshot_root=snap
        ) as before,
        docker_app_lab(
            TESTER_IMAGE, PORT, command=candidate_command, mounts=mounts, snapshot_root=snap
        ) as after,
    ):
        return reverify_active_fix(
            target_key=KEY,
            specs=SPECS,
            baseline_lab=before,
            candidate_lab=after,
            patch_approved=True,
            make_ctx=_ctx,
            clock=lambda: NOW,
            unattended_enabled=True,
            lease_held=lambda: True,
        )


@needs_images
def test_real_lab_patched_twin_passes_with_random_controls(tmp_path: Path) -> None:
    v = _reverify(tmp_path, ["python", "-B", "-c", _TWIN, str(PORT)])
    assert v.result is VerificationResult.PASS, v.reasons
    assert len(v.control_values) == 2 and all(is_control_value(x) for x in v.control_values)


@needs_images
def test_real_lab_empty_200_candidate_is_not_pass(tmp_path: Path) -> None:
    v = _reverify(tmp_path, ["python", "-B", "-c", _EMPTY_200, str(PORT)])
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert {r.value for r in v.reasons} >= {"candidate_control_mismatch", "control_not_informative"}
