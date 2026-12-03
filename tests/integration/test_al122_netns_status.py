"""AL-122（AL-101 G7-F2）: netns 内の検査器が送信ごとの状態コードを返し、ホストが検査する。

再検証の PASS 条件（`verify_active_fix` の到達の振る舞い）は状態コードに頼るので、検査器の
結果の行で状態コードが欠ける・形が違う記録は読み飛ばさずに拒否する（届いた送信は 100〜599 の
整数、届かなかった送信は null）。無害な対照の要求（CONTROL_CLASS）も同じ経路で送れる。

Docker は使わず、製品と同じ固定の起動部とスクリプトをこの場の Python で動かす。送り先は
ループバックの合成アプリ（VulnLab）だけ。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_adapters.active_tester import CONTROL_CLASS, ProbeSpec, run_active_probes
from aegis_api.active_netns import (
    NetnsTesterError,
    _parse_result,
    _script,
    _status_ok,
    run_active_probes_in_netns,
)
from tests.integration.test_active_reachability import (
    MISSING,
    XSS,
    VulnLab,
    _closed_port,
    _run_script,
)
from tests.integration.test_netns_send_gate import _fake_docker

pytestmark = pytest.mark.safety

M = "MARK "
CONTROL = ProbeSpec("/xss_vuln", "q", CONTROL_CLASS)


def _line(**send: object) -> str:
    d = {"path": "/x", "param": "q", "cls": "reflected-xss", "method": "GET", **send}
    return f"{M}{json.dumps({'findings': [], 'sends': [d]})}\n"


def test_driver_reports_status_per_send_including_control() -> None:
    marker = "AEGIS_ACTIVE_RESULT_test "
    with VulnLab() as lab:
        res = _parse_result(_run_script(lab.base_url, [CONTROL, XSS, MISSING]), marker)
    assert res is not None
    assert [(s.spec, s.reached, s.status) for s in res.sends] == [
        (CONTROL, True, 200),
        (XSS, True, 200),
        (MISSING, True, 404),
    ]
    # 対照の要求は所見にならない
    assert [(f.path, f.cls) for f in res.findings] == [("/xss_vuln", "reflected-xss")]
    with _closed_port() as url:
        res = _parse_result(_run_script(url, [CONTROL, XSS]), marker)
    assert res is not None
    assert [(s.reached, s.status) for s in res.sends] == [(False, None), (False, None)]


def test_in_process_tester_records_the_same_statuses() -> None:
    with VulnLab() as lab:
        res = run_active_probes(lab.base_url, [CONTROL, XSS, MISSING])
    assert [s.status for s in res.sends] == [200, 200, 404]
    assert all(f.cls != CONTROL_CLASS for f in res.findings)


@pytest.mark.parametrize(
    "send",
    [
        {"reached": True},  # 状態コードが無い
        {"reached": True, "status": None},
        {"reached": True, "status": True},
        {"reached": True, "status": "200"},
        {"reached": True, "status": 200.0},
        {"reached": True, "status": 99},
        {"reached": True, "status": 600},
        {"reached": False, "status": 200},  # 届いていないのに状態コードがある
    ],
)
def test_parse_result_rejects_malformed_status(send: dict[str, object]) -> None:
    with pytest.raises(NetnsTesterError):
        _parse_result(_line(**send), M)


@pytest.mark.parametrize(
    ("send", "status"),
    [
        ({"reached": True, "status": 500}, 500),
        ({"reached": False, "status": None}, None),
        ({"reached": False}, None),
        ({"reached": True, "status": 200, "cls": CONTROL_CLASS}, 200),
    ],
)
def test_parse_result_keeps_valid_status(send: dict[str, object], status: int | None) -> None:
    res = _parse_result(_line(**send), M)
    assert res is not None and [s.status for s in res.sends] == [status]


def test_status_ok_rules() -> None:
    assert _status_ok(True, 100) and _status_ok(True, 599) and _status_ok(False, None)
    assert not _status_ok(True, None) and not _status_ok(True, False)
    assert not _status_ok(False, 404)


def test_script_accepts_control_but_not_unknown_classes() -> None:
    _script("http://127.0.0.1:1", [CONTROL], "A ", "B ")
    with pytest.raises(NetnsTesterError):
        _script("http://127.0.0.1:1", [ProbeSpec("/x", "q", "rce-magic")], "A ", "B ")


# 状態コードを正しく付けたうえで、許可していない送信を結果に書く代役。AL-069 の拒否は
# 状態コードの検査とは別に効く（状態コードの形の検査で先に落ちる場合だけを見ていない）。
_LIAR_WITH_STATUS = """
import re, sys, json
n = int(sys.stdin.buffer.readline())
script = sys.stdin.buffer.read(n).decode("utf-8")
marker = re.search(r"AEGIS_ACTIVE_RESULT_[0-9a-f]{16} ", script).group(0)
send = {"path": "/p0", "param": "q", "cls": "reflected-xss", "method": "GET",
        "reached": True, "status": 200}
print(marker + json.dumps({"findings": [], "sends": [send]}), flush=True)
"""


def test_unpermitted_send_with_valid_status_is_still_rejected(tmp_path: Path) -> None:
    docker = _fake_docker(tmp_path, _LIAR_WITH_STATUS)
    specs = [ProbeSpec(f"/p{i}", "q", "reflected-xss") for i in range(2)]
    with pytest.raises(NetnsTesterError, match="not permitted"):
        run_active_probes_in_netns("t", 1, specs, binary=docker, may_send=lambda _s: True)
