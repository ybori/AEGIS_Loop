"""AL-122（AL-101 G7-F2）: netns 内の検査器が送信ごとの状態コードを返し、ホストが検査する。

再検証の PASS 条件（`verify_active_fix` の到達の振る舞い）は状態コードに頼るので、検査器の
結果の行で状態コードが欠ける・形が違う記録は読み飛ばさずに拒否する（届いた送信は 100〜599 の
整数、届かなかった送信は null）。無害な対照の要求（CONTROL_CLASS）も同じ経路で送れる。

AL-122 再レビュー（N1・N2）: 対照の要求は実行ごとの乱数の値（ProbeSpec.value、形は 12 桁の数字の列）
を送り、応答の要約（ControlResponse）を返す。値の形が違う spec・攻撃のクラスに値を付けた spec は
送らない。結果の行の要約が欠ける・形が違う・対照以外に付いている記録は拒否する。

Docker は使わず、製品と同じ固定の起動部とスクリプトをこの場の Python で動かす。送り先は
ループバックの合成アプリ（VulnLab）だけ。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_adapters.active_tester import (
    CONTROL_CLASS,
    ControlResponse,
    ProbeSpec,
    run_active_probes,
)
from aegis_api.active_netns import (
    NetnsTesterError,
    _parse_gate,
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
VALUE = "123456789012"
CONTROL = ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value=VALUE)
SUMMARY = {
    "content_type": "text/html",
    "body_digest": "0" * 32,
    "body_empty": False,
    "body_reflected": True,
    "location_digest": "",
    "location_reflected": False,
}


# 攻撃のクラスの送信が届いたときの確認の応答の要約（AL-122 3 回目の再レビュー N-A。無いと拒否する）
RESPONSE = {**SUMMARY, "body_reflected": False}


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
    # 対照の要求は所見にならない。対照にだけ応答の要約が付く（値を本文に返すページ）
    assert [(f.path, f.cls) for f in res.findings] == [("/xss_vuln", "reflected-xss")]
    control = res.sends[0].control
    assert control is not None and control.body_reflected and not control.body_empty
    assert control.content_type == "text/html" and control.location_digest == ""
    assert res.sends[1].control is None and res.sends[2].control is None
    with _closed_port() as url:
        res = _parse_result(_run_script(url, [CONTROL, XSS]), marker)
    assert res is not None
    assert [(s.reached, s.status) for s in res.sends] == [(False, None), (False, None)]


def test_in_process_tester_records_the_same_statuses() -> None:
    with VulnLab() as lab:
        res = run_active_probes(lab.base_url, [CONTROL, XSS, MISSING])
        driver = _parse_result(_run_script(lab.base_url, [CONTROL]), "AEGIS_ACTIVE_RESULT_test ")
    assert [s.status for s in res.sends] == [200, 200, 404]
    assert all(f.cls != CONTROL_CLASS for f in res.findings)
    # netns の検査器と同じプロセスの検査器は同じ要約を返す（両側の比較に使える）
    assert driver is not None and driver.sends[0].control == res.sends[0].control


def test_control_summary_removes_the_value_before_digesting() -> None:
    other = ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value="987654321098")
    with VulnLab() as lab:
        res = run_active_probes(lab.base_url, [CONTROL, other])
    a, b = (s.control for s in res.sends)
    assert isinstance(a, ControlResponse) and isinstance(b, ControlResponse)
    # 値だけが違う同じページ: 値を置き換えた本文のダイジェストは同じ
    assert a == b and a.body_reflected


@pytest.mark.parametrize(
    "spec",
    [
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS),  # 値が無い
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value="1"),  # 旧来の公開の固定値
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value="12345678901a"),
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value="012345678901"),
        ProbeSpec("/xss_vuln", "q", CONTROL_CLASS, value="<svg/onload=alert(1)>"),
        ProbeSpec("/xss_vuln", "q", "reflected-xss", value=VALUE),  # 攻撃のクラスに値
    ],
)
def test_specs_with_invalid_values_are_not_sent(spec: ProbeSpec) -> None:
    with VulnLab() as lab, pytest.raises(ValueError):
        run_active_probes(lab.base_url, [XSS, spec])
    with pytest.raises(NetnsTesterError):
        _script("http://127.0.0.1:1", [spec], "A ", "B ")
    gate = {"path": spec.path, "param": spec.param, "cls": spec.cls, "method": "GET"}
    with pytest.raises(NetnsTesterError):
        _parse_gate(json.dumps({**gate, "value": spec.value}))


@pytest.mark.parametrize(
    "send",
    [
        # 確認の応答の要約は正しい形のまま、状態コードだけが違う（3 回目の再レビューで要約を足した）
        {"reached": True, "response": RESPONSE},  # 状態コードが無い
        {"reached": True, "status": None, "response": RESPONSE},
        {"reached": True, "status": True, "response": RESPONSE},
        {"reached": True, "status": "200", "response": RESPONSE},
        {"reached": True, "status": 200.0, "response": RESPONSE},
        {"reached": True, "status": 99, "response": RESPONSE},
        {"reached": True, "status": 600, "response": RESPONSE},
        {"reached": False, "status": 200},  # 届いていないのに状態コードがある
    ],
)
def test_parse_result_rejects_malformed_status(send: dict[str, object]) -> None:
    with pytest.raises(NetnsTesterError):
        _parse_result(_line(**send), M)


@pytest.mark.parametrize(
    ("send", "status"),
    [
        # 届いた攻撃の送信には確認の応答の要約が要る（3 回目の再レビュー N-A。無い記録は
        # test_al122_target_summary.py で拒否を確かめる）
        ({"reached": True, "status": 500, "response": RESPONSE}, 500),
        ({"reached": False, "status": None}, None),
        ({"reached": False}, None),
        (
            {
                "reached": True,
                "status": 200,
                "cls": CONTROL_CLASS,
                "value": VALUE,
                "control": SUMMARY,
            },
            200,
        ),
        ({"reached": False, "status": None, "cls": CONTROL_CLASS, "value": VALUE}, None),
    ],
)
def test_parse_result_keeps_valid_status(send: dict[str, object], status: int | None) -> None:
    res = _parse_result(_line(**send), M)
    assert res is not None and [s.status for s in res.sends] == [status]


@pytest.mark.parametrize(
    "send",
    [
        # 届いた対照の要求に要約が無い
        {"reached": True, "status": 200, "cls": CONTROL_CLASS, "value": VALUE},
        {"reached": True, "status": 200, "cls": CONTROL_CLASS, "value": VALUE, "control": None},
        # 対照の値の形が違う・無い
        {"reached": True, "status": 200, "cls": CONTROL_CLASS, "control": SUMMARY},
        {"reached": True, "status": 200, "cls": CONTROL_CLASS, "value": "1", "control": SUMMARY},
        # 攻撃のクラスに値・要約
        # （確認の応答の要約は正しい形で付けたうえで。3 回目の再レビュー N-A）
        {"reached": True, "status": 200, "value": VALUE, "response": RESPONSE},
        {"reached": True, "status": 200, "control": SUMMARY, "response": RESPONSE},
        # 届かなかった対照に要約
        {"reached": False, "cls": CONTROL_CLASS, "value": VALUE, "control": SUMMARY},
        # 要約の形が違う
        *(
            {"reached": True, "status": 200, "cls": CONTROL_CLASS, "value": VALUE, "control": c}
            for c in (
                {**SUMMARY, "body_digest": "x" * 32},
                {**SUMMARY, "body_digest": "0" * 31},
                {**SUMMARY, "location_digest": "zz"},
                {**SUMMARY, "content_type": "Text/HTML; charset=x"},
                {**SUMMARY, "body_empty": "no"},
                {**SUMMARY, "body_reflected": 1},
                {**SUMMARY, "extra": 1},
                {k: v for k, v in SUMMARY.items() if k != "location_reflected"},
                "summary",
            )
        ),
    ],
)
def test_parse_result_rejects_malformed_control_records(send: dict[str, object]) -> None:
    with pytest.raises(NetnsTesterError):
        _parse_result(_line(**send), M)


def test_parse_result_keeps_the_control_summary() -> None:
    send = {"reached": True, "status": 200, "cls": CONTROL_CLASS, "value": VALUE}
    res = _parse_result(_line(**send, control=SUMMARY), M)
    assert res is not None
    (s,) = res.sends
    assert s.spec.value == VALUE and s.control == ControlResponse(**SUMMARY)  # type: ignore[arg-type]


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
# 3 回目の再レビュー（N-A）で、確認の応答の要約も正しい形で付けた
# （要約の検査で先に落ちないように）。
_LIAR_WITH_STATUS = """
import re, sys, json
n = int(sys.stdin.buffer.readline())
script = sys.stdin.buffer.read(n).decode("utf-8")
marker = re.search(r"AEGIS_ACTIVE_RESULT_[0-9a-f]{16} ", script).group(0)
send = {"path": "/p0", "param": "q", "cls": "reflected-xss", "method": "GET",
        "reached": True, "status": 200,
        "response": {"content_type": "text/html", "body_digest": "0" * 32, "body_empty": False,
                     "body_reflected": False, "location_digest": "", "location_reflected": False}}
print(marker + json.dumps({"findings": [], "sends": [send]}), flush=True)
"""


def test_unpermitted_send_with_valid_status_is_still_rejected(tmp_path: Path) -> None:
    docker = _fake_docker(tmp_path, _LIAR_WITH_STATUS)
    specs = [ProbeSpec(f"/p{i}", "q", "reflected-xss") for i in range(2)]
    with pytest.raises(NetnsTesterError, match="not permitted"):
        run_active_probes_in_netns("t", 1, specs, binary=docker, may_send=lambda _s: True)
