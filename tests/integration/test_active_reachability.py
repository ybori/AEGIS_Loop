"""固定検査器が「対象に届かなかった」と「所見なし」を区別すること（AL-056）。

ループバックの合成アプリ（vulnlab）と、固定の振る舞いをする最小のソケット
（接続拒否・応答しない・接続を切る）に対して、送信ごとの到達の有無を確かめる。
netns 内で動かす起動部（active_netns._script）も、同じスクリプトをこの場で実行して確かめる
（Docker 不要。Docker での実測は test_app_lab_docker.py）。
"""

from __future__ import annotations

import socket
import struct
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab  # noqa: E402

from aegis_adapters import active_tester  # noqa: E402
from aegis_adapters.active_tester import (  # noqa: E402
    LocalCanary,
    ProbeSpec,
    run_active_probes,
    run_active_tester,
)
from aegis_api.active_netns import _BOOT, NetnsTesterError, _parse_result, _script  # noqa: E402

pytestmark = pytest.mark.safety

XSS = ProbeSpec("/xss_vuln", "q", "reflected-xss")
SQLI = ProbeSpec("/sqli_vuln", "id", "sql-injection")  # 脆弱版は 500 を返す
SAFE_SQLI = ProbeSpec("/sqli_safe", "id", "sql-injection")  # 安全版は 400 を返す
MISSING = ProbeSpec("/does_not_exist", "q", "reflected-xss")  # 404


@contextmanager
def _closed_port() -> Iterator[str]:
    """bind だけして listen しない。保持している間、接続は拒否される。"""

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    try:
        yield f"http://127.0.0.1:{s.getsockname()[1]}"
    finally:
        s.close()


@contextmanager
def _silent_port() -> Iterator[str]:
    """listen するが accept も応答もしない（接続は成立し、応答待ちで時間切れになる）。"""

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    try:
        yield f"http://127.0.0.1:{s.getsockname()[1]}"
    finally:
        s.close()


@contextmanager
def _resetting_port() -> Iterator[str]:
    """accept した接続を、応答せずに RST で切る。"""

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    s.settimeout(0.2)
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except OSError:
                continue
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{s.getsockname()[1]}"
    finally:
        stop.set()
        t.join(timeout=2)
        s.close()


def test_any_http_status_counts_as_reached() -> None:
    with VulnLab() as lab:
        res = run_active_probes(lab.base_url, [XSS, SQLI, SAFE_SQLI, MISSING])
    assert [s.reached for s in res.sends] == [True, True, True, True]
    assert res.replayed == (XSS, SQLI, SAFE_SQLI, MISSING)
    assert {(f.path, f.cls) for f in res.findings} == {
        ("/xss_vuln", "reflected-xss"),
        ("/sqli_vuln", "sql-injection"),
    }


def test_connection_refused_is_not_reached() -> None:
    with _closed_port() as url:
        res = run_active_probes(url, [XSS, SQLI])
    assert res.findings == ()
    assert [s.reached for s in res.sends] == [False, False]
    assert res.reached_count == 0


def test_timeout_is_not_reached(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(active_tester, "_TIMEOUT", 0.5)
    with _silent_port() as url:
        res = run_active_probes(url, [XSS])
    assert res.findings == ()
    assert [s.reached for s in res.sends] == [False]


def test_connection_reset_is_not_reached() -> None:
    with _resetting_port() as url:
        res = run_active_probes(url, [XSS, SQLI])
    assert res.findings == ()
    assert [s.reached for s in res.sends] == [False, False]


def test_ssrf_reach_is_recorded_only_when_sent() -> None:
    ssrf = ProbeSpec("/fetch_vuln", "url", "ssrf")
    with VulnLab() as lab:
        # おとりが無ければ ssrf は送らない（sends にも載せない）。
        assert run_active_probes(lab.base_url, [ssrf]).sends == ()
        with LocalCanary() as canary:
            res = run_active_probes(lab.base_url, [ssrf], canary=canary)
    assert [s.reached for s in res.sends] == [True]
    assert [f.cls for f in res.findings] == ["ssrf"]
    with _closed_port() as url, LocalCanary() as canary:
        res = run_active_probes(url, [ssrf], canary=canary)
    assert [s.reached for s in res.sends] == [False] and res.findings == ()


def test_unsupported_class_is_not_sent() -> None:
    with VulnLab() as lab:
        res = run_active_probes(lab.base_url, [ProbeSpec("/xss_vuln", "q", "rce-magic")])
    assert res.sends == () and res.findings == ()


def test_run_active_tester_returns_same_findings() -> None:
    with VulnLab() as lab:
        legacy = run_active_tester(lab.base_url, [XSS, SQLI, SAFE_SQLI])
        new = run_active_probes(lab.base_url, [XSS, SQLI, SAFE_SQLI])
    assert {(f.path, f.param, f.cls) for f in legacy} == {
        (f.path, f.param, f.cls) for f in new.findings
    }


# --- netns 内の起動部（同じスクリプトをこの場で実行） ------------------------------------------


def _run_script(base_url: str, specs: list[ProbeSpec]) -> str:
    # AL-069: 製品と同じ固定の起動部で、長さ付きのソースと、各送信の許可（全て 1）を標準入力で渡す。
    marker = "AEGIS_ACTIVE_RESULT_test "
    src = _script(base_url, specs, marker, "AEGIS_ACTIVE_SEND_test ").encode("utf-8")
    proc = subprocess.run(  # noqa: S603 - 固定の起動部とこのテストのスクリプト
        [sys.executable, "-I", "-B", "-c", _BOOT],
        input=b"%d\n" % len(src) + src + b"1\n" * len(specs),
        capture_output=True,
        timeout=60,
        check=True,
    )
    return proc.stdout.decode("utf-8")


def test_netns_driver_reports_reach_per_send() -> None:
    marker = "AEGIS_ACTIVE_RESULT_test "
    with VulnLab() as lab:
        out = _run_script(lab.base_url, [XSS, MISSING])
    res = _parse_result(out, marker)
    assert res is not None
    assert [(s.spec, s.reached) for s in res.sends] == [(XSS, True), (MISSING, True)]
    assert [(f.path, f.cls) for f in res.findings] == [("/xss_vuln", "reflected-xss")]
    with _closed_port() as url:
        res = _parse_result(_run_script(url, [XSS, MISSING]), marker)
    assert res is not None and res.findings == ()
    assert [s.reached for s in res.sends] == [False, False]


M = "MARK "


@pytest.mark.parametrize(
    "line",
    [
        '[{"path": "/x", "param": "q", "cls": "reflected-xss", "evidence": "e"}]',  # 旧形式
        '{"findings": []}',  # 到達の記録が無い
        '{"findings": [], "sends": [{"path": "/x", "param": "q", "cls": "reflected-xss",'
        ' "method": "GET", "reached": "yes"}]}',  # reached が真偽値でない
        '{"findings": [], "sends": [{"path": "/x", "param": "q", "cls": "rce-magic",'
        ' "method": "GET", "reached": false}]}',  # 未知のクラス（読み飛ばさない）
        '{"findings": [], "sends": [{"param": "q", "cls": "reflected-xss",'
        ' "method": "GET", "reached": false}]}',  # path が無い
        '{"findings": [], "sends": ["x"]}',
        "not json",
    ],
)
def test_parse_result_rejects_malformed_records(line: str) -> None:
    with pytest.raises(NetnsTesterError):
        _parse_result(f"noise\n{M}{line}\n", M)


def test_parse_result_keeps_unreached_sends() -> None:
    line = (
        '{"findings": [], "sends": [{"path": "/x", "param": "q", "cls": "reflected-xss",'
        ' "method": "GET", "reached": false}]}'
    )
    res = _parse_result(f"{M}{line}\n", M)
    assert res is not None and [s.reached for s in res.sends] == [False]
    assert _parse_result("no marker here\n", M) is None
