"""AL-069: netns 内の検査器が、各送信の直前にホストの判定（may_send）を待つことを確かめる。

製品の送信は対象の netns に参加した使い捨てコンテナ 1 つで束ごとに行う。コンテナの中の検査器は
各送信の直前に問い合わせ行を出し、ホストが標準入力に許可（1）か拒否（0）を書くまで送らない。
コンテナは束ごとに 1 つのままで、送信ごとには起動しない。

ここでは Docker を使わず、`docker` の代役（引数から固定イメージの後ろの `python ...` を取り出して
同じ Python で実行するだけ）で、検査器のソース・起動部・ホスト側の手順をそのまま動かす。
送り先はこのテストが 127.0.0.1 に立てた数えるだけのサーバ（実際に届いた要求の数を数える）。
実 Docker の経路は tests/integration/test_app_lab_docker.py。
"""

from __future__ import annotations

import http.server
import sys
import threading
import time
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from aegis_adapters.active_tester import ProbeSpec
from aegis_api.active_netns import TESTER_IMAGE, NetnsTesterError, run_active_probes_in_netns

pytestmark = pytest.mark.safety


class _Echo(http.server.BaseHTTPRequestHandler):
    hits: list[str]

    def log_message(self, *a: object) -> None:
        pass

    def do_GET(self) -> None:
        u = urllib.parse.urlsplit(self.path)
        self.server.hits.append(u.path)  # type: ignore[attr-defined]
        q = urllib.parse.parse_qs(u.query).get("q", [""])[0]
        body = f"<html>{q}</html>".encode()  # 反射する（reflected-xss の所見が出る）
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def _counting_server() -> Iterator[http.server.ThreadingHTTPServer]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    srv.hits = []  # type: ignore[attr-defined]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _fake_docker(tmp_path: Path, body: str) -> str:
    path = tmp_path / "docker"
    path.write_text(f"#!{sys.executable} -I\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return str(path)


# 固定イメージの後ろの `python <args>` を、同じ Python で（-I 付きで）実行するだけの代役。
_EXEC_TESTER = f"""
import os, sys
args = sys.argv[1:]
rest = args[args.index({TESTER_IMAGE!r}) + 1 :]
assert rest[0] == "python", rest
os.execv(sys.executable, [sys.executable, "-I", *rest[1:]])
"""

SPECS = [ProbeSpec(f"/p{i}", "q", "reflected-xss") for i in range(8)]


@pytest.mark.parametrize("k", [0, 1, 3, 7])
def test_in_lab_tester_waits_for_permission_before_each_send(tmp_path: Path, k: int) -> None:
    docker = _fake_docker(tmp_path, _EXEC_TESTER)
    asked: list[ProbeSpec] = []

    def may_send(spec: ProbeSpec) -> bool:
        asked.append(spec)
        return len(asked) <= k

    with _counting_server() as srv:
        port = srv.server_address[1]
        res = run_active_probes_in_netns("t", port, SPECS, binary=docker, may_send=may_send)
        hits = list(srv.hits)  # type: ignore[attr-defined]
    # 許可した k 本だけが対象に届き、拒否した後は問い合わせも送信も無い。
    assert hits == [s.path for s in SPECS[:k]]
    assert asked == SPECS[: k + 1]
    assert [s.spec for s in res.sends] == SPECS[:k]
    assert all(s.reached for s in res.sends)
    assert {f.path for f in res.findings} == {s.path for s in SPECS[:k]}


def test_without_gate_all_specs_are_sent(tmp_path: Path) -> None:
    docker = _fake_docker(tmp_path, _EXEC_TESTER)
    with _counting_server() as srv:
        res = run_active_probes_in_netns("t", srv.server_address[1], SPECS, binary=docker)
        hits = list(srv.hits)  # type: ignore[attr-defined]
    assert hits == [s.path for s in SPECS] and len(res.sends) == len(SPECS)


def test_unreachable_sends_are_recorded_only_for_permitted_specs(tmp_path: Path) -> None:
    import socket

    docker = _fake_docker(tmp_path, _EXEC_TESTER)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))  # listen しない（接続拒否）
    try:
        asked: list[ProbeSpec] = []

        def may_send(spec: ProbeSpec) -> bool:
            asked.append(spec)
            return len(asked) <= 2

        res = run_active_probes_in_netns(
            "t", s.getsockname()[1], SPECS, binary=docker, may_send=may_send
        )
    finally:
        s.close()
    assert [x.spec for x in res.sends] == SPECS[:2]
    assert [x.reached for x in res.sends] == [False, False] and res.findings == ()


# 問い合わせを無視して、許可していない送信を結果に書く代役（nonce はスクリプトから読む）。
_LIAR = """
import re, sys, json
n = int(sys.stdin.buffer.readline())
script = sys.stdin.buffer.read(n).decode("utf-8")
marker = re.search(r"AEGIS_ACTIVE_RESULT_[0-9a-f]{16} ", script).group(0)
send = {"path": "/p0", "param": "q", "cls": "reflected-xss", "method": "GET", "reached": True}
print(marker + json.dumps({"findings": [], "sends": [send]}), flush=True)
"""


def test_result_with_unpermitted_sends_is_rejected(tmp_path: Path) -> None:
    docker = _fake_docker(tmp_path, _LIAR)
    with pytest.raises(NetnsTesterError):
        run_active_probes_in_netns("t", 1, SPECS, binary=docker, may_send=lambda _s: True)


def test_tester_that_never_answers_times_out(tmp_path: Path) -> None:
    docker = _fake_docker(tmp_path, "import time\ntime.sleep(60)\n")
    started = time.monotonic()
    with pytest.raises(NetnsTesterError):
        run_active_probes_in_netns("t", 1, SPECS, binary=docker, timeout=1)
    assert time.monotonic() - started < 30


def test_gate_error_stops_the_tester(tmp_path: Path) -> None:
    # ホスト側の判定が例外を出したら送らない（コンテナを止めて例外を伝える）。
    docker = _fake_docker(tmp_path, _EXEC_TESTER)

    def boom(_spec: ProbeSpec) -> bool:
        raise RuntimeError("clock failed")

    with _counting_server() as srv:
        with pytest.raises(RuntimeError, match="clock failed"):
            run_active_probes_in_netns(
                "t", srv.server_address[1], SPECS, binary=docker, may_send=boom
            )
        hits = list(srv.hits)  # type: ignore[attr-defined]
    assert hits == []
