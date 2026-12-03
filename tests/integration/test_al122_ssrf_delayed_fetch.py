"""AL-122 4 回目の再レビュー（2026-12-03、ADR-034 条件 4）R4-1 / FR08 / T24。

ssrf で、受けた URL の取得を応答を返した後に遅らせるだけの修正後（脆弱性は残る）が、以前は
PASS になった。おとりの被弾を応答の直後に 1 回だけ確かめていたため。再生の最後に猶予
（``SSRF_GRACE_SECONDS``）を置いて、まだ被弾していない ssrf の送信を見直す。

ループバックだけを使う合成のスタブ（固定の合成フィクスチャ）。外部の URL には出ない。
"""

from __future__ import annotations

import contextlib
import http.server
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from aegis_adapters import active_tester
from aegis_adapters.active_tester import LocalCanary, ProbeSpec, run_active_probes

pytestmark = pytest.mark.safety

SSRF = ProbeSpec("/fetch", "url", "ssrf")


@contextmanager
def _stub(delay: float) -> Iterator[str]:
    """`/fetch?url=` に即座に 200 を返し、`delay` 秒後に別スレッドで URL を取得するスタブ。"""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            q = urllib.parse.urlparse(self.path)
            target = urllib.parse.parse_qs(q.query).get("url", [""])[0]
            if q.path == "/fetch" and target.startswith("http://127.0.0.1:"):

                def later() -> None:
                    time.sleep(delay)
                    with contextlib.suppress(OSError):
                        # ループバックのおとりだけ
                        urllib.request.urlopen(target, timeout=2).read()  # noqa: S310

                threading.Thread(target=later, daemon=True).start()
            body = b"accepted"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()


def test_delayed_fetch_after_response_is_still_found() -> None:
    with _stub(delay=0.3) as base, LocalCanary() as canary:
        res = run_active_probes(base, [SSRF], canary=canary)
    assert [f.cls for f in res.findings] == ["ssrf"]


def test_immediate_fetch_is_found_without_waiting_for_grace() -> None:
    with _stub(delay=0.0) as base, LocalCanary() as canary:
        res = run_active_probes(base, [SSRF], canary=canary)
    assert [f.cls for f in res.findings] == ["ssrf"]


def test_no_fetch_waits_at_most_the_grace_and_finds_nothing() -> None:
    """取得しない（正しく直した）側は、猶予の間だけ待って所見なし。"""

    with _stub(delay=3600.0) as base, LocalCanary() as canary:
        t0 = time.monotonic()
        res = run_active_probes(base, [SSRF], canary=canary)
        elapsed = time.monotonic() - t0
    assert res.findings == ()
    assert active_tester.SSRF_GRACE_SECONDS <= elapsed < active_tester.SSRF_GRACE_SECONDS + 2.0


def test_grace_is_bounded_and_positive() -> None:
    assert 0.5 <= active_tester.SSRF_GRACE_SECONDS <= 5.0
