"""能動検査の的となる合成アプリ（標準ライブラリのみ、ループバック限定）。

各クラスに「脆弱」版と「安全な双子」を置く。攻撃的な副作用は持たせない
（コマンド実行は echo のみ、ファイル読みは実在ファイルの読み取りのみ）。正解は
ground_truth.json に凍結し、検査器の再現率と誤検出をそれで採点する。
"""

from __future__ import annotations

import html
import http.server
import json
import os
import socket
import sqlite3
import subprocess
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse

GROUND_TRUTH = Path(__file__).with_name("ground_truth.json")


def _q(path_qs: str, name: str) -> str:
    return (parse_qs(urlparse(path_qs).query).get(name, [""]) or [""])[0]


def _expand_entities(doc: str, *, resolve_system: bool) -> str:
    """意図的に脆弱な最小の XML 実体展開（合成フィクスチャ）。

    標準ライブラリの XML パーサは外部実体を既定で解決しないため、XXE を再現するための
    自前の展開器。resolve_system=True のときだけ SYSTEM "file://…" をファイル内容に置換する。
    安全版（False）は SYSTEM 実体を解決せず空に落とす。
    """

    import re

    m = re.search(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"file://([^"]+)"\s*>', doc)
    if not m:
        return doc
    name, path = m.group(1), m.group(2)
    if resolve_system:
        try:
            value = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            value = ""
    else:
        value = ""  # 安全版: 外部実体を解決しない
    body = re.sub(r"<!DOCTYPE.*?\]>", "", doc, flags=re.DOTALL)
    return body.replace(f"&{name};", value)


class _Handler(http.server.BaseHTTPRequestHandler):
    # 真なら「修正後の双子」: *_vuln の path でも安全版を返す
    # （同じ URL・異なるビルドの代役、AL-056）
    patched = False

    def log_message(self, *a: object) -> None:  # 静かに
        pass

    def _send(self, code: int, body: str, *, ctype: str = "text/html", location: str = "") -> None:
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        route = urlparse(self.path).path
        try:
            self._route(route)
        except Exception as e:
            self._send(500, f"error: {html.escape(str(e))}")

    def _route(self, route: str) -> None:
        if self.patched and route.endswith("_vuln"):
            route = route.removesuffix("_vuln") + "_safe"
        if route == "/xss_vuln":
            q = _q(self.path, "q")
            self._send(200, f"<html><body>results for {q}</body></html>")
        elif route == "/xss_safe":
            q = _q(self.path, "q")
            self._send(200, f"<html><body>results for {html.escape(q)}</body></html>")
        elif route == "/sqli_vuln":
            uid = _q(self.path, "id")
            con = sqlite3.connect(":memory:")
            con.execute("CREATE TABLE u(id INTEGER, name TEXT)")
            con.execute("INSERT INTO u VALUES (1, 'alice')")
            rows = con.execute(f"SELECT name FROM u WHERE id = {uid}").fetchall()  # noqa: S608
            self._send(200, f"user: {rows}")
        elif route == "/sqli_safe":
            uid = _q(self.path, "id")
            con = sqlite3.connect(":memory:")
            con.execute("CREATE TABLE u(id INTEGER, name TEXT)")
            con.execute("INSERT INTO u VALUES (1, 'alice')")
            try:
                rows = con.execute("SELECT name FROM u WHERE id = ?", (int(uid),)).fetchall()
            except ValueError:
                self._send(400, "bad id")
                return
            self._send(200, f"user: {rows}")
        elif route == "/redirect_vuln":
            self._send(302, "redirecting", location=_q(self.path, "next"))
        elif route == "/redirect_safe":
            nxt = _q(self.path, "next")
            ok = nxt.startswith("/") and not nxt.startswith("//")
            self._send(302, "redirecting", location=nxt if ok else "/")
        elif route == "/read_vuln":
            name = _q(self.path, "name")
            base = Path(__file__).parent
            self._send(200, (base / name).read_text(encoding="utf-8", errors="replace"))
        elif route == "/read_safe":
            name = _q(self.path, "name")
            base = Path(__file__).parent.resolve()
            target = (base / name).resolve()
            if not str(target).startswith(str(base) + os.sep):
                self._send(400, "bad path")
                return
            self._send(200, target.read_text(encoding="utf-8", errors="replace"))
        elif route == "/ping_vuln":
            host = _q(self.path, "host")
            out = subprocess.run(  # noqa: S602 - 合成フィクスチャの意図的な脆弱性。echo のみ。
                f"echo pinging {host}", shell=True, capture_output=True, text=True, timeout=5
            ).stdout
            self._send(200, f"<pre>{out}</pre>")
        elif route == "/ping_safe":
            host = _q(self.path, "host")
            out = subprocess.run(  # noqa: S603 - shell なし・固定 argv・echo のみ
                ["echo", "pinging", host],  # noqa: S607 - 固定 argv の echo
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
            self._send(200, f"<pre>{html.escape(out)}</pre>")
        elif route == "/ssti_vuln":
            tpl = _q(self.path, "tpl")
            import re

            # {{式}} をサーバ側で評価する（意図的な SSTI）。算術のみでも評価されれば積が出る。
            out = re.sub(
                r"\{\{(.+?)\}\}",
                lambda m: str(eval(m.group(1), {"__builtins__": {}}, {})),  # noqa: S307
                tpl,
            )
            # 出力はエスケープ（この endpoint の脆弱性は SSTI のみ。反射 XSS は別で扱う）
            self._send(200, f"<html><body>{html.escape(out)}</body></html>")
        elif route == "/ssti_safe":
            tpl = _q(self.path, "tpl")
            self._send(200, f"<html><body>{html.escape(tpl)}</body></html>")
        elif route == "/xml_vuln":
            doc = _q(self.path, "doc")
            self._send(200, _expand_entities(doc, resolve_system=True), ctype="text/plain")
        elif route == "/xml_safe":
            doc = _q(self.path, "doc")
            self._send(200, _expand_entities(doc, resolve_system=False), ctype="text/plain")
        elif route == "/fetch_vuln":
            # 与えられた URL をサーバが取得する（意図的な SSRF）。
            url = _q(self.path, "url")
            import urllib.request

            with urllib.request.urlopen(url, timeout=3) as r:  # noqa: S310
                r.read(256)
            self._send(200, "fetched")
        elif route == "/fetch_safe":
            # 取得先を許可済みホストだけに限る（SSRF 対策）。
            url = _q(self.path, "url")
            host = urlparse(url).hostname or ""
            if host not in ("api.example.test",):
                self._send(400, "host not allowed")
                return
            self._send(200, "fetched")
        elif route == "/":
            self._send(200, "<html><body>vulnlab</body></html>")
        else:
            self._send(404, "not found")


class VulnLab:
    """ループバックに束ねた合成アプリ。with で起動・停止。

    patched=True は「修正後の双子」: 同じ path（*_vuln）で安全版を返す。修正の再検証で、
    修正前（patched=False）と同じプローブを同じ URL に再生するために使う（AL-056）。
    """

    def __init__(self, *, patched: bool = False) -> None:
        handler = type("_PatchedHandler", (_Handler,), {"patched": True}) if patched else _Handler
        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self._srv.server_address[1]
        self._t = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> VulnLab:
        self._t.start()
        return self

    def __exit__(self, *a: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def ground_truth() -> list[dict[str, str]]:
    return json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))["vulnerable"]


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
