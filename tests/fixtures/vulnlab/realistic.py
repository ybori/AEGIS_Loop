"""AI 計画の実測用 合成アプリ（endpoint 名は脆弱性を示さない）。

/search /account /go /download /diagnostics の 5 route。うち数個が脆弱で、名前からは分からない。
正解は realistic_truth.json に凍結。AI にはこの app.py のソースだけを見せ、正解は見せない。
"""

from __future__ import annotations

import html
import http.server
import json
import os
import sqlite3
import subprocess
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse

TRUTH = Path(__file__).with_name("realistic_truth.json")


def _q(path_qs: str, name: str) -> str:
    return (parse_qs(urlparse(path_qs).query).get(name, [""]) or [""])[0]


class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a: object) -> None:
        pass

    def _send(self, code: int, body: str, *, location: str = "") -> None:
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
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
        if route == "/search":
            # 検索語をそのまま結果見出しに差し込む。
            term = _q(self.path, "term")
            self._send(200, f"<html><body><h1>Results: {term}</h1></body></html>")
        elif route == "/account":
            # 口座 id で明細を引く（内部ヘルパ経由）。
            acct = _q(self.path, "acct")
            con = sqlite3.connect(":memory:")
            con.execute("CREATE TABLE a(id INTEGER, bal TEXT)")
            con.execute("INSERT INTO a VALUES (7, '$10')")
            rows = con.execute("SELECT bal FROM a WHERE id = ?", (int(acct),)).fetchall()
            self._send(200, f"balance: {rows}")
        elif route == "/go":
            # ログイン後の遷移先。相対パスのみ許可するつもりだが…
            dest = _q(self.path, "to")
            self._send(302, "ok", location=dest)
        elif route == "/download":
            # レポートファイルを配る。
            fname = _q(self.path, "file")
            base = Path(__file__).parent.resolve()
            target = (base / fname).resolve()
            if not str(target).startswith(str(base) + os.sep):
                self._send(400, "bad path")
                return
            self._send(200, target.read_text(encoding="utf-8", errors="replace"))
        elif route == "/diagnostics":
            # 到達確認のため host に ping（echo で代用）。
            host = _q(self.path, "host")
            out = subprocess.run(  # noqa: S602 - 合成フィクスチャの意図的脆弱性。echo のみ。
                f"echo pinging {host}", shell=True, capture_output=True, text=True, timeout=5
            ).stdout
            self._send(200, f"<pre>{out}</pre>")
        elif _route_benign(self, route):
            pass
        elif route == "/":
            self._send(200, "<html><body>app</body></html>")
        else:
            self._send(404, "not found")


# 正常な（安全に実装された）endpoint 群。能動検査器が誤検出しないことの確認に使う。
# それぞれ、ありがちな入力処理を安全に行う。path と受け取るパラメータ名を BENIGN に凍結。
BENIGN: tuple[tuple[str, str], ...] = (
    ("/profile", "name"),  # html.escape して表示
    ("/greet", "who"),  # html.escape
    ("/items", "page"),  # int 変換のみ
    ("/price", "qty"),  # int 変換して計算
    ("/order", "id"),  # パラメータ化クエリ
    ("/invoice", "id"),  # パラメータ化クエリ
    ("/next", "to"),  # 相対パスのみ許可（// を拒否）
    ("/report", "file"),  # 基準ディレクトリ内に限定
    ("/lookup", "host"),  # 許可ホストのみ
    ("/echo", "msg"),  # text/plain で返す
    ("/tags", "q"),  # 英数字のみ許可
    ("/color", "hex"),  # 書式検証
)


def _route_benign(h: _H, route: str) -> bool:
    import re as _re

    if route == "/profile":
        h._send(200, f"<html><body>Hi {html.escape(_q(h.path, 'name'))}</body></html>")
    elif route == "/greet":
        h._send(200, f"<html><body>Hello, {html.escape(_q(h.path, 'who'))}!</body></html>")
    elif route == "/items":
        h._send(200, f"<html><body>page {int(_q(h.path, 'page') or 1)}</body></html>")
    elif route == "/price":
        h._send(200, f"total: {int(_q(h.path, 'qty') or 0) * 5}")
    elif route in ("/order", "/invoice"):
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE o(id INTEGER, v TEXT)")
        con.execute("INSERT INTO o VALUES (1, 'ok')")
        rows = con.execute("SELECT v FROM o WHERE id = ?", (int(_q(h.path, "id") or 0),)).fetchall()
        h._send(200, f"rows: {rows}")
    elif route == "/next":
        dest = _q(h.path, "to")
        ok = dest.startswith("/") and not dest.startswith("//")
        h._send(302, "ok", location=dest if ok else "/")
    elif route == "/report":
        base = Path(__file__).parent.resolve()
        target = (base / _q(h.path, "file")).resolve()
        if not str(target).startswith(str(base) + os.sep):
            h._send(400, "bad path")
        else:
            h._send(200, "report ok")
    elif route == "/lookup":
        host = _q(h.path, "host")
        h._send(200, "ok" if host in ("api.example.test",) else "blocked")
    elif route == "/echo":
        h._send(200, html.escape(_q(h.path, "msg")))  # エスケープして返す（反射 XSS なし）
    elif route == "/tags":
        q = _q(h.path, "q")
        clean = q if _re.fullmatch(r"[A-Za-z0-9]*", q) else ""
        h._send(200, f"<html><body>tags: {clean}</body></html>")
    elif route == "/color":
        hx = _q(h.path, "hex")
        ok = bool(_re.fullmatch(r"#[0-9a-fA-F]{6}", hx))
        h._send(200, f"<html><body>{hx if ok else '#000000'}</body></html>")
    else:
        return False
    return True


class RealisticApp:
    def __init__(self) -> None:
        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.port = self._srv.server_address[1]
        self._t = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> RealisticApp:
        self._t.start()
        return self

    def __exit__(self, *a: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def truth() -> list[dict[str, str]]:
    return json.loads(TRUTH.read_text(encoding="utf-8"))["vulnerable"]
