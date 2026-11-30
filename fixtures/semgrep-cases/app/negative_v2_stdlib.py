"""rules v2 で検出してはならない書き方: 標準ライブラリ http.server（合成。実行しない）。"""
import html
import http.server
import json
import urllib.parse


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        params = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        name = params.get("name", [""])[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(name)))
        self.end_headers()
        self.wfile.write(("<html><body>Hi " + html.escape(name) + "</body></html>").encode())
        self.wfile.write(json.dumps({"name": name}).encode())

    def log_message(self, fmt, *args):
        print(fmt % args)


def render_plain(path):
    """do_GET 等の外では self.path を入口と見なさない。"""
    return "<p>{}</p>".format(path)
