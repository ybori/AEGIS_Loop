"""rules v2 の陽性ケース: 標準ライブラリ http.server（合成。実行しない）。"""
import http.server
import urllib.parse
import urllib.request


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        params = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        name = params.get("name", [""])[0]
        if "goto" in params:
            self.send_response(302)
            self.send_header("Location", params["goto"][0])
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("X-Lang", params.get("lang", ["en"])[0])
        self.end_headers()
        self.wfile.write(("<html><body>Hi " + name + "</body></html>").encode())
        if "fetch" in params:
            self.wfile.write(urllib.request.urlopen(params["fetch"][0]).read())
