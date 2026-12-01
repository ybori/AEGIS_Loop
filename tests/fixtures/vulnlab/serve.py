"""合成アプリ vulnlab をコンテナ内で起動する入口（利用者アプリの代役、試験専用）。

    python -B /app/serve.py <port>

ループバック（127.0.0.1）だけで待ち受ける。外部には公開しない（対象は network none で動く）。
"""

from __future__ import annotations

import http.server
import sys

from app import _Handler  # /app が sys.path の先頭（スクリプトのある場所）

if __name__ == "__main__":
    port = int(sys.argv[1])
    http.server.ThreadingHTTPServer(("127.0.0.1", port), _Handler).serve_forever()
