"""AL-043 試験用: 127.0.0.1 上の偽モデルサーバー（OpenAI 互換 / Anthropic Messages）。

外部ネットワーク・実キーは使わない。受け取った要求（パス・ヘッダー・本文）を記録する。
"""

from __future__ import annotations

import json
import secrets
import string
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass
class Recorded:
    path: str
    headers: dict[str, str]
    body: bytes

    def json(self) -> dict[str, object]:
        obj = json.loads(self.body)
        assert isinstance(obj, dict)
        return obj


@dataclass
class FakeModelServer:
    kind: str = "openai"  # "openai" | "anthropic"
    content: str = ""  # モデル本文（JSON 文字列など）
    status: int = 200
    redirect_to: str | None = None
    delay: float = 0.0
    raw_body: bytes | None = None  # 指定時は応答本文をそのまま返す
    extra_message: dict[str, object] = field(default_factory=dict)
    extra_blocks: list[dict[str, object]] = field(default_factory=list)
    usage: dict[str, int] | None = None
    requests: list[Recorded] = field(default_factory=list)
    port: int = 0

    @property
    def base_url(self) -> str:
        if self.kind == "openai":
            return f"http://127.0.0.1:{self.port}/v1"
        return f"http://127.0.0.1:{self.port}"

    def response_body(self) -> bytes:
        if self.raw_body is not None:
            return self.raw_body
        if self.kind == "openai":
            message: dict[str, object] = {"role": "assistant", "content": self.content}
            message.update(self.extra_message)
            obj: dict[str, object] = {
                "id": "chatcmpl-test",
                "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                "usage": self.usage or {"prompt_tokens": 120, "completion_tokens": 80},
            }
        else:
            blocks: list[dict[str, object]] = [*self.extra_blocks]
            blocks.append({"type": "text", "text": self.content})
            obj = {
                "id": "msg_test",
                "type": "message",
                "role": "assistant",
                "content": blocks,
                "stop_reason": "end_turn",
                "usage": self.usage or {"input_tokens": 110, "output_tokens": 70},
            }
        return json.dumps(obj).encode("utf-8")


@contextmanager
def serve(server: FakeModelServer) -> Iterator[FakeModelServer]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            server.requests.append(
                Recorded(self.path, {k.lower(): v for k, v in self.headers.items()}, body)
            )
            if server.delay:
                time.sleep(server.delay)
            if server.redirect_to is not None:
                self.send_response(302)
                self.send_header("Location", server.redirect_to)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            data = server.response_body()
            try:
                self.send_response(server.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except OSError:
                pass  # クライアントが時間切れで切断した

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    server.port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        yield server
    finally:
        httpd.shutdown()
        httpd.server_close()


def proposal_json(
    *,
    path: str = "app/tasks.py",
    rationale: str = "入力を検証する修正。",
    tests: tuple[str, ...] = ("test_validates_input",),
) -> str:
    diff = (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        "@@ -1,2 +1,3 @@\n-bad\n+good\n+safe\n"
    )
    return json.dumps({"rationale": rationale, "diff": diff, "tests_suggested": list(tests)})


def fake_api_key() -> str:
    """実在形式に似せない試験用キー（実行時生成）。"""

    return "test-model-key-" + secrets.token_hex(12)


def fake_aws_like_secret() -> str:
    """マスク規則（aws_access_key）に当たる秘密らしき文字列を実行時に生成する（実在しない）。"""

    alphabet = string.ascii_uppercase + string.digits
    return "AK" + "IA" + "".join(secrets.choice(alphabet) for _ in range(16))


def fake_github_like_token() -> str:
    """マスク規則（github_token）に当たる文字列を実行時に生成する（実在しない）。"""

    alphabet = string.ascii_letters + string.digits
    return "gh" + "p_" + "".join(secrets.choice(alphabet) for _ in range(36))
