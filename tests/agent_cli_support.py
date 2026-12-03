"""AL-050: 偽の AI エージェント CLI（claude / docker+codex）を作る試験部品。

本物の ``claude`` / ``codex`` は一切起動しない。偽スクリプトは受け取った引数・環境変数・
作業ディレクトリ・標準入力をログ（JSON 行）に書き、用意した標準出力を返す。
環境変数は AEGIS 側で消されるため、
ログの場所や応答はスクリプト本文に埋め込む。
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from tests.model_server_support import proposal_json

_SCRIPT = """#!{python} -I
import json, os, sys, time
LOG = {log!r}
OUT = {out!r}
argv = sys.argv
if len(argv) > 1 and argv[1] == "kill":
    with open(LOG + ".kill", "a", encoding="utf-8") as f:
        f.write(json.dumps(argv[1:]) + "\\n")
    sys.exit(0)
# AL-117: 停止の確認（rm -f → container inspect）。コンテナは残っていない（No such container）
if len(argv) > 1 and argv[1] in ("rm", "container"):
    with open(LOG + ".cleanup", "a", encoding="utf-8") as f:
        f.write(json.dumps(argv[1:]) + "\\n")
    if argv[1] == "container":
        sys.stderr.write("Error response from daemon: No such container: " + argv[-1] + "\\n")
        sys.exit(1)
    sys.exit(0)
data = sys.stdin.buffer.read()
cwd = os.getcwd()
rec = {{
    "argv": argv[1:],
    "cwd": cwd,
    "cwd_entries": sorted(os.listdir(cwd)),
    "cwd_mode": oct(os.stat(cwd).st_mode & 0o777),
    "env": dict(os.environ),
    "stdin": data.decode("utf-8", "replace"),
}}
with open(LOG, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\\n")
time.sleep({sleep!r})
with open(OUT, "rb") as f:
    body = f.read()
sys.stdout.buffer.write(body * {repeat!r})
sys.stdout.flush()
sys.exit({code!r})
"""


@dataclass
class FakeCli:
    path: Path
    log: Path
    out: Path

    def calls(self) -> list[dict[str, object]]:
        if not self.log.exists():
            return []
        return [json.loads(x) for x in self.log.read_text(encoding="utf-8").splitlines()]

    def kills(self) -> list[list[str]]:
        p = Path(str(self.log) + ".kill")
        if not p.exists():
            return []
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]

    def cleanups(self) -> list[list[str]]:
        """停止の確認（``rm -f`` と ``container inspect``）の呼び出し（AL-117）。"""

        p = Path(str(self.log) + ".cleanup")
        if not p.exists():
            return []
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]

    def set_output(self, body: str | bytes) -> None:
        self.out.write_bytes(body.encode("utf-8") if isinstance(body, str) else body)


def make_fake_cli(
    directory: Path,
    name: str,
    output: str | bytes,
    *,
    exit_code: int = 0,
    sleep: float = 0.0,
    repeat: int = 1,
) -> FakeCli:
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o755)  # noqa: S103 - 試験用の偽実行ファイルの置き場
    log = directory / f"{name}.log.jsonl"
    out = directory / f"{name}.out"
    fake = FakeCli(directory / name, log, out)
    fake.set_output(output)
    script = _SCRIPT.format(
        python=sys.executable,
        log=str(log),
        out=str(out),
        sleep=sleep,
        repeat=repeat,
        code=exit_code,
    )
    fake.path.write_text(script, encoding="utf-8")
    os.chmod(fake.path, 0o755)  # noqa: S103 - 試験用の偽実行ファイル
    return fake


def claude_envelope(
    result: str | None = None,
    *,
    num_turns: object = 1,
    subtype: str = "success",
    is_error: object = False,
    permission_denials: object = (),
    **extra: object,
) -> str:
    """``claude -p --output-format json`` の結果 1 件の形をまねた偽の応答。"""

    env: dict[str, object] = {
        "type": "result",
        "subtype": subtype,
        "is_error": is_error,
        "duration_ms": 1234,
        "duration_api_ms": 1000,
        "num_turns": num_turns,
        "result": proposal_json() if result is None else result,
        "session_id": "00000000-0000-0000-0000-000000000000",
        "total_cost_usd": 0.0123,
        "usage": {"input_tokens": 321, "output_tokens": 123},
        "permission_denials": list(permission_denials)
        if isinstance(permission_denials, tuple)
        else permission_denials,
    }
    env.update(extra)
    return json.dumps(env)


def codex_events(
    text: str | None = None, *, extra_items: list[dict[str, object]] | None = None
) -> str:
    """``codex exec --json`` のイベント列（JSONL）の形をまねた偽の応答。"""

    events: list[dict[str, object]] = [
        {"type": "thread.started", "thread_id": "t-1"},
        {"type": "turn.started"},
        {"type": "item.completed", "item": {"id": "item_0", "type": "reasoning", "text": "..."}},
    ]
    for item in extra_items or []:
        events.append({"type": "item.completed", "item": item})
    events.append(
        {
            "type": "item.completed",
            "item": {
                "id": "item_1",
                "type": "agent_message",
                "text": proposal_json() if text is None else text,
            },
        }
    )
    events.append({"type": "turn.completed", "usage": {"input_tokens": 200, "output_tokens": 50}})
    return "\n".join(json.dumps(e) for e in events) + "\n"
