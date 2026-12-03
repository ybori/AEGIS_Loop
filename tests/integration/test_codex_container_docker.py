"""AL-050 / ADR-022: Codex 用の強化コンテナ設定が実際の Docker で成り立つことの確認。

safety 付き（AL-115、SKIP 不可）。

本物の codex は使わない。ローカルにある python:3.13-slim（ADR-017 と同じダイジェスト固定の基底）に
偽の ``codex``（受け取った引数と環境の観察結果を最終メッセージとして返す）を入れたイメージを作り、
AEGIS が組み立てる ``docker run`` の引数そのままで動かす。Docker が無い環境では SKIP。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.model import ModelInput
from aegis_adapters.model_agent_cli import CodexCliModel, container_user
from aegis_adapters.model_remote import ModelConfig

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

BASE = "python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"

FAKE_CODEX = r"""#!/usr/local/bin/python3 -I
import json, os, sys
prompt = sys.stdin.read()
def can_write(p):
    try:
        with open(p, "w") as f:
            f.write("x")
        return True
    except OSError:
        return False
def status(key):
    for line in open("/proc/self/status"):
        if line.startswith(key + ":"):
            return line.split()[1]
obs = {
    "uid": os.getuid(),
    "cwd": os.getcwd(),
    "cwd_entries": sorted(os.listdir(".")),
    # 内容そのものは出さない（AL-118: モデルの出力の中の秘密らしい値は伏せられる）
    "auth_read_ok": open("/codex-home/auth.json").read() == '{"fake": "auth"}',
    "auth_writable": can_write("/codex-home/auth.json"),
    "root_writable": can_write("/aegis-probe"),
    "work_writable": can_write("/work/probe"),
    "cap_eff": status("CapEff"),
    "no_new_privs": status("NoNewPrivs"),
    "argv": sys.argv[1:],
    "has_prompt": "UNTRUSTED_DATA" in prompt,
    "env_names": sorted(os.environ),
}
text = json.dumps({
    "rationale": json.dumps(obs),
    "diff": "diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n"
            "@@ -1 +1 @@\n-a\n+b\n",
    "tests_suggested": [],
})
for ev in (
    {"type": "thread.started", "thread_id": "t"},
    {"type": "turn.started"},
    {"type": "item.completed", "item": {"id": "i", "type": "agent_message", "text": text}},
    {"type": "turn.completed", "usage": {"input_tokens": 1, "output_tokens": 1}},
):
    print(json.dumps(ev))
"""


def _docker() -> str | None:
    path = shutil.which("docker")
    if path is None:
        return None
    ok = subprocess.run(  # noqa: S603
        [path, "image", "inspect", BASE], capture_output=True, check=False, timeout=30
    )
    return path if ok.returncode == 0 else None


def test_codex_hardened_container_with_fake_codex(tmp_path: Path) -> None:
    docker = _docker()
    if docker is None:
        pytest.skip("docker or the pinned python base image is not available")
    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "codex").write_text(FAKE_CODEX, encoding="utf-8")
    (ctx / "Dockerfile").write_text(
        f"FROM {BASE}\nCOPY --chmod=0755 codex /usr/local/bin/codex\nUSER 10001:10001\n",
        encoding="utf-8",
    )
    iid = tmp_path / "iid"
    subprocess.run(  # noqa: S603
        [docker, "build", "--network", "none", "-q", "--iidfile", str(iid), str(ctx)],
        check=True,
        capture_output=True,
        timeout=300,
    )
    image = iid.read_text().strip()
    auth = tmp_path / "auth" / "auth.json"
    auth.parent.mkdir()
    auth.write_text('{"fake": "auth"}', encoding="utf-8")
    auth.chmod(0o644)  # コンテナ内の非 root 利用者が読めるように（試験用の偽ファイル）
    try:
        cfg = ModelConfig(
            provider="codex_cli",
            container_runtime=docker,
            container_image=image,
            codex_auth_file=str(auth),
            model="",
            timeout_seconds=120,
        )
        p = CodexCliModel(cfg).propose(ModelInput("summary", "run(x)", "app/x.py", "rule"))
    finally:
        subprocess.run([docker, "image", "rm", "-f", image], capture_output=True, check=False)  # noqa: S603
    obs = json.loads(p.rationale)
    assert obs["uid"] == container_user()[0] != 0
    assert obs["cwd"] == "/work" and obs["cwd_entries"] == []
    assert obs["auth_read_ok"] is True  # 認証ファイルを読める（内容は固定の偽の値と一致）
    assert obs["auth_writable"] is False  # 認証ファイルは読み取り専用
    assert obs["root_writable"] is False  # ルートは読み取り専用
    assert obs["work_writable"] is True  # 作業用 tmpfs だけ書ける
    assert int(obs["cap_eff"], 16) == 0  # 権限なし
    assert obs["no_new_privs"] == "1"
    assert obs["has_prompt"] is True
    assert obs["argv"][0] == "exec" and obs["argv"][-1] == "-"
    assert not any(n.startswith("AEGIS") for n in obs["env_names"])
