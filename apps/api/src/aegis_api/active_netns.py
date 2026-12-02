"""固定検査器を対象の netns の中で実行する（AL-034 / ADR-024）。

検査器（aegis_adapters.active_tester）は標準ライブラリだけで書かれているため、そのソースと
固定の小さな起動部を、強化した使い捨ての Python コンテナ（対象の netns に参加）へ標準入力で渡して
実行する。インストール・マウント・外部通信は不要で、宛先は対象のループバックに固定される。
結果は nonce 付きの 1 行（JSON）で受け取る。ProbeSpec は固定語彙で検証済みのものだけを埋め込む
（Python の文字列リテラルとして repr で埋め込むため、コードとして解釈されない）。
"""

from __future__ import annotations

import json
import secrets
import subprocess
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from aegis_adapters import active_tester
from aegis_adapters.active_tester import ACTIVE_CLASSES, ActiveFinding, ProbeSpec

from .boundary_check import _LAB_HARDENING

# 可変タグではなくダイジェストで固定する（AL-052 / TH19）。test_runner.TEST_IMAGE と同じ
# python:3.13-slim のマルチアーキ index（2026-11-30 取得、2026-12-01 に docker.io で再確認）。
TESTER_IMAGE = "python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"


class NetnsTesterError(RuntimeError):
    """検査器の実行・結果の読み取りに失敗（指摘なしとは扱わない）。"""


def _script(base_url: str, specs: Sequence[ProbeSpec], marker: str) -> str:
    for s in specs:
        if s.cls not in ACTIVE_CLASSES:
            raise NetnsTesterError(f"unsupported class: {s.cls}")
    payload = json.dumps([asdict(s) for s in specs], ensure_ascii=True)
    src = Path(active_tester.__file__).read_text(encoding="utf-8")
    # ssrf があるときは、同じ netns 内（＝対象から 127.0.0.1 で届く）に おとり を立てて判定する。
    driver = (
        "\n\nimport json as _json\n"
        f"_SPECS = [ProbeSpec(**_d) for _d in _json.loads({payload!r})]\n"
        'if any(_s.cls == "ssrf" for _s in _SPECS):\n'
        "    with LocalCanary() as _canary:\n"
        f"        _OUT = run_active_tester({base_url!r}, _SPECS, canary=_canary)\n"
        "else:\n"
        f"    _OUT = run_active_tester({base_url!r}, _SPECS)\n"
        f"print({marker!r} + _json.dumps([_f.__dict__ for _f in _OUT]))\n"
    )
    return src + driver


def run_active_tester_in_netns(
    target_name: str,
    port: int,
    specs: Sequence[ProbeSpec],
    *,
    binary: str = "docker",
    timeout: int = 300,
) -> list[ActiveFinding]:
    """対象 netns に参加した使い捨てコンテナで固定検査器を走らせ、確認済み所見を返す。"""

    marker = f"AEGIS_ACTIVE_RESULT_{secrets.token_hex(8)} "
    script = _script(f"http://127.0.0.1:{int(port)}", specs, marker)
    cmd = [
        binary,
        "run",
        "--rm",
        "-i",
        *_LAB_HARDENING,
        "--network",
        f"container:{target_name}",
        TESTER_IMAGE,
        "python",
        "-B",
        "-",
    ]
    try:
        proc = subprocess.run(  # noqa: S603 - 固定テンプレート。対象/AI 出力を引数に使わない
            cmd, input=script, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as e:
        raise NetnsTesterError("tester timed out") from e
    for line in proc.stdout.splitlines():
        if line.startswith(marker):
            raw = json.loads(line[len(marker) :])
            return [
                ActiveFinding(
                    path=str(d["path"]),
                    param=str(d["param"]),
                    cls=str(d["cls"]),
                    evidence=str(d["evidence"]),
                )
                for d in raw
                if isinstance(d, dict) and d.get("cls") in ACTIVE_CLASSES
            ]
    raise NetnsTesterError(f"no result from tester (rc={proc.returncode})")
