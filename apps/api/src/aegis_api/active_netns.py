"""固定検査器を対象の netns の中で実行する（AL-034 / ADR-024）。

検査器（aegis_adapters.active_tester）は標準ライブラリだけで書かれているため、そのソースと
固定の小さな起動部を、強化した使い捨ての Python コンテナ（対象の netns に参加）へ標準入力で渡して
実行する。インストール・マウント・外部通信は不要で、宛先は対象のループバックに固定される。
結果は nonce 付きの 1 行（JSON）で受け取る。ProbeSpec は固定語彙で検証済みのものだけを埋め込む
（Python の文字列リテラルとして repr で埋め込むため、コードとして解釈されない）。

結果には確認済み所見に加え、送信ごとの到達の有無（AL-056）を含める。到達の記録が欠けた・形が
おかしい結果は読み飛ばさず NetnsTesterError にする（到達できなかった送信を落とすと、検査できなかった
側を「所見なし」に見せてしまうため）。
"""

from __future__ import annotations

import json
import secrets
import subprocess
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from aegis_adapters import active_tester
from aegis_adapters.active_tester import (
    ACTIVE_CLASSES,
    ActiveFinding,
    ActiveRunResult,
    ProbeSend,
    ProbeSpec,
)
from aegis_adapters.containers import cleanup_failure, container_name, run_container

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
        f"        _RES = run_active_probes({base_url!r}, _SPECS, canary=_canary)\n"
        "else:\n"
        f"    _RES = run_active_probes({base_url!r}, _SPECS)\n"
        "_OUT = {\n"
        '    "findings": [_f.__dict__ for _f in _RES.findings],\n'
        '    "sends": [dict(_s.spec.__dict__, reached=_s.reached) for _s in _RES.sends],\n'
        "}\n"
        f"print({marker!r} + _json.dumps(_OUT))\n"
    )
    return src + driver


def _parse_result(stdout: str, marker: str) -> ActiveRunResult | None:
    """nonce 付きの結果行を読む。行が無ければ None。形が崩れていれば NetnsTesterError。"""

    for line in stdout.splitlines():
        if not line.startswith(marker):
            continue
        try:
            raw = json.loads(line[len(marker) :])
        except ValueError as e:
            raise NetnsTesterError("unreadable tester result") from e
        if not isinstance(raw, dict):
            raise NetnsTesterError("tester result is not an object")
        raw_findings = raw.get("findings")
        raw_sends = raw.get("sends")
        if not isinstance(raw_findings, list) or not isinstance(raw_sends, list):
            raise NetnsTesterError("tester result lacks findings/sends")
        findings = tuple(
            ActiveFinding(
                path=str(d["path"]),
                param=str(d["param"]),
                cls=str(d["cls"]),
                evidence=str(d["evidence"]),
            )
            for d in raw_findings
            if isinstance(d, dict) and d.get("cls") in ACTIVE_CLASSES
        )
        sends: list[ProbeSend] = []
        for d in raw_sends:
            # 送信の記録は 1 件も読み飛ばさない（到達できなかった送信を落とすと PASS に寄る）。
            if (
                not isinstance(d, dict)
                or d.get("cls") not in ACTIVE_CLASSES
                or not isinstance(d.get("reached"), bool)
                or not all(isinstance(d.get(k), str) for k in ("path", "param", "method"))
            ):
                raise NetnsTesterError("malformed send record in tester result")
            spec = ProbeSpec(path=d["path"], param=d["param"], cls=d["cls"], method=d["method"])
            sends.append(ProbeSend(spec=spec, reached=d["reached"]))
        return ActiveRunResult(findings=findings, sends=tuple(sends))
    return None


def run_active_probes_in_netns(
    target_name: str,
    port: int,
    specs: Sequence[ProbeSpec],
    *,
    binary: str = "docker",
    timeout: int = 300,
) -> ActiveRunResult:
    """対象 netns に参加した使い捨てコンテナで固定検査器を走らせ、所見と送信ごとの到達を返す。"""

    marker = f"AEGIS_ACTIVE_RESULT_{secrets.token_hex(8)} "
    script = _script(f"http://127.0.0.1:{int(port)}", specs, marker)
    # AL-066: 時間切れ・例外のときに名前で止めて消すため、推測できない一意の名前を付ける。
    name = container_name("tester")
    cmd = [
        binary,
        "run",
        "--rm",
        "--name",
        name,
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
        # 固定テンプレート。対象/AI 出力を引数に使わない。時間切れ・例外ならコンテナを止めて消す。
        proc = run_container(cmd, name, input=script, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        problem = cleanup_failure(e)
        detail = "" if problem is None else f"; container cleanup failed: {problem}"
        raise NetnsTesterError(f"tester timed out{detail}") from e
    result = _parse_result(proc.stdout, marker)
    if result is None:
        raise NetnsTesterError(f"no result from tester (rc={proc.returncode})")
    return result


def run_active_tester_in_netns(
    target_name: str,
    port: int,
    specs: Sequence[ProbeSpec],
    *,
    binary: str = "docker",
    timeout: int = 300,
) -> list[ActiveFinding]:
    """対象 netns に参加した使い捨てコンテナで固定検査器を走らせ、確認済み所見を返す。

    到達の有無は返さない（連続検査の所見集め用）。
    修正の再検証には run_active_probes_in_netns を使う。
    """

    return list(
        run_active_probes_in_netns(
            target_name, port, specs, binary=binary, timeout=timeout
        ).findings
    )
