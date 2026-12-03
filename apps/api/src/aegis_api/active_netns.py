"""固定検査器を対象の netns の中で実行する（AL-034 / ADR-024）。

検査器（aegis_adapters.active_tester）は標準ライブラリだけで書かれているため、そのソースと
固定の小さな起動部を、強化した使い捨ての Python コンテナ（対象の netns に参加）へ標準入力で渡して
実行する。インストール・マウント・外部通信は不要で、宛先は対象のループバックに固定される。
結果は nonce 付きの 1 行（JSON）で受け取る。ProbeSpec は固定語彙で検証済みのものだけを埋め込む
（Python の文字列リテラルとして repr で埋め込むため、コードとして解釈されない）。

結果には確認済み所見に加え、送信ごとの到達の有無（AL-056）を含める。到達の記録が欠けた・形が
おかしい結果は読み飛ばさず NetnsTesterError にする（到達できなかった送信を落とすと、検査できなかった
側を「所見なし」に見せてしまうため）。
AL-122: 送信ごとの状態コードと、届いた送信の応答の要約（対照は `control`、攻撃のクラスは
`response`。3 回目の再レビュー N-A）も含める。欠ける・形が違う記録は同じく NetnsTesterError にする。

AL-069（送信ごとの停止判定）: コンテナは束ごとに 1 つのまま、各送信の直前にホストの判定を待つ。
- 起動部（`python -c` の固定の 1 行）が標準入力から長さ付きで検査器のソースを読み、実行する
  （`python -` はソースを EOF まで読むため、その後の標準入力を判定の受け渡しに使えない）。
- 検査器は各送信の直前に、nonce 付きの問い合わせ行（送る spec）を標準出力に出し、標準入力から
  1 行を読む。`1` なら送り、それ以外（`0`・EOF）ならその spec も残りも送らずに結果行を出す。
- ホストは問い合わせ行ごとに `may_send(spec)` を呼び、拒否したら `0` を書いて標準入力を閉じる。
  結果に許可していない送信があれば NetnsTesterError（問い合わせを無視した結果を使わない）。
送信ごとにコンテナを起動すると、1 本ごとに起動の時間がかかるため採らない（AL-058 の実測:
10 件の送信 1.13〜1.15 秒のうち大半はコンテナの起動）。
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
import secrets
import subprocess
import threading
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import asdict
from pathlib import Path

from aegis_adapters import active_tester
from aegis_adapters.active_tester import (
    ACTIVE_CLASSES,
    CONTENT_TYPE_PATTERN,
    CONTROL_CLASS,
    DIGEST_PATTERN,
    ActiveFinding,
    ActiveRunResult,
    ControlResponse,
    ProbeSend,
    ProbeSpec,
    spec_ok,
)
from aegis_adapters.containers import container_name, stop_container

from .boundary_check import _LAB_HARDENING

# 可変タグではなくダイジェストで固定する（AL-052 / TH19）。test_runner.TEST_IMAGE と同じ
# python:3.13-slim のマルチアーキ index（2026-11-30 取得、2026-12-01 に docker.io で再確認）。
log = logging.getLogger("aegis.active_netns")

TESTER_IMAGE = "python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"


class NetnsTesterError(RuntimeError):
    """検査器の実行・結果の読み取りに失敗（指摘なしとは扱わない）。"""


# 固定の起動部: 標準入力の 1 行目（バイト数）と続くソースを読んで実行する。以後の標準入力は
# 送信ごとの許可（AL-069）。`sys.stdin.buffer` だけを使う（テキストの層の先読みを挟まない）。
_BOOT = (
    "import sys;_n=int(sys.stdin.buffer.readline());"
    "exec(compile(sys.stdin.buffer.read(_n).decode('utf-8'),'<aegis-active-tester>','exec'))"
)


# 送ってよい spec のクラス: 攻撃の固定クラスと、無害な対照の要求（AL-122）。
_SENDABLE = frozenset((*ACTIVE_CLASSES, CONTROL_CLASS))


_DIGEST_RE = re.compile(DIGEST_PATTERN)
_CTYPE_RE = re.compile(CONTENT_TYPE_PATTERN)
_CONTROL_KEYS = frozenset(
    (
        "content_type",
        "body_digest",
        "body_empty",
        "body_reflected",
        "location_digest",
        "location_reflected",
    )
)


def _read_spec(d: dict[str, object]) -> ProbeSpec | None:
    """記録の spec を読む。形が違う（クラス・文字列・対照の値の使い方）なら None。"""

    value = d.get("value", "")
    if (
        d.get("cls") not in _SENDABLE
        or not all(isinstance(d.get(k), str) for k in ("path", "param", "method"))
        or not isinstance(value, str)
    ):
        return None
    spec = ProbeSpec(
        path=str(d["path"]),
        param=str(d["param"]),
        cls=str(d["cls"]),
        method=str(d["method"]),
        value=value,
    )
    return spec if spec_ok(spec) else None


def _read_summary(raw: object) -> ControlResponse | None:
    """応答の要約（ControlResponse の形の辞書）を読む。形が違えば None。"""

    if not isinstance(raw, dict) or set(raw) != _CONTROL_KEYS:
        return None
    ctype, body, loc = raw["content_type"], raw["body_digest"], raw["location_digest"]
    flags = (raw["body_empty"], raw["body_reflected"], raw["location_reflected"])
    if (
        not isinstance(ctype, str)
        or _CTYPE_RE.fullmatch(ctype) is None
        or not isinstance(body, str)
        or _DIGEST_RE.fullmatch(body) is None
        or not isinstance(loc, str)
        or (loc != "" and _DIGEST_RE.fullmatch(loc) is None)
        or not all(isinstance(f, bool) for f in flags)
    ):
        return None
    return ControlResponse(
        content_type=ctype,
        body_digest=body,
        body_empty=flags[0],
        body_reflected=flags[1],
        location_digest=loc,
        location_reflected=flags[2],
    )


def _read_summaries(
    spec: ProbeSpec, reached: bool, raw_control: object, raw_response: object
) -> tuple[bool, ControlResponse | None, ControlResponse | None]:
    """送信の記録の応答の要約を読む。(形が正しいか, 対照の要約, 確認の要約)。

    - 届かなかった送信: どちらの要約も無いこと。
    - 届いた対照の要求（AL-122 再レビュー N1）: 対照の要約があり、確認の要約は無いこと。
    - 届いた攻撃のクラスの送信（AL-122 3 回目の再レビュー N-A）: 確認の要約があり、対照の要約は
      無いこと。要約が欠ける・形が違う記録は拒否する（判定が確認の応答を比べられなくなるため）。
    """

    if not reached:
        return raw_control is None and raw_response is None, None, None
    if spec.cls == CONTROL_CLASS:
        control = _read_summary(raw_control)
        return control is not None and raw_response is None, control, None
    response = _read_summary(raw_response)
    return response is not None and raw_control is None, None, response


def _status_ok(reached: bool, status: object) -> bool:
    """届いた送信は 100〜599 の状態コード、届かなかった送信は None（AL-122）。"""

    if not reached:
        return status is None
    return isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599


def _script(base_url: str, specs: Sequence[ProbeSpec], marker: str, gate_marker: str) -> str:
    for s in specs:
        if s.cls not in _SENDABLE:
            raise NetnsTesterError(f"unsupported class: {s.cls}")
        if not spec_ok(s):
            raise NetnsTesterError("invalid probe value (only control specs carry a control value)")
    payload = json.dumps([asdict(s) for s in specs], ensure_ascii=True)
    src = Path(active_tester.__file__).read_text(encoding="utf-8")
    # ssrf があるときは、同じ netns 内（＝対象から 127.0.0.1 で届く）に おとり を立てて判定する。
    # 各送信の直前に問い合わせ行を出し、ホストが 1 を返したときだけ送る（AL-069）。
    driver = (
        "\n\nimport json as _json\nimport sys as _sys\n"
        f"_SPECS = [ProbeSpec(**_d) for _d in _json.loads({payload!r})]\n"
        "def _may_send(_s):\n"
        f"    print({gate_marker!r} + _json.dumps(_s.__dict__), flush=True)\n"
        '    return _sys.stdin.buffer.readline() == b"1\\n"\n'
        'if any(_s.cls == "ssrf" for _s in _SPECS):\n'
        "    with LocalCanary() as _canary:\n"
        f"        _RES = run_active_probes({base_url!r}, _SPECS, canary=_canary,"
        " may_send=_may_send)\n"
        "else:\n"
        f"    _RES = run_active_probes({base_url!r}, _SPECS, may_send=_may_send)\n"
        "_OUT = {\n"
        '    "findings": [_f.__dict__ for _f in _RES.findings],\n'
        '    "sends": [dict(_s.spec.__dict__, reached=_s.reached, status=_s.status,'
        " control=(_s.control.__dict__ if _s.control is not None else None),"
        " response=(_s.response.__dict__ if _s.response is not None else None))"
        " for _s in _RES.sends],\n"
        "}\n"
        f"print({marker!r} + _json.dumps(_OUT), flush=True)\n"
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
            spec = _read_spec(d) if isinstance(d, dict) else None
            if (
                spec is None
                or not isinstance(d.get("reached"), bool)
                or not _status_ok(d["reached"], d.get("status"))
            ):
                raise NetnsTesterError("malformed send record in tester result")
            ok, control, response = _read_summaries(
                spec, d["reached"], d.get("control"), d.get("response")
            )
            if not ok:
                raise NetnsTesterError("malformed response summary in tester result")
            sends.append(
                ProbeSend(
                    spec=spec,
                    reached=d["reached"],
                    status=d.get("status"),
                    control=control,
                    response=response,
                )
            )
        return ActiveRunResult(findings=findings, sends=tuple(sends))
    return None


def _parse_gate(raw: str) -> ProbeSpec:
    """問い合わせ行の spec を読む。形が崩れていれば NetnsTesterError。"""

    try:
        d = json.loads(raw)
    except ValueError as e:
        raise NetnsTesterError("unreadable send request from tester") from e
    spec = _read_spec(d) if isinstance(d, dict) else None
    if spec is None:
        raise NetnsTesterError("malformed send request from tester")
    return spec


def run_active_probes_in_netns(
    target_name: str,
    port: int,
    specs: Sequence[ProbeSpec],
    *,
    binary: str = "docker",
    timeout: int = 300,
    may_send: Callable[[ProbeSpec], bool] | None = None,
) -> ActiveRunResult:
    """対象 netns に参加した使い捨てコンテナで固定検査器を走らせ、所見と送信ごとの到達を返す。

    コンテナは呼び出しごとに 1 つ（送信ごとには起動しない）。各送信の直前に may_send(spec) を
    問い（None なら常に許可）、偽ならその spec も残りも送らない（AL-069）。結果の送信は許可した
    範囲でなければ NetnsTesterError。timeout（秒）は呼び出し全体の上限で、超えれば docker の
    クライアントを止めて NetnsTesterError（クライアントが止まると検査器の標準入力が閉じ、
    次の問い合わせで送信が止まる）。
    """

    marker = f"AEGIS_ACTIVE_RESULT_{secrets.token_hex(8)} "
    gate_marker = f"AEGIS_ACTIVE_SEND_{secrets.token_hex(8)} "
    script = _script(f"http://127.0.0.1:{int(port)}", specs, marker, gate_marker).encode("utf-8")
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
        "-c",
        _BOOT,
    ]
    allowed = Counter(specs)
    granted: Counter[ProbeSpec] = Counter()
    lines: list[str] = []
    timed_out = threading.Event()
    proc = subprocess.Popen(  # noqa: S603 - 固定テンプレート。対象/AI 出力を引数に使わない
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )

    def _on_timeout() -> None:
        timed_out.set()
        proc.kill()

    exited_normally = False
    cleanup_problem: str | None = None
    timer = threading.Timer(timeout, _on_timeout)
    timer.daemon = True
    timer.start()
    try:
        stdin, stdout = proc.stdin, proc.stdout
        assert stdin is not None and stdout is not None  # noqa: S101 - PIPE を指定している
        try:
            stdin.write(b"%d\n" % len(script) + script)
            stdin.flush()
        except OSError:
            pass  # 起動に失敗した。結果行が無いので下で NetnsTesterError になる
        for raw in stdout:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if not line.startswith(gate_marker):
                lines.append(line)
                continue
            spec = _parse_gate(line[len(gate_marker) :])
            if granted[spec] >= allowed[spec]:
                raise NetnsTesterError("tester asked to send a spec it was not given")
            ok = stdin.closed is False and (may_send is None or may_send(spec))
            if ok:
                granted[spec] += 1
            if not stdin.closed:
                try:
                    stdin.write(b"1\n" if ok else b"0\n")
                    stdin.flush()
                    if not ok:
                        stdin.close()  # 以後は送らない（次の問い合わせは EOF で止まる）
                except OSError:
                    stdin.close()
        proc.wait()
        exited_normally = not timed_out.is_set()
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for f in (proc.stdin, proc.stdout):
            if f is not None and not f.closed:
                with contextlib.suppress(OSError):
                    f.close()
        if not exited_normally:
            # AL-066: docker のクライアントを止めてもコンテナは動き続けうる。時間切れ・例外（中断を
            # 含む）なら名前で止めて消し、残っていないことを確かめる。
            cleanup_problem = stop_container(binary, name)
            if cleanup_problem is not None:
                log.warning("tester container not confirmed removed: %s", cleanup_problem)
    if timed_out.is_set():
        detail = "" if cleanup_problem is None else f"; container cleanup failed: {cleanup_problem}"
        raise NetnsTesterError(f"tester timed out{detail}")
    result = _parse_result("\n".join(lines), marker)
    if result is None:
        raise NetnsTesterError(f"no result from tester (rc={proc.returncode})")
    if Counter(x.spec for x in result.sends) - granted:
        raise NetnsTesterError("tester reported sends that were not permitted")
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
