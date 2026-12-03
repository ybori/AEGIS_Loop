"""使い捨てコンテナの名前付き起動と、時間切れ・例外時の停止（AL-066 / 脅威モデル §8 G13）。

``subprocess.run(timeout=...)`` は時間切れで docker クライアント（CLI）を止めるだけで、デーモン側の
コンテナは動き続ける（実測: docs/evidence/AL-066-container-timeout-kill.md）。そこで起動ごとに
推測できない一意の名前（``aegis-<用途>-<uuid4 の 16 進 32 桁>``）を付け、時間切れ・例外のときは
その名前で ``docker kill`` と ``docker rm -f`` を行い、``docker container inspect`` で残っていない
ことを確かめる。``--rm`` は付けたまま（正常終了時はデーモンが削除する）。

停止を確かめられなかった場合は、元の例外に注記してログに残し、元の例外をそのまま送出する。
時間切れ・例外の結果の扱い（検査不能・失敗）は呼び出し側のまま変えない（停止の成否で合格にしない）。
正常に終了した実行の結果（argv に ``--name`` が加わる以外）は変えない。
"""

from __future__ import annotations

import logging
import re
import subprocess
import time
import uuid
from collections.abc import Sequence
from typing import Final

# 停止処理の docker 呼び出し 1 回あたりの上限（秒）。削除中で残って見える間の再確認もこの時間まで。
CLEANUP_TIMEOUT = 15.0
_RECHECK_INTERVAL: Final = 0.2
_PURPOSE: Final = re.compile(r"[a-z][a-z0-9-]{0,31}")
_NO_SUCH: Final = "no such container"
_NOTE_PREFIX: Final = "aegis: container cleanup failed: "

log = logging.getLogger("aegis.containers")


def container_name(purpose: str) -> str:
    """用途（固定の短い英小文字）から、推測できない一意のコンテナ名を作る。"""

    if not _PURPOSE.fullmatch(purpose):
        raise ValueError("invalid container purpose")
    return f"aegis-{purpose}-{uuid.uuid4().hex}"


def _docker(binary: str, args: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - 固定のサブコマンドと、この処理が作った名前だけ
        [binary, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def stop_container(binary: str, name: str, *, timeout: float | None = None) -> str | None:
    """名前のコンテナを ``kill`` → ``rm -f`` し、残っていないことを確かめる。

    残っていない（初めから無い場合を含む）なら None。確かめられなければ理由（短い固定語）を返す。
    docker 呼び出しはそれぞれ ``timeout``（既定 ``CLEANUP_TIMEOUT``）秒まで、全体でおよそ 4 倍まで。
    """

    if timeout is None:
        timeout = CLEANUP_TIMEOUT
    try:
        # 既に終了・削除済みなら kill は失敗するが、成否は下の確認で判断する。
        _docker(binary, ["kill", name], timeout)
        _docker(binary, ["rm", "-f", name], timeout)  # 存在しない名前でも 0 で戻る
        deadline = time.monotonic() + timeout
        while True:
            r = _docker(
                binary, ["container", "inspect", "--format", "{{.State.Status}}", name], timeout
            )
            if r.returncode != 0:
                if _NO_SUCH in (r.stderr or "").lower():
                    return None
                return "inspect_failed"
            # --rm の自動削除と rm -f が重なると、削除中の間は残って見える。短く待って確かめ直す。
            if time.monotonic() >= deadline:
                return f"still_present:{(r.stdout or '').strip()[:32]}"
            time.sleep(_RECHECK_INTERVAL)
            _docker(binary, ["rm", "-f", name], timeout)
    except (OSError, subprocess.SubprocessError) as e:
        return f"docker_error:{type(e).__name__}"


def confirm_removed(binary: str, name: str, *, timeout: float | None = None) -> str | None:
    """名前のコンテナが残っていないことを、消さずに確かめる。

    AL-122: 境界プローブ ephemeral_cleanup の実測に使う。

    ``--rm`` で起動して終了したコンテナが、デーモンに削除されたかを ``container inspect`` で見る。
    残っていない（"No such container"）なら None。``timeout`` 秒（既定 ``CLEANUP_TIMEOUT``）まで
    確かめ直し、残っていれば理由（短い固定語）を返す。この関数は kill・rm をしない（片付けたかを測る
    ため）。残っていた場合の片付けは呼び出し側が ``stop_container`` で行う。
    """

    if timeout is None:
        timeout = CLEANUP_TIMEOUT
    try:
        deadline = time.monotonic() + timeout
        while True:
            r = _docker(
                binary, ["container", "inspect", "--format", "{{.State.Status}}", name], timeout
            )
            if r.returncode != 0:
                if _NO_SUCH in (r.stderr or "").lower():
                    return None
                return "inspect_failed"
            if time.monotonic() >= deadline:
                return f"still_present:{(r.stdout or '').strip()[:32]}"
            time.sleep(_RECHECK_INTERVAL)
    except (OSError, subprocess.SubprocessError) as e:
        return f"docker_error:{type(e).__name__}"


def cleanup_failure(exc: BaseException) -> str | None:
    """``run_container`` が例外に付けた停止失敗の理由。停止を確かめられていれば None。"""

    for note in getattr(exc, "__notes__", ()):
        if isinstance(note, str) and note.startswith(_NOTE_PREFIX):
            return note.removeprefix(_NOTE_PREFIX)
    return None


def _named(argv: Sequence[str], name: str) -> bool:
    return (
        len(argv) > 2
        and argv[1] == "run"
        and "--name" in argv
        and argv.index("--name") + 1 < len(argv)
        and argv[argv.index("--name") + 1] == name
    )


def run_container(
    argv: Sequence[str],
    name: str,
    *,
    timeout: float,
    input: str | None = None,
    check: bool = False,
    cleanup_timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """``<runtime> run ... --name <name> ...`` を実行する。

    時間切れ・例外（中断を含む）ならコンテナを止めて消してから、元の例外を送出する。
    正常に戻った場合は ``subprocess.run(argv, input=..., capture_output=True, text=True,
    timeout=..., check=...)`` と同じ結果を返す。
    """

    cmd = list(argv)
    if not _named(cmd, name):
        raise ValueError("container command must be `<runtime> run ... --name <name>`")
    try:
        return subprocess.run(  # noqa: S603 - 呼び出し側の固定テンプレート
            cmd, input=input, capture_output=True, text=True, timeout=timeout, check=check
        )
    except BaseException as exc:
        problem = stop_container(cmd[0], name, timeout=cleanup_timeout)
        if problem is not None:
            log.warning(
                "container %s not confirmed removed after %s: %s",
                name,
                type(exc).__name__,
                problem,
            )
            exc.add_note(_NOTE_PREFIX + problem)
        raise
