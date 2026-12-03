"""使い捨てコンテナの名前付き起動と、時間切れ・例外時の停止（AL-066 / 脅威モデル §8 G13）。

``subprocess.run(timeout=...)`` は時間切れで docker クライアント（CLI）を止めるだけで、デーモン側の
コンテナは動き続ける（実測: docs/evidence/AL-066-container-timeout-kill.md）。そこで起動ごとに
推測できない一意の名前（``aegis-<用途>-<uuid4 の 16 進 32 桁>``）を付け、時間切れ・例外のときは
その名前で ``docker kill`` と ``docker rm -f`` を行い、``docker container inspect`` で残っていない
ことを確かめる。``--rm`` は付けたまま（正常終了時はデーモンが削除する）。

停止を確かめられなかった場合は、元の例外に注記してログに残し、元の例外をそのまま送出する。
時間切れ・例外の結果の扱い（検査不能・失敗）は呼び出し側のまま変えない（停止の成否で合格にしない）。
正常に終了した実行の結果（argv に ``--name`` が加わる以外）は変えない。

AL-117（T17・NFR04・NFR12）: run の実行器は ``scope(deadline=...)`` の中で検査器を動かす。
- 範囲の中の ``run_container`` の時間切れは、検査器の固定の上限と run の残り時間の短い方
  （残り時間が尽きていれば起動しない）。
- ``ContainerScope.stop_all()``（停止・取消を見つけた監視スレッドから呼ぶ）は、範囲の中で
  動いている名前付きコンテナを ``stop_container`` で止め、以後の起動を拒む。
範囲の外（既存の呼び出し）の動作は変えない。
"""

from __future__ import annotations

import logging
import re
import subprocess
import threading
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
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


def _docker(
    binary: str,
    args: Sequence[str],
    timeout: float,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - 固定のサブコマンドと、この処理が作った名前だけ
        [binary, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=dict(env) if env is not None else None,
    )


def stop_container(
    binary: str,
    name: str,
    *,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """名前のコンテナを ``kill`` → ``rm -f`` し、残っていないことを確かめる。

    残っていない（初めから無い場合を含む）なら None。確かめられなければ理由（短い固定語）を返す。
    docker 呼び出しはそれぞれ ``timeout``（既定 ``CLEANUP_TIMEOUT``）秒まで、全体でおよそ 4 倍まで。
    ``env`` を渡せば docker クライアントをその環境で動かす（既定はこのプロセスの環境）。
    """

    if timeout is None:
        timeout = CLEANUP_TIMEOUT
    try:
        # 既に終了・削除済みなら kill は失敗するが、成否は下の確認で判断する。
        _docker(binary, ["kill", name], timeout, env)
        _docker(binary, ["rm", "-f", name], timeout, env)  # 存在しない名前でも 0 で戻る
        deadline = time.monotonic() + timeout
        while True:
            r = _docker(
                binary,
                ["container", "inspect", "--format", "{{.State.Status}}", name],
                timeout,
                env,
            )
            if r.returncode != 0:
                if _NO_SUCH in (r.stderr or "").lower():
                    return None
                return "inspect_failed"
            # --rm の自動削除と rm -f が重なると、削除中の間は残って見える。短く待って確かめ直す。
            if time.monotonic() >= deadline:
                return f"still_present:{(r.stdout or '').strip()[:32]}"
            time.sleep(_RECHECK_INTERVAL)
            _docker(binary, ["rm", "-f", name], timeout, env)
    except (OSError, subprocess.SubprocessError) as e:
        return f"docker_error:{type(e).__name__}"


class ContainerListError(RuntimeError):
    """名前付きコンテナの一覧を得られない（docker が無い・応答しない）。"""


_LISTED_NAME: Final = re.compile(r"aegis-[a-z0-9][a-z0-9-]{0,127}")


def list_aegis_containers(
    binary: str, *, timeout: float | None = None
) -> dict[str, tuple[str, ...]]:
    """``aegis-`` で始まる名前のコンテナ（停止中を含む）と、そのマウント元の一覧（AL-117）。

    再起動時の清掃が、残った作業ディレクトリをマウントしているコンテナだけを見分けるのに使う
    （名前の接頭辞だけで消すと、同じデーモンを使う別のデータディレクトリ・生きている別の
    プロセスのコンテナまで止めてしまう）。一覧を得られなければ ContainerListError。
    """

    if timeout is None:
        timeout = CLEANUP_TIMEOUT
    try:
        r = _docker(
            binary,
            ["ps", "-a", "--no-trunc", "--filter", "name=^aegis-", "--format", "{{.Names}}"],
            timeout,
        )
        if r.returncode != 0:
            raise ContainerListError("docker ps failed")
        names = sorted({n for n in (r.stdout or "").split() if _LISTED_NAME.fullmatch(n)})
        if not names:
            return {}
        fmt = "{{.Name}}{{range .Mounts}}\t{{.Source}}{{end}}"
        r = _docker(binary, ["container", "inspect", "--format", fmt, *names], timeout)
    except (OSError, subprocess.SubprocessError) as e:
        raise ContainerListError(f"docker_error:{type(e).__name__}") from e
    out: dict[str, tuple[str, ...]] = {}
    # 一覧と inspect の間に消えたコンテナがあると終了コードは 0 以外になるが、残りは出力される
    for line in (r.stdout or "").splitlines():
        name, *sources = line.split("\t")
        name = name.lstrip("/")
        if name in names:
            out[name] = tuple(src for src in sources if src)
    if r.returncode != 0 and not out:
        raise ContainerListError("docker inspect failed")
    return out


class ScopeStopped(RuntimeError):
    """範囲が停止された（run の取消・時間切れ・停止条件）。新しいコンテナは起動しない。"""


class ContainerScope:
    """run 1 件の中で起動するコンテナの範囲（AL-117）。

    ``deadline``（``time.monotonic()`` の値。None なら無期限）までの残り時間で各コンテナの
    時間切れを縮める。``stop_all()`` は他のスレッドから呼べる。
    """

    def __init__(self, deadline: float | None = None) -> None:
        self.deadline = deadline
        self._lock = threading.Lock()
        self._active: dict[str, str] = {}  # 名前 → docker の実行ファイル
        self._stopped = False

    @property
    def stopped(self) -> bool:
        with self._lock:
            return self._stopped

    def remaining(self) -> float | None:
        """締め切りまでの残り秒（無期限なら None。過ぎていれば 0 以下）。"""

        return None if self.deadline is None else self.deadline - time.monotonic()

    def active(self) -> list[str]:
        with self._lock:
            return sorted(self._active)

    def register(self, binary: str, name: str) -> None:
        with self._lock:
            if self._stopped:
                raise ScopeStopped("container scope stopped")
            self._active[name] = binary

    def unregister(self, name: str) -> None:
        with self._lock:
            self._active.pop(name, None)

    def stop_all(self) -> dict[str, str | None]:
        """以後の起動を拒み、動いているコンテナを止める。名前 → 停止の確認結果（None は確認済み）。

        登録と起動の間に止めた名前は、起動後にまだ動いていることがある。監視側は範囲が終わるまで
        繰り返し呼ぶ（2 回目以降は残っている名前だけを止め直す）。
        """

        with self._lock:
            self._stopped = True
            targets = dict(self._active)
        return {name: stop_container(binary, name) for name, binary in targets.items()}


_SCOPE: ContextVar[ContainerScope | None] = ContextVar("aegis_container_scope", default=None)


@contextmanager
def scope(deadline: float | None = None) -> Iterator[ContainerScope]:
    """この中の ``run_container`` を 1 つの範囲にまとめる（同じスレッド・コンテキストの中だけ）。"""

    s = ContainerScope(deadline)
    token = _SCOPE.set(s)
    try:
        yield s
    finally:
        _SCOPE.reset(token)


def current_scope() -> ContainerScope | None:
    return _SCOPE.get()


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

    AL-117: ``scope`` の中では、時間切れを run の残り時間まで縮める（固定の上限は超えない）。
    残り時間が尽きていれば起動せず ``TimeoutExpired``、範囲が停止済みなら ``ScopeStopped``。
    """

    cmd = list(argv)
    if not _named(cmd, name):
        raise ValueError("container command must be `<runtime> run ... --name <name>`")
    sc = _SCOPE.get()
    if sc is not None:
        left = sc.remaining()
        if left is not None:
            if left <= 0:
                raise subprocess.TimeoutExpired(cmd, 0)
            timeout = min(timeout, left)
        sc.register(cmd[0], name)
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
    finally:
        if sc is not None:
            sc.unregister(name)
