"""run の寿命: 作業ディレクトリの占有・起動時の清掃・実行中の監視（AL-117 / T17, T24, NFR03）。

作業ディレクトリ（``work/scan-<run>-<token>``・``work/verify-<repair>-<token>``）は、作る前に
同じ名前の ``.lock`` に ``flock`` を取り、使い終わるまで持ち続ける。持ち主のプロセスが落ちると
カーネルがロックを外すので、ロックを取れるディレクトリは「生きている run のものではない」と
確かめられる（DB の生存の印と違い、時計や期限に依らない）。

起動時の清掃（serve とワーカーの両方。``startup_cleanup``）:
1. 生存の印が期限切れの孤児 run を failed にする（runs.reap_orphans）。
2. ロックを取れた（持ち主のいない）作業ディレクトリを見つける。
3. その作業ディレクトリをマウントしている ``aegis-`` のコンテナを kill → rm -f → 残っていない
   ことの確認（AL-066 の ``stop_container``）で止める。名前の接頭辞だけでは消さない（同じ
   デーモンを使う別のデータディレクトリ・生きている別のプロセスのコンテナを止めないため）。
4. 作業ディレクトリを消す。
それぞれを監査に残す（何もなければ何も書かない）。docker を使えなければその旨を監査に残し、
作業ディレクトリ（対象のソースの写し）は消す。

実行中の監視（``RunWatch``）: 検査器の実行中もワーカーの生存の印を更新し、run が他者に
終端化された（取消・孤児清掃）ら、その run の範囲で動いているコンテナを止める。
"""

from __future__ import annotations

import fcntl
import logging
import os
import re
import shutil
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Final

from sqlalchemy.orm import Session

from aegis_adapters.containers import (
    ContainerListError,
    ContainerScope,
    list_aegis_containers,
    stop_container,
)
from aegis_core.runmachine import is_terminal
from aegis_core.states import AuditOutcome

from . import runs
from .db.audit import record_audit

log = logging.getLogger("aegis.lifecycle")

LOCK_SUFFIX: Final = ".lock"
# 持ち主のロックを取る前の一瞬（作成と flock の間）を清掃が奪わないよう、ディレクトリの無い
# ロックファイルはこの秒数より古いものだけを消す
_ORPHAN_LOCK_AGE: Final = 3600.0
_WORKSPACE: Final = re.compile(
    r"(scan|verify)-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})-[0-9a-f]{12}"
)
_ENTITY: Final = {"scan": "run", "verify": "repair"}


def new_worker_id() -> str:
    """ワーカー（プロセス）ごとの識別子。run_leases.worker_id に入る。"""

    return f"w-{uuid.uuid4().hex}"


@contextmanager
def workspace(work_dir: Path, kind: str, ident: uuid.UUID) -> Iterator[Path]:
    """``<kind>-<ident>-<token>`` の作業ディレクトリのパスを占有して渡し、終了時に削除する。

    ディレクトリ自体は呼び出し側が作る（書き出し先として渡す）。ロックはディレクトリより先に取る。
    """

    if kind not in _ENTITY:
        raise ValueError("unknown workspace kind")
    work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = f"{kind}-{ident}-{uuid.uuid4().hex[:12]}"  # 同時実行でも衝突しない
    lock = work_dir / (name + LOCK_SUFFIX)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = work_dir / name
        try:
            yield path
        finally:
            shutil.rmtree(path, ignore_errors=True)
            with suppress(OSError):
                lock.unlink()
    finally:
        os.close(fd)


@dataclass
class _Stale:
    path: Path
    kind: str
    ident: str
    fd: int


@dataclass
class CleanupReport:
    reaped_runs: list[uuid.UUID] = field(default_factory=list)
    workspaces_removed: list[str] = field(default_factory=list)
    containers_removed: list[str] = field(default_factory=list)
    container_problems: dict[str, str] = field(default_factory=dict)
    docker_error: str | None = None


def _try_lock(path: Path) -> int | None:
    """ロックを取れたら fd を返す（持ち主がいない）。持ち主がいれば None。"""

    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise
    return fd


def _stale_workspaces(work_dir: Path) -> list[_Stale]:
    stale: list[_Stale] = []
    if not work_dir.is_dir():
        return stale
    for entry in sorted(work_dir.iterdir()):
        m = _WORKSPACE.fullmatch(entry.name)
        if m is None or entry.is_symlink() or not entry.is_dir():
            continue
        try:
            fd = _try_lock(work_dir / (entry.name + LOCK_SUFFIX))
        except OSError as e:
            log.warning("cannot lock workspace %s: %s", entry.name, type(e).__name__)
            continue
        if fd is not None:
            stale.append(_Stale(entry, m.group(1), m.group(2), fd))
    return stale


def _orphan_locks(work_dir: Path) -> None:
    """ディレクトリの無い古いロックファイルを消す（持ち主がいないものだけ）。"""

    if not work_dir.is_dir():
        return
    now = time.time()
    for entry in work_dir.iterdir():
        name = entry.name.removesuffix(LOCK_SUFFIX)
        if name == entry.name or not _WORKSPACE.fullmatch(name):
            continue
        if (work_dir / name).exists() or entry.is_symlink():
            continue
        try:
            if now - entry.stat().st_mtime < _ORPHAN_LOCK_AGE:
                continue
            fd = _try_lock(entry)
        except OSError:
            continue
        if fd is None:
            continue
        try:
            entry.unlink()
        except OSError:
            pass
        finally:
            os.close(fd)


def _inside(source: str, root: Path) -> bool:
    for base in {str(root), os.path.realpath(root)}:
        if source == base or source.startswith(base.rstrip("/") + "/"):
            return True
    return False


def _remove_containers(
    stale: list[_Stale], container_runtime: str, report: CleanupReport
) -> dict[str, list[tuple[str, str | None]]]:
    """残った作業ディレクトリをマウントしているコンテナを止める。

    戻り値は 作業ディレクトリの名前 → [(コンテナ名, 停止の問題)]。
    """

    found: dict[str, list[tuple[str, str | None]]] = {s.path.name: [] for s in stale}
    try:
        listed = list_aegis_containers(container_runtime)
    except ContainerListError:
        report.docker_error = "docker_unavailable"
        return found
    for name, sources in sorted(listed.items()):
        owner = next((s for s in stale if any(_inside(src, s.path) for src in sources)), None)
        if owner is None:
            continue  # この清掃の対象（持ち主のいない作業ディレクトリ）を使っていない
        problem = stop_container(container_runtime, name)
        found[owner.path.name].append((name, problem))
        if problem is None:
            report.containers_removed.append(name)
        else:
            report.container_problems[name] = problem
    return found


def startup_cleanup(
    db: Session,
    *,
    work_dir: Path,
    actor: str,
    now: datetime,
    container_runtime: str = "docker",
) -> CleanupReport:
    """起動時の清掃（serve・ワーカー）。commit は呼び出し側。"""

    report = CleanupReport(reaped_runs=runs.reap_orphans(db, actor=actor, now=now))
    stale = _stale_workspaces(work_dir)
    try:
        if stale:
            found = _remove_containers(stale, container_runtime, report)
            if report.docker_error is not None:
                record_audit(
                    db,
                    actor=actor,
                    action="runtime.container_cleanup",
                    entity_type="runtime",
                    entity_id=None,
                    outcome=AuditOutcome.ERROR,
                    at=now,
                    metadata={"reason": report.docker_error, "workspaces": len(stale)},
                )
            for s in stale:
                for name, problem in found.get(s.path.name, []):
                    record_audit(
                        db,
                        actor=actor,
                        action="runtime.container_cleanup",
                        entity_type=_ENTITY[s.kind],
                        entity_id=s.ident,
                        outcome=AuditOutcome.SUCCESS if problem is None else AuditOutcome.ERROR,
                        at=now,
                        metadata={
                            "purpose": name.split("-")[1] if name.count("-") >= 2 else "unknown",
                            "workspace": s.kind,
                            "problem": problem,
                        },
                    )
                shutil.rmtree(s.path, ignore_errors=True)
                removed = not s.path.exists()
                if removed:
                    report.workspaces_removed.append(s.path.name)
                    with suppress(OSError):
                        (work_dir / (s.path.name + LOCK_SUFFIX)).unlink()
                record_audit(
                    db,
                    actor=actor,
                    action="runtime.workspace_cleanup",
                    entity_type=_ENTITY[s.kind],
                    entity_id=s.ident,
                    outcome=AuditOutcome.SUCCESS if removed else AuditOutcome.ERROR,
                    at=now,
                    metadata={"workspace": s.kind, "removed": removed},
                )
    finally:
        for s in stale:
            os.close(s.fd)
    _orphan_locks(work_dir)
    return report


class RunWatch:
    """実行中の run の生存の印を更新し、他者による終端化（取消・孤児清掃）でコンテナを止める。

    別スレッドで ``runs.HEARTBEAT_INTERVAL`` 秒ごとに動く。DB には自分のセッションで書く。
    締め切り（``ContainerScope.deadline``）を過ぎた場合も範囲のコンテナを止める。
    """

    def __init__(
        self,
        session_factory: Callable[[], Session],
        run_id: uuid.UUID,
        worker_id: str,
        scope: ContainerScope,
        clock: Callable[[], datetime],
        *,
        interval: float | None = None,
    ) -> None:
        self._factory = session_factory
        self._run_id = run_id
        self._worker_id = worker_id
        self._scope = scope
        self._clock = clock
        self._interval = runs.HEARTBEAT_INTERVAL if interval is None else interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="aegis-run-watch", daemon=True)
        self.terminated_elsewhere = False

    def __enter__(self) -> RunWatch:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=max(5.0, self._interval * 2))

    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            self.tick()

    def tick(self) -> None:
        try:
            with self._factory() as db:
                status = runs.heartbeat(db, self._run_id, self._worker_id, now=self._clock())
                db.commit()
        except Exception as exc:  # 監視の失敗で実行を壊さない（印が切れれば孤児として倒される）
            log.warning("run heartbeat failed: %s", type(exc).__name__)
            return
        if status is None or is_terminal(status):
            self.terminated_elsewhere = True
        left = self._scope.remaining()
        if self.terminated_elsewhere or (left is not None and left <= 0):
            # 取消・孤児化・締め切り: 動いているコンテナを止める（範囲が終わるまで繰り返す）
            self._scope.stop_all()
