"""能動検査の対象ごとの排他リース（AL-058 / AL-054 M-3、AL-037, ADR-012）。

以前の `aegis_core.campaign.acquire_lease` は渡された表を更新せず新しい表を返すだけで、
同じ表を共有する 2 つの呼び出しが両方とも取得できた
（実測: 2 スレッドが検査器の中で同時に待ち合わせできた）。

ここではデータディレクトリ配下のロックファイルに `fcntl.flock(LOCK_EX | LOCK_NB)` を取る。
- 原子的: 取得の可否はカーネルが 1 回の呼び出しで決める。スレッドごと・プロセスごとに別々に
  開いたファイル（別のオープンファイル記述）どうしで排他になる。
- 永続的な保持者の死: 保持者のプロセスが落ちればカーネルが解放する（残骸のリースで止まらない）。
- 期限: 取得時に `expires_at` を決め、保持者は期限を過ぎたら `held()` が偽になり送信を止める
  （連続検査は送信ごとに確かめる。AL-069）。期限切れでも他者が奪うことはしない（奪うと、旧保持者の
  送信中の束と重なりうる）。保持者が止まって解放するかプロセスが終わるまで、他者は取得できない。
- ロックファイルは削除しない（削除すると、旧ファイルを保持したまま別の新ファイルで取得でき、
  二重保持になる）。取得後と `held()` で、開いているファイルとパスが同じ実体かを確かめる。

DB（Alembic）ではなくファイルロックにした理由は docs/evidence/AL-058-active-hardening.md。
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path


class LeaseStoreError(RuntimeError):
    """リースの置き場所が使えない（取得しない。能動検査を始めない）。"""


@dataclass
class TargetLease:
    """取得済みのリース。`release()` するまで同じ対象の他の実行は取得できない。"""

    target_id: str
    run_key: str
    expires_at: datetime
    _path: Path
    _fd: int | None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def held(self, now: datetime) -> bool:
        """まだ保持していて期限内か。偽なら送信を止める。"""

        with self._lock:
            if self._fd is None or now >= self.expires_at:
                return False
            try:
                return _same_file(self._fd, self._path)
            except OSError:
                return False

    def release(self) -> None:
        """解放する（冪等）。ファイルは消さない。"""

        with self._lock:
            fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> TargetLease:
        return self

    def __exit__(self, *a: object) -> None:
        self.release()


def _same_file(fd: int, path: Path) -> bool:
    st_fd = os.fstat(fd)
    st_path = os.stat(path, follow_symlinks=False)
    return (st_fd.st_dev, st_fd.st_ino) == (st_path.st_dev, st_path.st_ino)


class TargetLeaseStore:
    """対象ごとのリースの置き場所（例: `<data_dir>/leases`）。"""

    def __init__(self, root: Path) -> None:
        self._root = Path(root)

    def _path_for(self, target_id: str) -> Path:
        # 対象 ID はファイル名に直接使わない（パスの注入を避ける）。
        digest = hashlib.sha256(target_id.encode("utf-8")).hexdigest()[:40]
        return self._root / f"active-{digest}.lock"

    def try_acquire(
        self, target_id: str, run_key: str, *, now: datetime, ttl: timedelta
    ) -> TargetLease | None:
        """取得できればリース、他の実行が保持中なら None。置き場所が使えなければ LeaseStoreError。

        同じ run_key でも、保持中なら取得できない（同じ実行の二重起動も同時実行にしない）。
        """

        if not target_id or not run_key:
            raise ValueError("target_id and run_key are required")
        if ttl <= timedelta(0):
            raise ValueError("lease ttl must be positive")
        try:
            self._root.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self._root.is_symlink() or not self._root.is_dir():
                raise LeaseStoreError("lease directory is not a plain directory")
            path = self._path_for(target_id)
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as e:
            raise LeaseStoreError(f"lease store unavailable: {type(e).__name__}") from e
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                return None
            if not _same_file(fd, path):
                # 取得の途中でファイルが差し替えられた。安全側で取得しない。
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                return None
            expires_at = now + ttl
            # 記録は診断用（判定には使わない）。
            info = json.dumps(
                {
                    "target_sha256": hashlib.sha256(target_id.encode("utf-8")).hexdigest(),
                    "run_key_sha256": hashlib.sha256(run_key.encode("utf-8")).hexdigest(),
                    "pid": os.getpid(),
                    "acquired_at": now.isoformat(),
                    "expires_at": expires_at.isoformat(),
                }
            ).encode("utf-8")
            os.ftruncate(fd, 0)
            os.pwrite(fd, info, 0)
        except BaseException as e:
            with contextlib.suppress(OSError):
                os.close(fd)  # 閉じればロックも外れる
            if isinstance(e, OSError):
                raise LeaseStoreError(f"lease store unavailable: {type(e).__name__}") from e
            raise
        return TargetLease(
            target_id=target_id, run_key=run_key, expires_at=expires_at, _path=path, _fd=fd
        )
