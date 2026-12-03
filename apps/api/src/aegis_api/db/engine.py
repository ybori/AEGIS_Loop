"""SQLite エンジン生成。外部キー・WAL・同期書込み・再帰トリガーを接続ごとに強制する。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker


def _set_pragmas(dbapi_conn: Any, _record: Any) -> None:
    cur = dbapi_conn.cursor()
    try:
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=FULL")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.execute("PRAGMA trusted_schema=OFF")
        # AL-116: REPLACE が衝突行を消すときも DELETE トリガー（監査の追記専用・終端 run の
        # 不変）を発火させる。既定では発火しない（0007 のトリガーと合わせた多重防御）
        cur.execute("PRAGMA recursive_triggers=ON")
        cur.execute("PRAGMA foreign_keys")
        if cur.fetchone()[0] != 1:
            raise RuntimeError("SQLite foreign key enforcement unavailable")
        cur.execute("PRAGMA recursive_triggers")
        if cur.fetchone()[0] != 1:
            raise RuntimeError("SQLite recursive triggers unavailable")
    finally:
        cur.close()


def make_engine(db_path: Path) -> Engine:
    engine = create_engine(f"sqlite:///{db_path}", future=True)
    event.listen(engine, "connect", _set_pragmas)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)
