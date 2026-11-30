"""Alembic 環境。接続は aegis_api.db.engine の PRAGMA 設定を必ず通す。"""

from __future__ import annotations

from pathlib import Path

from alembic import context

from aegis_api.db.engine import make_engine
from aegis_api.db.models import Base

config = context.config
target_metadata = Base.metadata


def run_migrations_online() -> None:
    db_path = config.attributes.get("db_path")
    if not isinstance(db_path, Path):
        raise RuntimeError("db_path must be provided via aegis_api.db.migrate")
    engine = make_engine(db_path)
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                render_as_batch=True,
                compare_type=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    raise RuntimeError("offline migrations are not supported")
run_migrations_online()
