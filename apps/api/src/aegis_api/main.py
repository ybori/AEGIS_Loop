"""API アプリケーション生成。

- DB はマイグレーション済みであることを起動時に確認する（未適用なら起動しない）。
- OpenAPI/ドキュメント UI は無効（詳細情報の露出を避ける）。
- 全エンドポイントは security / deps の検査を通る。
"""

from __future__ import annotations

from collections import deque
from datetime import datetime

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from fastapi import FastAPI

from aegis_core.explanations import ExplanationLibrary
from aegis_core.safety import BoundaryStatus
from aegis_core.verification_texts import VerificationTexts

from .boundaries import measure_static_boundary
from .clock import Clock, utc_now
from .db.engine import make_engine, make_session_factory
from .db.migrate import alembic_config
from .errors import install_error_handlers
from .logging_redaction import install_log_redaction
from .routes import (
    audit,
    digest,
    findings,
    imports,
    me,
    policy,
    projects,
    repairs,
    reports,
    schedules,
    session,
)
from .routes import runs as runs_route
from .security import install_security_middleware
from .settings import Settings


class NotMigratedError(RuntimeError):
    pass


def _ensure_migrated(settings: Settings) -> None:
    if not settings.db_path.exists():
        raise NotMigratedError(f"database not initialized: run `aegis init` ({settings.db_path})")
    head = ScriptDirectory.from_config(alembic_config(settings.db_path)).get_current_head()
    engine = make_engine(settings.db_path)
    try:
        with engine.connect() as conn:
            current = MigrationContext.configure(conn).get_current_revision()
    finally:
        engine.dispose()
    if current != head:
        raise NotMigratedError(f"database revision {current} != {head}: run `aegis init`")


def create_app(
    settings: Settings,
    clock: Clock = utc_now,
    static_boundary: BoundaryStatus | None = None,
) -> FastAPI:
    _ensure_migrated(settings)
    app = FastAPI(title="AEGIS Loop", docs_url=None, redoc_url=None, openapi_url=None)
    engine = make_engine(settings.db_path)
    app.state.settings = settings
    app.state.clock = clock
    app.state.engine = engine
    app.state.session_factory = make_session_factory(engine)
    app.state.login_failures = deque[datetime]()
    app.state.explanations = _load_explanations()
    app.state.verification_texts = _load_verification_texts()
    app.state.static_boundary = (
        static_boundary if static_boundary is not None else measure_static_boundary(settings)
    )
    # 再検証ワーカー（AL-038）で使う検査器。既定は静的の Semgrep + Gitleaks（隔離コンテナ）。
    app.state.verify_scanners = None  # None のとき verify_worker 側で既定を組み立てる
    install_log_redaction()
    install_error_handlers(app)
    install_security_middleware(app, settings)
    _reap_orphans_on_start(app)
    app.include_router(session.router)
    app.include_router(me.router)
    app.include_router(projects.router)
    app.include_router(policy.router)
    app.include_router(runs_route.router)
    app.include_router(imports.router)
    app.include_router(findings.router)
    app.include_router(reports.router)
    app.include_router(repairs.router)
    app.include_router(schedules.router)
    app.include_router(digest.router)
    app.include_router(audit.router)
    return app


def _load_explanations() -> ExplanationLibrary:
    from pathlib import Path

    root = Path(__file__).resolve().parents[4]
    directory = root / "config" / "explanations"
    if directory.is_dir():
        return ExplanationLibrary.load(directory)
    return ExplanationLibrary({})


def _load_verification_texts() -> VerificationTexts | None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[4]
    path = root / "config" / "explanations" / "verification-reasons.json"
    # 禁止語・欠落があれば例外で起動しない。ファイルが無い配置では確認結果の説明 API が 503
    return VerificationTexts.load(path) if path.is_file() else None


def _reap_orphans_on_start(app: FastAPI) -> None:
    from .runs import reap_orphans

    clock: Clock = app.state.clock
    with app.state.session_factory() as db:
        reap_orphans(db, actor="system", now=clock())
        db.commit()
