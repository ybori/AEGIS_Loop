"""API アプリケーション生成。

- DB はマイグレーション済みであることを起動時に確認する（未適用なら起動しない）。
- OpenAPI/ドキュメント UI は無効（詳細情報の露出を避ける）。
- 全エンドポイントは security / deps の検査を通る。
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from datetime import datetime

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from fastapi import FastAPI
from sqlalchemy.orm import Session

from aegis_core.explanations import ExplanationLibrary
from aegis_core.safety import BoundaryStatus
from aegis_core.states import AuditOutcome
from aegis_core.verification_texts import VerificationTexts

from .boundaries import measure_static_boundary
from .clock import Clock, utc_now
from .db.audit import record_audit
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
from .settings import (
    CONFIG_NOTICE_LEGACY_ALIAS,
    DEPENDENCY_INSTALL_KEY,
    LEGACY_STATIC_BOUNDARY_KEY,
    STATIC_BOUNDARY_KEY,
    TARGET_TEST_KEY,
    Settings,
)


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
    *,
    container_runtime: str = "docker",
) -> FastAPI:
    _ensure_migrated(settings)
    app = FastAPI(title="AEGIS Loop", docs_url=None, redoc_url=None, openapi_url=None)
    engine = make_engine(settings.db_path)
    app.state.settings = settings
    app.state.clock = clock
    app.state.engine = engine
    app.state.session_factory = make_session_factory(engine)
    app.state.container_runtime = container_runtime  # 起動時の清掃でコンテナを止める docker
    audit_config_notices(app.state.session_factory, settings, actor="system", now=clock())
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


def audit_config_notices(
    session_factory: Callable[[], Session], settings: Settings, *, actor: str, now: datetime
) -> None:
    """設定の注意（ADR-028: 旧キーの別名・前提の欠けた受け入れ）を起動時に監査へ残す。

    注意が無ければ何も書かない。警告のログは読み込み時（settings.load_settings）に出している。
    """

    if not settings.config_notices:
        return
    # キー名は項目名として残す（値に入れると共通マスクが長い識別子を高エントロピーとして伏せる）
    metadata: dict[str, bool | list[str | int | bool | None]] = {
        "notices": list(settings.config_notices),
        STATIC_BOUNDARY_KEY: settings.accept_static_container_boundary,
        TARGET_TEST_KEY: settings.accept_target_test_execution,
        DEPENDENCY_INSTALL_KEY: settings.accept_test_dependency_install,
    }
    if CONFIG_NOTICE_LEGACY_ALIAS in settings.config_notices:
        # 旧キーの値（静的境界の受け入れとしてだけ読んだ値。テスト実行には使っていない）
        metadata[LEGACY_STATIC_BOUNDARY_KEY] = settings.accept_static_container_boundary
    with session_factory() as db:
        record_audit(
            db,
            actor=actor,
            action="settings.notice",
            entity_type="settings",
            entity_id=None,
            outcome=AuditOutcome.SUCCESS,
            at=now,
            metadata=metadata,
        )
        db.commit()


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
    """起動時の清掃（AL-117 / T24, NFR03。lifecycle.startup_cleanup）。

    印の切れた孤児 run・持ち主のいない作業ディレクトリとそのコンテナを片付ける。
    生きているワーカーの run と queued の run は倒さない。
    """

    from .lifecycle import startup_cleanup

    clock: Clock = app.state.clock
    settings: Settings = app.state.settings
    with app.state.session_factory() as db:
        startup_cleanup(
            db,
            work_dir=settings.work_dir,
            actor="system",
            now=clock(),
            container_runtime=app.state.container_runtime,
        )
        db.commit()
