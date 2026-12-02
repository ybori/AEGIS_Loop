"""API テスト用の共通部品。"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from aegis_api.auth import CSRF_COOKIE, set_login_secret
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.migrate import upgrade
from aegis_api.main import create_app
from aegis_api.settings import Settings
from aegis_core.safety import BoundaryStatus

BASE_URL = "http://127.0.0.1:8765"
ORIGIN = "http://127.0.0.1:3000"
T0 = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


@dataclass
class FakeClock:
    now: datetime = T0

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw: float) -> None:
        self.now += timedelta(**kw)


@dataclass
class Harness:
    settings: Settings
    clock: FakeClock
    secret: str
    client: TestClient
    extra: dict[str, object] = field(default_factory=dict)

    def login(self) -> str:
        r = self.client.post(
            "/api/v1/session", json={"secret": self.secret}, headers={"Origin": ORIGIN}
        )
        assert r.status_code == 200, r.text
        csrf = self.client.cookies.get(CSRF_COOKIE)
        assert csrf
        return csrf

    def write_headers(self, csrf: str | None) -> dict[str, str]:
        h = {"Origin": ORIGIN}
        if csrf is not None:
            h["X-CSRF-Token"] = csrf
        return h


def make_harness(
    tmp_path: Path,
    static_boundary: BoundaryStatus | None = None,
    **settings_kw: object,
) -> Iterator[Harness]:
    settings = Settings(data_dir=tmp_path / "data", **settings_kw)  # type: ignore[arg-type]
    settings.data_dir.mkdir(parents=True)
    upgrade(settings.db_path)
    clock = FakeClock()
    engine = make_engine(settings.db_path)
    with make_session_factory(engine)() as db:
        secret = set_login_secret(db, clock())
        db.commit()
    engine.dispose()
    # 実測の代わり: 静的境界を受け入れた設定なら VERIFIED とみなす（ADR-028。テスト実行の
    # 受け入れには依らない。実測の経路は tests/unit/test_acceptance_settings.py で確かめる）
    if static_boundary is None and settings.accept_static_container_boundary:
        static_boundary = BoundaryStatus.VERIFIED
    app = create_app(settings, clock=clock, static_boundary=static_boundary)
    with TestClient(app, base_url=BASE_URL, client=("127.0.0.1", 50000)) as client:
        yield Harness(settings, clock, secret, client)
    app.state.engine.dispose()
