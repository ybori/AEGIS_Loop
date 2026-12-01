"""コマンドライン: aegis init / reset-login / serve / worker。

serve は常に 127.0.0.1 にバインドする（変更するオプションは提供しない）。
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .auth import set_login_secret
from .clock import utc_now
from .db.engine import make_engine, make_session_factory
from .db.migrate import upgrade
from .settings import load_settings

BIND_HOST = "127.0.0.1"

CONFIG_TEMPLATE = """# AEGIS Loop 設定
# 検査対象として登録できる作業コピーの親ディレクトリ（絶対パス）。ここ以外は登録できない。
allowed_roots = []
api_port = 8765
ui_port = 3000
"""


def _issue_secret(data_dir: Path | None) -> str:
    settings = load_settings(data_dir)
    engine = make_engine(settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            secret = set_login_secret(db, utc_now())
            db.commit()
    finally:
        engine.dispose()
    return secret


def cmd_init(data_dir: Path | None) -> int:
    settings = load_settings(data_dir)
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(settings.data_dir, 0o700)
    for d in (settings.artifacts_dir, settings.work_dir):
        d.mkdir(mode=0o700, exist_ok=True)
    cfg = settings.data_dir / "config.toml"
    if not cfg.exists():
        cfg.write_text(CONFIG_TEMPLATE, encoding="utf-8")
        os.chmod(cfg, 0o600)
    upgrade(settings.db_path)
    os.chmod(settings.db_path, 0o600)
    secret = _issue_secret(data_dir)
    print(f"data dir: {settings.data_dir}")
    print("login secret (shown once, not stored in plain text):")
    print(secret)
    return 0


def cmd_reset_login(data_dir: Path | None) -> int:
    secret = _issue_secret(data_dir)
    print("new login secret (all existing sessions were revoked):")
    print(secret)
    return 0


def uvicorn_options(data_dir: Path | None) -> dict[str, object]:
    settings = load_settings(data_dir)
    return {"host": BIND_HOST, "port": settings.api_port, "proxy_headers": False}


def cmd_serve(data_dir: Path | None) -> int:
    import uvicorn

    from .main import create_app

    settings = load_settings(data_dir)
    app = create_app(settings)
    uvicorn.run(app, **uvicorn_options(data_dir))  # type: ignore[arg-type]
    return 0


def cmd_worker(data_dir: Path | None, *, once: bool, interval: float, limit: int) -> int:
    """queued の run を実行する（AL-039）。

    --once は 1 回処理して終了、それ以外は間隔を空けて繰り返す。

    孤児 run の清掃は行わない（実行中の別ワーカーの run を壊さないため。清掃は serve 起動時）。
    """

    import time

    from aegis_adapters.base import ScannerAdapter

    from . import boundaries, scan_worker

    settings = load_settings(data_dir)
    settings.work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    # 境界は worker プロセス自身で実測する（API プロセスの結果を信用しない）
    static_boundary = boundaries.measure_static_boundary(settings)
    trivy_db = settings.data_dir / "trivy-db"

    def factory(profile: str) -> list[ScannerAdapter]:
        return list(
            scan_worker.scanners_for_profile(
                profile,
                trivy_db_dir=trivy_db,
                enable_bandit=settings.enable_bandit,
                enable_opengrep=settings.enable_opengrep,
            )
        )

    engine = make_engine(settings.db_path)
    try:
        session_factory = make_session_factory(engine)
        while True:
            with session_factory() as db:
                done = scan_worker.process_queued(
                    db,
                    scanner_factory=factory,
                    work_dir=settings.work_dir,
                    static_boundary=static_boundary,
                    actor="worker",
                    clock=utc_now,
                    limit=limit,
                )
            for p in done:
                print(
                    f"run {p.run_id}: {p.status}" + (f" ({p.error_code})" if p.error_code else "")
                )
            if once:
                return 0
            time.sleep(interval)
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    from .logging_redaction import install_log_redaction

    install_log_redaction()
    # DB の WAL/SHM・成果物などを本人以外が読めないようにする
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="aegis")
    parser.add_argument("--data-dir", type=Path, default=None)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="データディレクトリと DB を初期化し、ログイン秘密を発行")
    sub.add_parser("reset-login", help="ログイン秘密を再発行し、全セッションを失効")
    sub.add_parser("serve", help="管理 API を 127.0.0.1 で起動")
    w = sub.add_parser("worker", help="queued の検査 run を実行する")
    w.add_argument("--once", action="store_true", help="1 回処理して終了")
    w.add_argument("--interval", type=float, default=5.0, help="繰り返し間隔（秒）")
    w.add_argument("--limit", type=int, default=10, help="1 回に処理する最大件数")
    args = parser.parse_args(argv)
    if args.cmd == "worker":
        if args.interval <= 0 or args.limit < 1:
            parser.error("--interval must be > 0 and --limit >= 1")
        return cmd_worker(args.data_dir, once=args.once, interval=args.interval, limit=args.limit)
    handlers = {"init": cmd_init, "reset-login": cmd_reset_login, "serve": cmd_serve}
    return handlers[args.cmd](args.data_dir)


if __name__ == "__main__":
    sys.exit(main())
