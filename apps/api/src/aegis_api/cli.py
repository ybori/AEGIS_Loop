"""コマンドライン: aegis init / reset-login / serve。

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
    args = parser.parse_args(argv)
    handlers = {"init": cmd_init, "reset-login": cmd_reset_login, "serve": cmd_serve}
    return handlers[args.cmd](args.data_dir)


if __name__ == "__main__":
    sys.exit(main())
