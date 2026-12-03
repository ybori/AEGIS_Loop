"""コマンドライン: aegis init / reset-login / serve / worker / backup。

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
# 受け入れ設定（ADR-028）。どちらも既定は false（何も実行しない）。
# 静的検査の隔離境界を起動時に測り、静的検査・修正の再検証（検査部分）を使えるようにする:
# accept_static_container_boundary = true
# 対象のテスト（対象コードの実行）を隔離コンテナで動かす。上の設定と境界の実測（VERIFIED）も必要:
# accept_target_test_execution = true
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

    AL-117（T24, NFR03）: 起動時に清掃する（生存の印の切れた孤児 run を failed にし、持ち主の
    いない作業ディレクトリとそれをマウントしているコンテナを消す。lifecycle.startup_cleanup）。
    生きている別ワーカーの run・queued の run は倒さない。巡回ごとにも印の切れた run を倒す。
    """

    import time

    from aegis_adapters.base import ScannerAdapter

    from . import boundaries, lifecycle, runs, scan_worker
    from .main import audit_config_notices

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
        # ADR-028: 設定の注意（旧キーの別名など）はワーカーの起動時にも監査へ残す
        audit_config_notices(session_factory, settings, actor="worker", now=utc_now())
        worker_id = lifecycle.new_worker_id()
        with session_factory() as db:
            lifecycle.startup_cleanup(db, work_dir=settings.work_dir, actor="worker", now=utc_now())
            db.commit()
        while True:
            with session_factory() as db:
                # 印の切れた run（落ちた別ワーカーの run）を倒す。生きている run は倒さない
                runs.reap_orphans(db, actor="worker", now=utc_now())
                db.commit()
                done = scan_worker.process_queued(
                    db,
                    scanner_factory=factory,
                    work_dir=settings.work_dir,
                    static_boundary=static_boundary,
                    allowed_roots=settings.allowed_roots,
                    actor="worker",
                    clock=utc_now,
                    limit=limit,
                    worker_id=worker_id,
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


def cmd_backup_keygen(data_dir: Path | None, out: Path) -> int:
    from .backup import BackupError, generate_key_file

    settings = load_settings(data_dir)
    try:
        key_id = generate_key_file(
            out, forbidden_roots=(settings.data_dir, *settings.allowed_roots)
        )
    except BackupError as e:
        print(f"鍵を作りませんでした（{e.code}）: {e.message}", file=sys.stderr)
        return 1
    print(f"バックアップ鍵を作りました。鍵 ID: {key_id}")
    print("注意: この鍵を失うとバックアップは復元できません（回復手段はありません）。")
    print(
        "鍵の控えはバックアップとは別の場所（パスワードマネージャー・オフライン媒体など）に保管し、"
    )
    print("バックアップと同じ媒体・同期フォルダーに置かないでください。")
    return 0


def cmd_backup_create(data_dir: Path | None, out: Path, key: Path | None) -> int:
    from .backup import BackupError, create_backup

    settings = load_settings(data_dir)
    key_path = key if key is not None else settings.backup_key_path
    if key_path is None:
        print(
            "バックアップは無効です: 鍵ファイルを --key で指定するか、config.toml の "
            "backup_key_path に設定してください（`aegis backup keygen --out <path>` で作成）。",
            file=sys.stderr,
        )
        return 1
    try:
        r = create_backup(settings, key_path=key_path, out_path=out, now=utc_now())
    except BackupError as e:
        print(f"バックアップを中止しました（{e.code}）: {e.message}", file=sys.stderr)
        return 1
    print("暗号化バックアップを作成しました。")
    print(f"  sha256: {r.sha256}")
    print(f"  bytes: {r.size}")
    print(f"  key id: {r.key_id}")
    print(f"  schema: {r.alembic_revision}")
    print(f"  approved patches: {r.artifact_files}")
    print(f"  unreferenced artifact files (not included): {r.orphan_artifact_files}")
    return 0


def cmd_backup_restore(src: Path, target: Path, key: Path) -> int:
    from .backup import BackupError, restore_backup

    try:
        r = restore_backup(key_path=key, in_path=src, target_dir=target, now=utc_now())
    except BackupError as e:
        print(
            f"復元しませんでした（{e.code}）: {e.message} 復元先には何も残していません。",
            file=sys.stderr,
        )
        return 1
    print("復元しました。")
    print(f"  backup sha256: {r.backup_sha256}")
    print(f"  key id: {r.key_id}")
    print(f"  schema: {r.alembic_revision}")
    print(f"  approved patches: {r.artifact_files}")
    print(f"  revoked login sessions: {r.sessions_revoked}")
    print("次の手順: config.toml（allowed_roots など）を設定し、")
    print("`aegis --data-dir <dir> reset-login` でログイン秘密を再発行してください")
    print("（バックアップ時点の秘密のハッシュが復元されています）。")
    return 0


def _add_backup_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    b = sub.add_parser("backup", help="管理 DB の暗号化バックアップと復元（ADR-025）")
    bsub = b.add_subparsers(dest="backup_cmd", required=True)
    k = bsub.add_parser("keygen", help="256 ビットの鍵ファイルを作成（0600・上書きしない）")
    k.add_argument("--out", type=Path, required=True, help="鍵ファイルの出力先")
    c = bsub.add_parser("create", help="DB と承認済み差分を暗号化して保存（手動のみ）")
    c.add_argument(
        "--out", type=Path, required=True, help="出力先（データディレクトリ・許可ルートの外）"
    )
    c.add_argument(
        "--key", type=Path, default=None, help="鍵ファイル（既定は config の backup_key_path）"
    )
    r = bsub.add_parser("restore", help="空のデータディレクトリへ復元")
    r.add_argument(
        "--from", "--in", dest="src", type=Path, required=True, help="バックアップファイル"
    )
    r.add_argument(
        "--data-dir", dest="restore_dir", type=Path, required=True, help="復元先（空または未作成）"
    )
    r.add_argument("--key", type=Path, required=True, help="鍵ファイル")


def _run_backup(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.backup_cmd == "keygen":
        return cmd_backup_keygen(args.data_dir, args.out)
    if args.backup_cmd == "create":
        return cmd_backup_create(args.data_dir, args.out, args.key)
    if args.data_dir is not None:
        parser.error("restore: specify the target with `backup restore --data-dir`")
    return cmd_backup_restore(args.src, args.restore_dir, args.key)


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
    _add_backup_parser(sub)
    args = parser.parse_args(argv)
    if args.cmd == "backup":
        return _run_backup(parser, args)
    if args.cmd == "worker":
        if args.interval <= 0 or args.limit < 1:
            parser.error("--interval must be > 0 and --limit >= 1")
        return cmd_worker(args.data_dir, once=args.once, interval=args.interval, limit=args.limit)
    handlers = {"init": cmd_init, "reset-login": cmd_reset_login, "serve": cmd_serve}
    return handlers[args.cmd](args.data_dir)


if __name__ == "__main__":
    sys.exit(main())
