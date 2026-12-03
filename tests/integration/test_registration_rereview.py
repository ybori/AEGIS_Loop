"""AL-114 再レビュー（2026-12-03、R1）の指摘 R1-N1・R1-N2・R1-N3 の回帰試験（T01）。

- R1-N1（high）: ``.git`` の下のどこかにあるシンボリックリンク（``objects/<2桁>``・
  ``objects/pack``・個別のパックファイル等）で、許可ルートの外のオブジェクトを読ませない。
- R1-N2（high）: リポジトリ自身の設定（partial clone の promisor remote と
  ``protocol.<名前>.allow``）で、Git の読み取りに外の内容を取り込ませない・外向きの接続を
  開かせない。
- R1-N3（medium）: 設定の ``allowed_roots`` から外したプロジェクトでは、AI の下書き・送信・承認・
  公開・run の作成・事前確認をさせない。

リポジトリはすべて実行時に tmp_path の下に作る合成のもの。ネットワークはループバックの待ち受け
（127.0.0.1）だけを使い、接続が来たかどうかを数える（何も応答しない）。
"""

from __future__ import annotations

import dataclasses
import os
import shutil
import socket
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from aegis_api import gitsafe
from aegis_api.db.models import AuditEvent
from aegis_api.gitsafe import GitError, resolve_commit
from aegis_api.registration import (
    RegistrationError,
    RegistrationRejected,
    git_indirection,
    registered_root_intact,
    verify_target,
)
from aegis_api.snapshot import SnapshotError, export_snapshot
from aegis_core.states import RunStatus
from tests.api_support import make_harness
from tests.integration.test_publish_api import GOOD_DIFF, verified  # noqa: F401 - fixture
from tests.integration.test_repairs_send import SHA, _seed
from tests.integration.test_scan_worker import ContentScanner, Ctx, _audits, _setup
from tests.repo_support import git, make_repo

pytestmark = pytest.mark.safety

SECRET_TEXT = "outside-root-content\n"  # noqa: S105 - 合成の目印（秘密情報ではない）


@dataclasses.dataclass
class Layout:
    allowed: Path
    secret: Path  # 許可ルートの外のリポジトリ（ルーズオブジェクト）
    secret_sha: str
    packed: Path  # 許可ルートの外のリポジトリ（パック済み）
    packed_sha: str


@pytest.fixture
def layout(tmp_path: Path) -> Layout:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    secret = tmp_path / "outside" / "secret"
    sha = make_repo(secret, {"SECRET.txt": SECRET_TEXT})
    packed = tmp_path / "outside" / "packed"
    psha = make_repo(packed, {"SECRET.txt": SECRET_TEXT})
    git(packed, "gc", "-q")
    assert list((packed / ".git" / "objects" / "pack").glob("*.pack"))
    return Layout(allowed, secret, sha, packed, psha)


class Listener:
    """ループバックの待ち受け。受け付けた接続をすぐ閉じ、件数だけ数える（応答しない）。"""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            self.accepted += 1
            conn.close()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(5)
        self.sock.close()


@pytest.fixture
def listener() -> Iterator[Listener]:
    lst = Listener()
    try:
        yield lst
    finally:
        lst.close()


# --- R1-N1: .git の下のシンボリックリンク --------------------------------------------------


def _loose_dir_links(d: Path, lay: Layout) -> None:
    """``objects/<2桁>`` を外のリポジトリの同じディレクトリへのリンクにし、HEAD を外の SHA に。"""

    make_repo(d)
    sobj = lay.secret / ".git" / "objects"
    for fan in sorted(p.name for p in sobj.iterdir() if len(p.name) == 2):
        dst = d / ".git" / "objects" / fan
        if dst.exists():
            shutil.rmtree(dst)
        os.symlink(sobj / fan, dst)
    (d / ".git" / "HEAD").write_text(lay.secret_sha + "\n")


def _pack_dir_link(d: Path, lay: Layout) -> None:
    make_repo(d)
    pack = d / ".git" / "objects" / "pack"
    shutil.rmtree(pack)
    os.symlink(lay.packed / ".git" / "objects" / "pack", pack)
    (d / ".git" / "refs" / "heads" / "work").write_text(lay.packed_sha + "\n")


def _pack_file_links(d: Path, lay: Layout) -> None:
    make_repo(d)
    for f in (lay.packed / ".git" / "objects" / "pack").iterdir():
        os.symlink(f, d / ".git" / "objects" / "pack" / f.name)
    (d / ".git" / "HEAD").write_text(lay.packed_sha + "\n")


def _loose_object_link(d: Path, lay: Layout) -> None:
    """個別のルーズオブジェクト（ファイル）を外へのリンクにする。"""

    make_repo(d)
    sobj = lay.secret / ".git" / "objects"
    for fan in (p for p in sobj.iterdir() if len(p.name) == 2):
        (d / ".git" / "objects" / fan.name).mkdir(exist_ok=True)
        for obj in fan.iterdir():
            dst = d / ".git" / "objects" / fan.name / obj.name
            if not dst.exists():
                os.symlink(obj, dst)
    (d / ".git" / "HEAD").write_text(lay.secret_sha + "\n")


def _ref_file_link(d: Path, lay: Layout) -> None:
    """``refs/heads`` の中の 1 ファイルだけを外へのリンクにする（参照の中身を外から読ませる）。"""

    make_repo(d)
    os.symlink(lay.secret / ".git" / "refs" / "heads" / "work", d / ".git" / "refs" / "heads" / "x")


def _unrelated_link(d: Path, lay: Layout) -> None:
    """Git が読まない場所でも、``.git`` の下のリンクは 1 つでも拒否する（場所で判断しない）。"""

    make_repo(d)
    os.symlink(lay.secret / "SECRET.txt", d / ".git" / "description.link")


def _fifo(d: Path, _lay: Layout) -> None:
    """通常ファイルとディレクトリ以外（FIFO）。Git の読み取りを止められる。"""

    make_repo(d)
    os.mkfifo(d / ".git" / "objects" / "pack" / "pack-0.pack")


LINK_CASES = {
    "loose_dir_links": _loose_dir_links,
    "pack_dir_link": _pack_dir_link,
    "pack_file_links": _pack_file_links,
    "loose_object_link": _loose_object_link,
    "ref_file_link": _ref_file_link,
    "unrelated_link": _unrelated_link,
    "fifo": _fifo,
}


@pytest.mark.parametrize("case", sorted(LINK_CASES))
def test_registration_rejects_any_link_under_git_dir(layout: Layout, case: str) -> None:
    target = layout.allowed / case
    LINK_CASES[case](target, layout)
    assert git_indirection(str(target))
    with pytest.raises(RegistrationRejected) as e:
        verify_target(str(target), (layout.allowed,))
    assert e.value.code is RegistrationError.GIT_INDIRECTION


@pytest.mark.parametrize("case", sorted(LINK_CASES))
def test_link_added_after_registration_breaks_intact(layout: Layout, case: str) -> None:
    app = layout.allowed / "app"
    make_repo(app)
    target = verify_target(str(app), (layout.allowed,))
    assert registered_root_intact(str(target.real_path), (layout.allowed,))
    scratch = layout.allowed.parent / f"scratch-{case}"
    LINK_CASES[case](scratch, layout)
    shutil.rmtree(app / ".git")
    os.rename(scratch / ".git", app / ".git")
    assert not registered_root_intact(str(target.real_path), (layout.allowed,))


def test_r1_n1_probe_scenarios_never_export_outside_content(layout: Layout) -> None:
    """R1 の再現（probe_reg.py の A・B・C）: 登録が通らない＝外の SECRET.txt を書き出せない。"""

    for case in ("loose_dir_links", "pack_dir_link", "pack_file_links"):
        target = layout.allowed / f"probe-{case}"
        LINK_CASES[case](target, layout)
        with pytest.raises(RegistrationRejected):
            verify_target(str(target), (layout.allowed,))
        assert not registered_root_intact(str(target), (layout.allowed,))


def test_dot_git_reached_through_symlinked_parent_rejected(layout: Layout) -> None:
    """``.git`` の親（登録したルート）をリンク経由で指す・``.git`` 自体がリンク、はどちらも拒否。"""

    app = layout.allowed / "app"
    make_repo(app)
    link = layout.allowed / "app-link"
    os.symlink(app, link)
    # 登録はリンクを解決した実パスで行う（リンクの名前では保存しない）
    target = verify_target(str(link), (layout.allowed,))
    assert target.real_path == app
    assert not registered_root_intact(str(link), (layout.allowed,))
    other = layout.allowed / "other"
    make_repo(other)
    shutil.rmtree(other / ".git")
    os.symlink(app / ".git", other / ".git")
    with pytest.raises(RegistrationRejected):
        verify_target(str(other), (layout.allowed,))
    assert not registered_root_intact(str(other), (layout.allowed,))


def test_plain_and_packed_repos_still_register(layout: Layout) -> None:
    """通常のリポジトリ（ルーズ・パック済み）は登録でき、使用直前の再確認も通る。"""

    for name, gc in (("loose", False), ("packed", True)):
        app = layout.allowed / name
        sha = make_repo(app, {"a.py": "x = 1\n"})
        if gc:
            git(app, "gc", "-q")
        git(app, "remote", "add", "origin", "https://example.invalid/r.git")
        target = verify_target(str(app), (layout.allowed,))
        assert target.head_sha == sha
        assert registered_root_intact(str(target.real_path), (layout.allowed,))
        info = export_snapshot(target.real_path, sha, layout.allowed.parent / f"snap-{name}")
        assert info.files == ["a.py"]


# --- R1-N2: リポジトリの設定による取り込み・接続 ----------------------------------------------


def _promisor(repo: Path, url: str, *extra: tuple[str, str]) -> None:
    git(repo, "config", "core.repositoryformatversion", "1")
    git(repo, "config", "extensions.partialClone", "origin")
    git(repo, "config", "remote.origin.url", url)
    git(repo, "config", "remote.origin.promisor", "true")
    for k, v in extra:
        git(repo, "config", k, v)


# 1 つでもあれば拒否する設定（値は無害な合成のもの。コマンドとしては実行しない）
CONFIG_CASES: dict[str, list[tuple[str, str]]] = {
    "promisor_file_allow": [
        ("core.repositoryformatversion", "1"),
        ("extensions.partialClone", "origin"),
        ("remote.origin.url", "/nonexistent/outside"),
        ("remote.origin.promisor", "true"),
        ("protocol.file.allow", "always"),
    ],
    "extensions_partialclone": [
        ("core.repositoryformatversion", "1"),
        ("extensions.partialClone", "origin"),
    ],
    "remote_promisor": [("remote.origin.promisor", "true")],
    "remote_partialclonefilter": [("remote.origin.partialclonefilter", "blob:none")],
    "remote_vcs": [("remote.origin.vcs", "aegis-none")],
    "remote_uploadpack": [("remote.origin.uploadpack", "true")],
    "protocol_allow": [("protocol.allow", "always")],
    "protocol_http_allow": [("protocol.http.allow", "always")],
    "core_gitproxy": [("core.gitProxy", "true")],
    "core_worktree": [("core.worktree", "/nonexistent/wt")],
    "core_alternaterefscommand": [("core.alternateRefsCommand", "true")],
    "uploadpack_hook": [("uploadpack.packObjectsHook", "true")],
    "uploadarchive": [("uploadarchive.allowUnreachable", "true")],
    "credential_helper": [("credential.helper", "aegis-none")],
    "url_insteadof": [("url./nonexistent/.insteadOf", "https://example.invalid/")],
    "http_proxy": [("http.proxy", "http://127.0.0.1:9")],
    "include_path": [("include.path", "inside.cfg")],
    "includeif_path": [("includeIf.gitdir:/.path", "inside.cfg")],
    "filter_process": [("filter.x.process", "true")],
    "diff_textconv": [("diff.x.textconv", "true")],
    "repository_format_unknown": [("core.repositoryformatversion", "7")],
}


@pytest.mark.parametrize("case", sorted(CONFIG_CASES))
def test_registration_rejects_unsafe_config(layout: Layout, case: str) -> None:
    target = layout.allowed / case
    make_repo(target)
    (target / ".git" / "inside.cfg").write_text("[user]\n\tname = x\n")
    for k, v in CONFIG_CASES[case]:
        git(target, "config", k, v)
    assert git_indirection(str(target))
    with pytest.raises(RegistrationRejected) as e:
        verify_target(str(target), (layout.allowed,))
    assert e.value.code is RegistrationError.UNSAFE_GIT_CONFIG


# AL-114 再々レビュー N-1（low）: 空のサブセクション（``[remote ""]``）をサブセクション無しと
# 読み違えない。Git はこれを ``remote..promisor`` のキーとして返す
EMPTY_SUBSECTION_CASES = {
    "remote_promisor": '[remote ""]\n\tpromisor = true\n',
    "remote_vcs": '[remote ""]\n\tvcs = aegis-none\n',
    "filter_process": '[filter ""]\n\tprocess = true\n',
    "diff_textconv": '[diff ""]\n\ttextconv = true\n',
}


@pytest.mark.parametrize("case", sorted(EMPTY_SUBSECTION_CASES))
def test_registration_rejects_unsafe_config_in_empty_subsection(layout: Layout, case: str) -> None:
    target = layout.allowed / f"empty_{case}"
    make_repo(target)
    with (target / ".git" / "config").open("a", encoding="utf-8") as f:
        f.write(EMPTY_SUBSECTION_CASES[case])
    assert git_indirection(str(target))
    with pytest.raises(RegistrationRejected) as e:
        verify_target(str(target), (layout.allowed,))
    assert e.value.code is RegistrationError.UNSAFE_GIT_CONFIG


def test_registration_rejects_unsafe_config_worktree(layout: Layout) -> None:
    """``config.worktree`` に書いた設定も読む（extensions.worktreeConfig）。"""

    target = layout.allowed / "wtcfg"
    make_repo(target)
    git(target, "config", "extensions.worktreeConfig", "true")
    (target / ".git" / "config.worktree").write_text("[protocol]\n\tallow = always\n")
    with pytest.raises(RegistrationRejected) as e:
        verify_target(str(target), (layout.allowed,))
    assert e.value.code is RegistrationError.UNSAFE_GIT_CONFIG


def test_registration_rejects_unparsable_config(layout: Layout) -> None:
    """Git が読めない設定は「検査できない」ので拒否する（合格にしない）。"""

    target = layout.allowed / "badcfg"
    make_repo(target)
    with open(target / ".git" / "config", "a", encoding="utf-8") as fh:
        fh.write("[core\n")
    with pytest.raises(RegistrationRejected):
        verify_target(str(target), (layout.allowed,))
    assert git_indirection(str(target))


def test_common_local_config_still_registers(layout: Layout) -> None:
    """よくあるローカル設定（remote の URL・fetch・branch・user・merge）は拒否しない。"""

    target = layout.allowed / "common"
    sha = make_repo(target)
    for k, v in (
        ("remote.origin.url", "https://example.invalid/r.git"),
        ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
        ("branch.work.remote", "origin"),
        ("branch.work.merge", "refs/heads/work"),
        ("user.name", "fixture"),
        ("merge.ff", "false"),
        ("pull.rebase", "true"),
    ):
        git(target, "config", k, v)
    assert verify_target(str(target), (layout.allowed,)).head_sha == sha


def test_r1_n2_probe_promisor_registration_rejected(layout: Layout) -> None:
    """R1 の再現（probe_promisor.py）: promisor と protocol.file.allow=always の登録を拒否する。"""

    target = layout.allowed / "promisor"
    make_repo(target)
    _promisor(target, str(layout.secret), ("protocol.file.allow", "always"))
    with pytest.raises(RegistrationRejected) as e:
        verify_target(str(target), (layout.allowed,))
    assert e.value.code is RegistrationError.UNSAFE_GIT_CONFIG


@pytest.mark.parametrize("key", ["protocol.file.allow", "protocol.allow"])
def test_gitsafe_never_lazy_fetches_outside_content(
    layout: Layout, tmp_path: Path, key: str
) -> None:
    """登録の検査を通さずに gitsafe を直接使っても、外の内容を取り込まない（多重防御）。"""

    target = tmp_path / f"direct-{key}"
    make_repo(target)
    _promisor(target, str(layout.secret), (key, "always"))
    dest = tmp_path / f"snap-{key}"
    with pytest.raises((GitError, SnapshotError)):
        export_snapshot(target, layout.secret_sha, dest)
    assert not (dest / "SECRET.txt").exists()
    # 取り込んだオブジェクトが残っていない（promisor のパックが作られていない）
    assert not list((target / ".git" / "objects" / "pack").glob("*.promisor"))


@pytest.mark.parametrize("key", ["protocol.http.allow", "protocol.allow"])
def test_gitsafe_opens_no_connection_for_promisor_remote(
    tmp_path: Path, listener: Listener, key: str
) -> None:
    """R1 の再現（probe_promisor_net.py）: ループバックの promisor へ接続しない。"""

    target = tmp_path / "net"
    make_repo(target)
    _promisor(target, f"http://127.0.0.1:{listener.port}/x.git", (key, "always"))
    with pytest.raises(GitError):
        resolve_commit(target, "b" * 40)
    with pytest.raises((GitError, SnapshotError)):
        export_snapshot(target, "b" * 40, tmp_path / "snap")
    assert listener.accepted == 0


LAYERS = ("overrides", "no_lazy_fetch", "allow_protocol")


@pytest.mark.parametrize("only", LAYERS)
def test_each_gitsafe_layer_alone_blocks_lazy_fetch(
    layout: Layout, tmp_path: Path, listener: Listener, monkeypatch: pytest.MonkeyPatch, only: str
) -> None:
    """gitsafe の 3 つの層（-c の転送方式ごとの never・GIT_NO_LAZY_FETCH・GIT_ALLOW_PROTOCOL）は
    どれか 1 つだけでも、外の内容の取り込みと外向きの接続を止める（どれかが効かない Git でも
    残りで止まる）。"""

    if only != "overrides":
        monkeypatch.setattr(gitsafe, "_PROTOCOL_OVERRIDES", ())
    env = {
        "no_lazy_fetch": {"GIT_NO_LAZY_FETCH": "1"},
        "allow_protocol": {"GIT_ALLOW_PROTOCOL": gitsafe.NO_PROTOCOLS},
    }.get(only, {})
    monkeypatch.setattr(gitsafe, "_FETCH_ENV", env)
    file_repo = tmp_path / "file"
    make_repo(file_repo)
    _promisor(file_repo, str(layout.secret), ("protocol.file.allow", "always"))
    with pytest.raises((GitError, SnapshotError)):
        export_snapshot(file_repo, layout.secret_sha, tmp_path / "snap-file")
    assert not (tmp_path / "snap-file" / "SECRET.txt").exists()
    net_repo = tmp_path / "net"
    make_repo(net_repo)
    _promisor(net_repo, f"http://127.0.0.1:{listener.port}/x.git", ("protocol.allow", "always"))
    with pytest.raises(GitError):
        resolve_commit(net_repo, "c" * 40)
    assert listener.accepted == 0


def test_gitsafe_disables_every_known_protocol_and_lazy_fetch() -> None:
    """コマンドラインの -c（リポジトリの設定より優先）で、知られた転送方式をすべて never にする。"""

    every = (*gitsafe._OVERRIDES, *gitsafe._PROTOCOL_OVERRIDES)
    pairs = list(zip(every[::2], every[1::2], strict=True))
    assert all(flag == "-c" for flag, _ in pairs)
    values = {v for _, v in pairs}
    assert "protocol.allow=never" in values
    for proto in ("file", "git", "ssh", "http", "https", "ftp", "ftps", "ext", "fd", "testgit"):
        assert f"protocol.{proto}.allow=never" in values
    env = gitsafe._env("/nonexistent-home")
    assert env["GIT_NO_LAZY_FETCH"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_PROTOCOL_FROM_USER"] == "0"
    assert env["GIT_ALLOW_PROTOCOL"] == gitsafe.NO_PROTOCOLS


def test_config_read_is_not_a_general_git_config(tmp_path: Path) -> None:
    """設定の読み取りは一覧（--list --file）の固定の形だけ。書き込みや他の形は拒否する。"""

    repo = tmp_path / "r"
    make_repo(repo)
    cfg = str(repo / ".git" / "config")
    for args in (
        ("config", "user.name", "x"),
        ("config", "--file", cfg, "user.name", "x"),
        ("config", "--includes", "--null", "--list", "--file", cfg),
        ("config", "--no-includes", "--null", "--list", "--file", "relative/config"),
        ("config", "--no-includes", "--null", "--list", "--file", cfg, "--add"),
        ("fetch", "origin"),
    ):
        with pytest.raises(GitError):
            gitsafe.run_git(repo, *args)


# --- R1-N2: ワーカー（POST /runs の任意の SHA） ----------------------------------------------


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def test_run_for_absent_commit_fails_closed(ctx: Ctx) -> None:
    """登録したリポジトリに無い SHA の run は、取り込みをせずに失敗する（completed にしない）。"""

    run_id = ctx.start(sha="b" * 40)
    scanner = ContentScanner()
    run = ctx.execute(run_id, [scanner])
    assert run.status == RunStatus.FAILED.value
    assert run.error_code == "snapshot_failed"
    assert scanner.seen == []


def test_worker_blocks_promisor_config_added_after_registration(
    ctx: Ctx, layout: Layout, listener: Listener
) -> None:
    """登録後に promisor の設定を足したリポジトリは、外の SHA の run でも読まない・接続しない。

    run は設定を足す前に queued にしておく（足した後の POST /runs は 403。ワーカーの判定を
    確かめる）。
    """

    run_id = ctx.start(sha=layout.secret_sha)
    run2_id = ctx.start(key="idem-key-0002", sha="d" * 40)
    _promisor(ctx.repo, str(layout.secret), ("protocol.file.allow", "always"))
    scanner = ContentScanner()
    run = ctx.execute(run_id, [scanner])
    assert run.status == RunStatus.BLOCKED.value
    assert scanner.seen == []
    assert not list(ctx.h.settings.work_dir.rglob("SECRET.txt"))
    assert [
        a for a in _audits(ctx, "run.execute") if "target_path_changed" in str(a.metadata_redacted)
    ]
    git(ctx.repo, "config", "remote.origin.url", f"http://127.0.0.1:{listener.port}/x.git")
    git(ctx.repo, "config", "protocol.http.allow", "always")
    run2 = ctx.execute(run2_id, [scanner])
    assert run2.status == RunStatus.BLOCKED.value
    assert listener.accepted == 0
    late = ctx.h.client.post(
        f"/api/v1/projects/{ctx.pid}/runs",
        json={
            "commit_sha": "e" * 40,
            "profile": "python-static-v1",
            "idempotency_key": "late-0003",
        },
        headers=ctx.h.write_headers(ctx.csrf),
    )
    assert late.status_code == 403 and "target_path_changed" in late.json()["message"]


# --- R1-N3: 許可ルートから外したプロジェクトの AI・修正の経路 --------------------------------


def _narrow_roots(h: object, other: Path) -> None:
    app = h.client.app  # type: ignore[attr-defined]
    app.state.settings = dataclasses.replace(app.state.settings, allowed_roots=(other,))


def _denials(h: object, action: str) -> list[AuditEvent]:
    from sqlalchemy import select

    from aegis_api.db.engine import make_engine, make_session_factory

    engine = make_engine(h.settings.db_path)  # type: ignore[attr-defined]
    try:
        with make_session_factory(engine)() as db:
            rows = list(
                db.scalars(
                    select(AuditEvent).where(
                        AuditEvent.action == action, AuditEvent.outcome == "denied"
                    )
                )
            )
            for r in rows:
                db.expunge(r)
            return rows
    finally:
        engine.dispose()


def test_ai_draft_denied_after_root_removed(tmp_path: Path) -> None:
    allowed = tmp_path / "work"
    allowed.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, _pid, fid = _seed(h, allowed, ai=True, budget_micros=5_000_000)
        _narrow_roots(h, other)
        r = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "run(x)", "summary": "s"},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 403, r.text
        assert "target_path_changed" in r.json()["message"]
        assert any(
            "target_path_changed" in str(a.metadata_redacted) for a in _denials(h, "repair.draft")
        )
        break


def test_ai_send_denied_after_root_removed(tmp_path: Path) -> None:
    allowed = tmp_path / "work"
    allowed.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, _pid, fid = _seed(h, allowed, ai=True, budget_micros=5_000_000)
        d = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "run(x)", "summary": "s"},
            headers=h.write_headers(csrf),
        )
        assert d.status_code == 202, d.text
        _narrow_roots(h, other)
        s = h.client.post(
            f"/api/v1/repairs/{d.json()['repair_id']}/send",
            json={
                "approved_digest": d.json()["send_digest"],
                "code_excerpt": "run(x)",
                "summary": "s",
            },
            headers=h.write_headers(csrf),
        )
        assert s.status_code == 403, s.text
        assert "target_path_changed" in s.json()["message"]
        assert any(
            "target_path_changed" in str(a.metadata_redacted) for a in _denials(h, "repair.send")
        )
        from tests.integration.test_repairs_send import _model_runs

        assert _model_runs(h) == 0  # 外部（mock）へ送っていない
        break


def test_approve_denied_after_root_removed(tmp_path: Path) -> None:
    allowed = tmp_path / "work"
    allowed.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, _pid, fid = _seed(h, allowed, ai=True, budget_micros=5_000_000)
        d = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "run(x)", "summary": "s"},
            headers=h.write_headers(csrf),
        ).json()
        # 送信まで済ませ、承認待ち（awaiting_approval）にしてから許可ルートを外す
        sent = h.client.post(
            f"/api/v1/repairs/{d['repair_id']}/send",
            json={"approved_digest": d["send_digest"]},
            headers=h.write_headers(csrf),
        )
        assert sent.status_code == 202 and sent.json()["status"] == "awaiting_approval"
        _narrow_roots(h, other)
        a = h.client.post(
            f"/api/v1/repairs/{d['repair_id']}/approve",
            json={"diff_text": GOOD_DIFF, "base_sha": SHA},
            headers=h.write_headers(csrf),
        )
        assert a.status_code == 403 and "target_path_changed" in a.json()["message"], a.text
        assert h.client.get(f"/api/v1/repairs/{d['repair_id']}").json()["status"] == (
            "awaiting_approval"
        )
        break


def test_manual_verify_and_publish_denied_after_root_removed(
    request: pytest.FixtureRequest, tmp_path: Path
) -> None:
    """検証済みの修正でも、許可ルートから外せば手入力の検証（試験専用）と公開は通らない。

    公開は従来どおり ``_actual_head`` がルートを確かめ、実 HEAD を空として ``invalid_sha`` で拒否・
    監査する（既存の test_redteam_api.py::test_swapped_root_blocks_publish と同じ応答）。
    """

    h, csrf, rid, head = request.getfixturevalue("verified")
    other = tmp_path / "other-root"
    other.mkdir()
    _narrow_roots(h, other)
    v = h.client.post(
        f"/api/v1/repairs/{rid}/verify",
        json={
            "baseline_run_id": "00000000-0000-0000-0000-000000000001",
            "candidate_run_id": "00000000-0000-0000-0000-000000000002",
            "target_fingerprint": "1" * 64,
            "baseline_scan_succeeded": True,
            "candidate_scan_succeeded": True,
            "baseline_tests": "passed",
            "candidate_tests": "passed",
            "test_manifest_digest": "2" * 64,
        },
        headers=h.write_headers(csrf),
    )
    assert v.status_code == 403 and "target_path_changed" in v.json()["message"], v.text
    p = h.client.post(
        f"/api/v1/repairs/{rid}/publish",
        json={"target_branch": "aegis/fix-cmd", "head_sha": head, "publish_approved": True},
        headers=h.write_headers(csrf),
    )
    assert p.status_code == 422 and "invalid_sha" in p.json()["message"], p.text
    assert h.client.get(f"/api/v1/repairs/{rid}").json()["status"] == "verified"
    assert _denials(h, "repair.publish")


def test_run_create_denied_after_root_removed(tmp_path: Path) -> None:
    """run の作成も、許可ルートから外したプロジェクトでは拒否し、監査に残す（ワーカーの手前）。"""

    allowed = tmp_path / "work"
    allowed.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, pid, _fid = _seed(h, allowed, ai=True, budget_micros=5_000_000)
        _narrow_roots(h, other)
        r = h.client.post(
            f"/api/v1/projects/{pid}/runs",
            json={"commit_sha": SHA, "profile": "python-static-v1", "idempotency_key": "z" * 8},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 403, r.text
        assert "target_path_changed" in r.json()["message"]
        assert any(
            "target_path_changed" in str(a.metadata_redacted) for a in _denials(h, "run.create")
        )
        break


def test_preflight_denied_after_root_removed(tmp_path: Path) -> None:
    """事前確認も、許可ルートから外したプロジェクトでは「許可」と答えない（監査に残す）。"""

    allowed = tmp_path / "work"
    allowed.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, pid, _fid = _seed(h, allowed, ai=True, budget_micros=5_000_000)
        body = {"operation": "start_static_scan", "profile": "python-static-v1"}
        ok = h.client.post(
            f"/api/v1/projects/{pid}/preflight", json=body, headers=h.write_headers(csrf)
        )
        assert ok.status_code == 200 and ok.json()["allowed"] is True, ok.text
        _narrow_roots(h, other)
        r = h.client.post(
            f"/api/v1/projects/{pid}/preflight", json=body, headers=h.write_headers(csrf)
        )
        assert r.status_code == 200, r.text
        assert r.json()["allowed"] is False
        assert "target_path_changed" in r.json()["reasons"]
        assert any(
            "target_path_changed" in str(a.metadata_redacted) for a in _denials(h, "run.preflight")
        )
        break
