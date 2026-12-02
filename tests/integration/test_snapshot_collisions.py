"""AL-099 F2: スナップショットの書き出しで、名前の正規化による衝突を欠けとして記録する。

AL-094 F2: ``export_snapshot`` は Git の名前を ``normalize_path``（前後の空白の除去・``\\`` を
``/`` に）で正規化してから書き出していたため、``app/x.py`` と ``app/x.py ``
（または ``app\\x.py``）が同じファイルに書かれ、囮が本物を上書きしても run は completed、
「未検査」は空だった。

固定の合成フィクスチャだけを使う。名前は Git の下位コマンド（tests.repo_support.commit_raw_paths・
``git mktree``）でバイト列のまま木に載せるので、ファイルシステムに依らず skip しない。
"""

from __future__ import annotations

import json
import os
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_api import snapshot
from aegis_api.db.models import AuditEvent
from aegis_api.snapshot import BY_DESIGN_SKIPS, export_snapshot
from aegis_core.states import RunStatus
from tests.integration.test_scan_worker import FILES, ContentScanner, Ctx, _setup
from tests.repo_support import GIT_ENV, commit_raw_paths, git, make_repo

pytestmark = pytest.mark.safety

NON_CANONICAL = "non_canonical_path"
COLLISION = "path_collision"
REAL = b"import os\nrun(bad())\n"  # 書き出されれば ContentScanner が指摘する内容
DECOY = b"def run(cmd):\n    return cmd\n"


def _all_files(root: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = Path(dirpath) / name
            out[p.relative_to(root).as_posix()] = p.read_bytes()
    return out


def _export(tmp_path: Path, files: dict[bytes, bytes]) -> snapshot.SnapshotInfo:
    repo = tmp_path / "repo"
    make_repo(repo, {"app/ok.py": "x = 1\n"})
    sha = commit_raw_paths(repo, files)
    return export_snapshot(repo, sha, tmp_path / "snap")


def test_new_reasons_are_coverage_gaps_not_by_design() -> None:
    assert snapshot.NON_CANONICAL_PATH == NON_CANONICAL
    assert snapshot.PATH_COLLISION == COLLISION
    assert NON_CANONICAL not in BY_DESIGN_SKIPS
    assert COLLISION not in BY_DESIGN_SKIPS


@pytest.mark.parametrize(
    "decoy_name",
    [
        b"app/x.py ",  # 末尾の空白（AL-094 F2 の再現）
        b"app\\x.py",  # バックスラッシュ
        b" app/x.py",  # 先頭の空白
        b"app/x.py\t",  # タブ
        b"app/x.py\x1c",  # str.strip() が落とす制御文字
        "app/x.py　".encode(),  # 全角の空白
        "app/x.py\x85".encode(),  # NEL
    ],
)
def test_names_normalising_to_the_same_path_are_not_written(
    tmp_path: Path, decoy_name: bytes
) -> None:
    info = _export(tmp_path, {b"app/x.py": REAL, decoy_name: DECOY})

    gaps = dict(info.coverage_gaps)
    shown = decoy_name.decode("utf-8")
    assert gaps == {"app/x.py": COLLISION, shown: COLLISION}
    # どちらも書き出さない（本物を囮で上書きしない。どちらが本物かを推測しない）
    assert "app/x.py" not in info.files
    assert _all_files(tmp_path / "snap") == {"app/ok.py": b"x = 1\n"}
    assert info.files == ["app/ok.py"]
    assert info.coverage_gap_counts() == {COLLISION: 2}


def test_three_way_collision_records_each(tmp_path: Path) -> None:
    info = _export(tmp_path, {b"app/x.py": REAL, b"app/x.py ": DECOY, b"app\\x.py": DECOY})
    assert info.coverage_gap_counts() == {COLLISION: 3}
    assert not (tmp_path / "snap" / "app" / "x.py").exists()


@pytest.mark.parametrize(
    "name",
    [b"app/lone.py ", b"app\\lone.py", b" lone.py", b"dir \\lone.py", "app/lone.py ".encode()],
)
def test_lone_non_canonical_name_is_a_gap_and_not_written(tmp_path: Path, name: bytes) -> None:
    """衝突しなくても、正規化で値が変わる名前は書き出さない（別の名前で検査させない）。"""

    info = _export(tmp_path, {name: REAL})
    assert info.coverage_gaps == [(name.decode("utf-8"), NON_CANONICAL)]
    assert _all_files(tmp_path / "snap") == {"app/ok.py": b"x = 1\n"}
    assert info.files == ["app/ok.py"]


def test_internal_spaces_and_non_ascii_names_are_unchanged(tmp_path: Path) -> None:
    """対照: 正規化で値が変わらない名前（途中の空白・ASCII 以外）は従来どおり書き出す。"""

    files = {
        "app/my file.py": "x = 1\n",
        "docs/a  b.txt": "y\n",
        "app/日本語.py": "z = 2\n",
        "app/x.py": "w = 3\n",
    }
    repo = tmp_path / "repo"
    sha = make_repo(repo, files)
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert info.skipped == []
    assert info.coverage_gaps == []
    assert sorted(info.files) == sorted(files)
    assert _all_files(tmp_path / "snap") == {k: v.encode() for k, v in files.items()}


@pytest.mark.parametrize(
    "name",
    [
        b".gitleaksignore ",
        b".semgrepignore\t",
        b"app\\.semgrepignore",
        b" .trivyignore",
        b"cfg/.gitleaks.toml ",
        b".Semgrepignore ",
    ],
)
def test_control_files_are_matched_on_the_normalised_name_too(tmp_path: Path, name: bytes) -> None:
    """制御ファイルの除外は、正規化の前と後の両方の名前で判定する（書き出さない）。"""

    info = _export(tmp_path, {name: b"*\n"})
    assert info.skipped == [(name.decode("utf-8"), "scanner_control_file")]
    assert _all_files(tmp_path / "snap") == {"app/ok.py": b"x = 1\n"}
    assert not any(
        n.startswith((".git", ".semgrep", ".trivy")) for n in os.listdir(tmp_path / "snap")
    )


def _mktree(repo: Path, lines: str) -> str:
    def run(*args: str, inp: bytes | None = None) -> str:
        return (
            subprocess.run(  # noqa: S603
                ["git", "-C", str(repo), *args],  # noqa: S607
                input=inp,
                check=True,
                capture_output=True,
                env=GIT_ENV,
            )
            .stdout.decode()
            .strip()
        )

    real = run("hash-object", "-w", "--stdin", inp=REAL)
    decoy = run("hash-object", "-w", "--stdin", inp=DECOY)
    sub = run("mktree", inp=f"100644 blob {real}\tx.py\n".encode())
    tree = run("mktree", inp=lines.format(real=real, decoy=decoy, sub=sub).encode())
    return run("commit-tree", tree, "-m", "duplicate entries")


def test_duplicate_tree_entries_are_collisions(tmp_path: Path) -> None:
    """同じ名前の項目が木に 2 つある（git mktree で作れる）場合も、どちらも書き出さない。"""

    repo = tmp_path / "repo"
    make_repo(repo, {"keep.txt": "k\n"})
    sha = _mktree(repo, "100644 blob {real}\tx.py\n100644 blob {decoy}\tx.py\n")
    assert git(repo, "ls-tree", "-r", "--name-only", "--full-tree", sha).splitlines() == [
        "x.py",
        "x.py",
    ]
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert info.coverage_gaps == [("x.py", COLLISION), ("x.py", COLLISION)]
    assert info.files == []
    assert _all_files(tmp_path / "snap") == {}


def test_file_and_directory_with_the_same_name_are_collisions(tmp_path: Path) -> None:
    """blob の `app` と tree の `app`（git mktree で作れる）。

    以前は NotADirectoryError で書き出しが失敗した。
    """

    repo = tmp_path / "repo"
    make_repo(repo, {"keep.txt": "k\n"})
    sha = _mktree(repo, "100644 blob {decoy}\tapp\n040000 tree {sub}\tapp\n")
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert sorted(info.coverage_gaps) == [("app", COLLISION), ("app/x.py", COLLISION)]
    assert info.files == []
    assert _all_files(tmp_path / "snap") == {}


def test_non_canonical_file_beside_a_directory_does_not_hide_the_directory(
    tmp_path: Path,
) -> None:
    """`app ` は書き出さない（欠け）。`app/` の中の本物は別の場所なので書き出して検査する。"""

    info = _export(tmp_path, {b"app ": DECOY, b"app/real.py": REAL})
    assert info.coverage_gaps == [("app ", NON_CANONICAL)]
    assert "app/real.py" in info.files
    assert (tmp_path / "snap" / "app" / "real.py").read_bytes() == REAL


def test_filesystem_level_collision_is_detected_on_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """書き出し先のファイルシステムが別の名前を同じ場所にする（大文字小文字を区別しない等）場合も、
    上書きせずに両方を欠けにする。ここでは書き出し先の名前を小文字にして、その振る舞いを模す。"""

    real_safe_target = snapshot._safe_target

    def folding(dest: Path, rel: str) -> Path:
        return real_safe_target(dest, rel.lower())

    monkeypatch.setattr(snapshot, "_safe_target", folding)
    repo = tmp_path / "repo"
    make_repo(repo, {"keep.txt": "k\n"})
    sha = commit_raw_paths(
        repo, {b"App/X.py": DECOY, b"app/x.py": REAL, b"Lib": DECOY, b"lib/y.py": REAL}
    )
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert sorted(info.coverage_gaps) == [
        ("App/X.py", COLLISION),
        ("Lib", COLLISION),
        ("app/x.py", COLLISION),
        ("lib/y.py", COLLISION),
    ]
    assert info.files == ["keep.txt"]
    assert _all_files(tmp_path / "snap") == {"keep.txt": b"k\n"}
    assert info.total_bytes == 2


# --- 検査 run（決定的な検査器。Docker なし） -------------------------------------------


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _final(c: Ctx, run_id: uuid.UUID) -> dict[str, object]:
    with c.db() as db:
        rows = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run_id)
            )
        ).all()
        return dict(json.loads(rows[-1].metadata_redacted))


def test_collision_makes_scan_run_partial_and_is_reported(ctx: Ctx) -> None:
    sha = commit_raw_paths(ctx.repo, {b"app/x.py": REAL, b"app/x.py ": DECOY})
    scanner = ContentScanner()
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [scanner])

    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "snapshot_incomplete")
    assert sorted(scanner.texts) == sorted(FILES)  # 衝突した名前はどちらも検査器に渡さない
    assert _final(ctx, run_id)["coverage_gaps"] == ["path_collision:2"]
    report = ctx.h.client.get(f"/api/v1/runs/{run_id}/report").json()
    assert report["run_status"] == "partial"
    (line,) = [n for n in report["not_scanned"] if "対象のコミット" in n]
    assert "同じ場所" in line and "2 件" in line


def test_non_canonical_name_makes_scan_run_partial(ctx: Ctx) -> None:
    sha = commit_raw_paths(ctx.repo, {b"app\\z.py": REAL})
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [ContentScanner()])
    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "snapshot_incomplete")
    assert _final(ctx, run_id)["coverage_gaps"] == ["non_canonical_path:1"]
    report = ctx.h.client.get(f"/api/v1/runs/{run_id}/report").json()
    (line,) = [n for n in report["not_scanned"] if "対象のコミット" in n]
    assert "名前" in line and "1 件" in line


def test_control_repo_still_completes(ctx: Ctx) -> None:
    """対照: 衝突も正規化で変わる名前も無ければ completed のまま（AL-094 の対照と同じ）。"""

    sha = commit_raw_paths(ctx.repo, {b"app/x.py": REAL, b"app/my file.py": b"y = 1\n"})
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [ContentScanner()])
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)
    assert "coverage_gaps" not in _final(ctx, run_id)
