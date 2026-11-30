"""承認済みコミットの不変スナップショット書き出し（AL-038 / ADR-013）。

対象リポジトリのコミット（base_sha）を作業ディレクトリへ書き出す。
- gitsafe の ls-tree / cat-file のみを使う（checkout・archive・フィルター・フックを起動しない）。
- 通常ファイル（100644/100755）だけを書き出す。シンボリックリンク（120000）と
  submodule（160000）は書き出さずに記録する。
- パスは正規化し、書き出し先の外に出るもの・.git 配下は拒否する。
- 1 ファイル・合計サイズの上限を超えたものは書き出さずに記録する。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from aegis_core.scanning import normalize_path

from .gitsafe import GitError, resolve_commit, run_git

MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_FILES = 20000

# 検査器の挙動を対象側から変えられるファイル。書き出さずに記録する（赤チーム検証で判明:
# .semgrepignore や .gitleaks.toml を置くだけで指摘 0 件の「成功」にできた）。
SCANNER_CONTROL_FILES = frozenset(
    {
        ".semgrepignore",
        ".semgrep.yml",
        ".semgrep.yaml",
        ".gitleaks.toml",
        ".gitleaksignore",
        ".trivyignore",
        ".trivyignore.yaml",
        "trivy.yaml",
    }
)


class SnapshotError(RuntimeError):
    pass


# 設計上意図して書き出さないもの（検査範囲の欠けではない）。それ以外の除外は「未検査」。
BY_DESIGN_SKIPS = frozenset({"symlink", "scanner_control_file"})


@dataclass
class SnapshotInfo:
    commit_sha: str
    root: Path
    files: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (path, reason)
    total_bytes: int = 0

    @property
    def coverage_gaps(self) -> list[tuple[str, str]]:
        """検査対象から漏れたファイル（上限超過・不正パス・submodule 等）。空なら欠けなし。

        保留データのベンチマークで、上限超過のファイルを黙って除外したまま検査が成功扱いに
        なっていたことが判明した（11,403 件中 771 件だけ検査して指摘 0 件の success）。
        """

        return [(p, r) for p, r in self.skipped if r not in BY_DESIGN_SKIPS]


def _parse_ls_tree(raw: bytes) -> list[tuple[str, str, str, str]]:
    """`ls-tree -r -z --full-tree` の出力を (mode, type, oid, path) に分解する。"""

    entries: list[tuple[str, str, str, str]] = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        parts = meta.decode("ascii", "replace").split(" ")
        if len(parts) != 3 or not path:
            raise SnapshotError("unexpected ls-tree output")
        mode, typ, oid = parts
        entries.append((mode, typ, oid, path.decode("utf-8", "surrogateescape")))
    return entries


def _read_blobs(repo: Path, oids: list[str]) -> dict[str, bytes]:
    """`cat-file --batch` で複数の blob を一度に読む（フィルターは適用されない）。"""

    if not oids:
        return {}
    out = run_git(repo, "cat-file", "--batch", stdin=("\n".join(oids) + "\n").encode())
    blobs: dict[str, bytes] = {}
    pos = 0
    for oid in oids:
        nl = out.index(b"\n", pos)
        header = out[pos:nl].decode("ascii", "replace").split(" ")
        if len(header) != 3 or header[1] != "blob":
            raise SnapshotError(f"unexpected cat-file header for {oid}")
        size = int(header[2])
        start = nl + 1
        blobs[header[0]] = out[start : start + size]
        pos = start + size + 1  # 内容の後の改行
    return blobs


def _mkdirs_readable(root: Path, directory: Path) -> None:
    """root 配下に directory までを作り、各階層を 0755 にする（umask に依らない）。"""

    rel = directory.relative_to(root.resolve()) if directory.is_absolute() else directory
    current = root.resolve()
    for part in rel.parts:
        current = current / part
        if not current.exists():
            current.mkdir()
        os.chmod(current, 0o755)  # noqa: S103 - 検査コンテナ（別ユーザー）が読むため


def _safe_target(dest: Path, rel: str) -> Path:
    norm = normalize_path(rel)  # 絶対パス・親参照は ValueError
    parts = norm.split("/")
    if ".git" in parts:
        raise ValueError(".git path")
    target = (dest / norm).resolve()
    if os.path.commonpath([str(target), str(dest.resolve())]) != str(dest.resolve()):
        raise ValueError("escapes snapshot root")
    return target


def export_snapshot(repo: Path, rev: str, dest: Path) -> SnapshotInfo:
    """repo の rev（40 桁 SHA）を dest に書き出す。dest は空の新規ディレクトリであること。"""

    sha = resolve_commit(repo, rev)
    if dest.exists() and any(dest.iterdir()):
        raise SnapshotError("destination must be empty")
    dest.mkdir(parents=True, exist_ok=True)
    # 検査コンテナは別ユーザー（65534）で読むため、プロセスの umask（serve/worker は 077）に
    # 依らず読み取り可能にする。親の作業ディレクトリは 0700 のままなので、ホスト上の他の
    # 利用者からは見えない（コンテナへはバインドマウントで直接渡す）。
    os.chmod(dest, 0o755)  # noqa: S103 - 同上（親の作業ディレクトリは 0700）
    try:
        entries = _parse_ls_tree(run_git(repo, "ls-tree", "-r", "-z", "--full-tree", sha))
    except GitError as e:
        raise SnapshotError("cannot list tree") from e
    if len(entries) > MAX_FILES:
        raise SnapshotError(f"too many files ({len(entries)} > {MAX_FILES})")

    info = SnapshotInfo(commit_sha=sha, root=dest)
    regular: list[tuple[str, str, str]] = []
    for mode, typ, oid, path in entries:
        if mode == "120000":
            info.skipped.append((path, "symlink"))
        elif mode == "160000" or typ == "commit":
            info.skipped.append((path, "submodule"))
        elif path.rsplit("/", 1)[-1].lower() in SCANNER_CONTROL_FILES:
            info.skipped.append((path, "scanner_control_file"))
        elif typ == "blob" and mode in ("100644", "100755"):
            regular.append((mode, oid, path))
        else:
            info.skipped.append((path, f"unsupported mode {mode}"))

    blobs = _read_blobs(repo, sorted({oid for _, oid, _ in regular}))
    for mode, oid, path in regular:
        data = blobs[oid]
        if len(data) > MAX_FILE_BYTES:
            info.skipped.append((path, "file too large"))
            continue
        if info.total_bytes + len(data) > MAX_TOTAL_BYTES:
            info.skipped.append((path, "snapshot size limit"))
            continue
        try:
            target = _safe_target(dest, path)
        except ValueError:
            info.skipped.append((path, "unsafe path"))
            continue
        _mkdirs_readable(dest, target.parent)
        target.write_bytes(data)
        os.chmod(target, 0o755 if mode == "100755" else 0o644)
        info.files.append(normalize_path(path))
        info.total_bytes += len(data)
    return info
