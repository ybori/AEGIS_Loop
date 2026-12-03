"""承認済みコミットの不変スナップショット書き出し（AL-038 / ADR-013）。

対象リポジトリのコミット（base_sha）を作業ディレクトリへ書き出す。
- gitsafe の ls-tree / cat-file のみを使う（checkout・archive・フィルター・フックを起動しない）。
- 通常ファイル（100644/100755）だけを書き出す。シンボリックリンク（120000）と
  submodule（160000）は書き出さずに記録する。
- パスは正規化し、書き出し先の外に出るもの・.git 配下は拒否する。
- 1 ファイル・合計サイズの上限を超えたものは書き出さずに記録する。
- 名前を UTF-8 として復号できないもの（AL-081）は書き出さずに記録する（検査範囲の欠け）。
- 符号化の宣言（PEP 263）が utf-8 以外の Python のソース（AL-098）は、書き出したうえで検査範囲の
  欠けとして記録する（record_source_encoding_gaps）。
- 正規化で値が変わる名前（前後の空白・``\\`` 等）は書き出さずに記録する。正規化の後に同じ場所
  （または一方が他方の親ディレクトリ）になる名前は、どれも書き出さずに記録する。書き出しでも
  既存のファイルを上書きせず、ファイルシステムが同じ場所にした名前（大文字小文字を区別しない等）は
  先に書いた方も消して記録する（AL-094 F2 / AL-099。検査範囲の欠け）。
"""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass, field
from pathlib import Path

from aegis_core.scanning import normalize_path
from aegis_core.source_encoding import NON_UTF8_ENCODING, non_utf8_python_source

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


# 制御ファイルの名前のため書き出さなかったファイルの理由。
# AL-121（G6-F1・G7-F7）: どの階層でも・正規化の後の名前でも書き出さない（多重防御は緩めない）。
# 書き出さないこと自体は設計上の除外だが、中身はどの検査器にも渡らない。秘密情報の検査器
# （Gitleaks）は ScanRequest.withheld_control_files（= SnapshotInfo.withheld_control_files）を
# 自分の検査範囲の欠け（withheld_control_file）に数え、run を completed にしない。
SCANNER_CONTROL_FILE = "scanner_control_file"

# 設計上意図して書き出さないもの（スナップショットの欠けではない）。それ以外の除外は「未検査」。
BY_DESIGN_SKIPS = frozenset({"symlink", SCANNER_CONTROL_FILE})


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

    def coverage_gap_counts(self) -> dict[str, int]:
        """欠けの理由ごとの件数（監査に残す用。パスは対象側の文字列なので含めない）。"""

        counts: dict[str, int] = {}
        for _, reason in self.coverage_gaps:
            counts[reason] = counts.get(reason, 0) + 1
        return dict(sorted(counts.items()))

    @property
    def withheld_control_files(self) -> tuple[str, ...]:
        """制御ファイルの名前のため書き出さなかったファイル（AL-121。中身は検査されていない）。"""

        return tuple(p for p, r in self.skipped if r == SCANNER_CONTROL_FILE)


# 名前を UTF-8 として復号できないファイルの理由（AL-081）。設計上の除外ではない＝検査範囲の欠け
UNREPRESENTABLE_FILENAME = "unrepresentable_filename"
# AL-099（AL-094 F2）: 正規化（normalize_path）で値が変わる名前。書き出すと別の名前のファイルとして
# 検査され、Git の木の名前（Python が読み込む名前）と一致しない
NON_CANONICAL_PATH = "non_canonical_path"
# AL-099: 書き出し先が別の項目と同じ場所になる名前（正規化の後の重複・ファイルとディレクトリの重複・
# ファイルシステムによる同一視）。どれが本物かを推測せず、どれも書き出さない
PATH_COLLISION = "path_collision"


@dataclass(frozen=True)
class _TreeEntry:
    mode: str
    typ: str
    oid: str
    path: str  # 表示・記録用。復号できないバイトは \xNN で表す（孤立サロゲートを含まない）
    decodable: bool  # 元のバイト列が UTF-8 として正しいか


def _parse_ls_tree(raw: bytes) -> list[_TreeEntry]:
    """`ls-tree -r -z --full-tree` の出力を分解する。名前はバイト列のまま UTF-8 か判定する。

    -z の出力は名前を引用符で囲まず、バイト列のまま返す（core.quotePath に依らない）。
    """

    entries: list[_TreeEntry] = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        parts = meta.decode("ascii", "replace").split(" ")
        if len(parts) != 3 or not path:
            raise SnapshotError("unexpected ls-tree output")
        mode, typ, oid = parts
        try:
            entries.append(_TreeEntry(mode, typ, oid, path.decode("utf-8"), True))
        except UnicodeDecodeError:
            # 書き出しても Semgrep 等は名前を扱えず黙って飛ばす（エラー 0 の success になる）。
            # 指摘のパス・指紋・DB・レポートにも表せないので、書き出さずに欠けとして記録する
            shown = path.decode("utf-8", "backslashreplace")
            entries.append(_TreeEntry(mode, typ, oid, shown, False))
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


def _is_control_file(path: str) -> bool:
    """検査器の制御ファイルか。正規化の前と後の両方の名前（最後の要素）で判定する（AL-099）。"""

    names = {path.rsplit("/", 1)[-1]}
    with contextlib.suppress(ValueError):  # 正規化できない名前は後で "unsafe path" になる
        names.add(normalize_path(path).rsplit("/", 1)[-1])
    return any(n.lower() in SCANNER_CONTROL_FILES for n in names)


def _plan_paths(
    regular: list[tuple[str, str, str]],
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]]]:
    """書き出す候補 (mode, oid, path) を、書き出すものと欠け (path, 理由) に分ける（AL-099）。

    - 正規化の後に同じパスになる項目が 2 つ以上 → どれも PATH_COLLISION（正規化で値が変わらない
      本物も含めて。どれが本物かを推測しない）。
    - 書き出す 2 つの項目の一方が他方の親ディレクトリになる（壊れた木の blob と tree の同名）→
      どちらも PATH_COLLISION。
    - それ以外で正規化で値が変わる名前 → NON_CANONICAL_PATH。
    - 正規化できない（絶対パス・親参照）→ 従来どおり "unsafe path"。
    """

    gaps: list[tuple[str, str]] = []
    keyed: list[tuple[str, str, str, str]] = []
    by_norm: dict[str, list[int]] = {}
    for mode, oid, path in regular:
        try:
            norm = normalize_path(path)
        except ValueError:
            gaps.append((path, "unsafe path"))
            continue
        by_norm.setdefault(norm, []).append(len(keyed))
        keyed.append((mode, oid, path, norm))

    collided: set[int] = set()
    for indexes in by_norm.values():
        if len(indexes) > 1:
            collided.update(indexes)
    canonical = {norm for _, _, path, norm in keyed if path == norm}
    for norm in canonical:
        parts = norm.split("/")
        for k in range(1, len(parts)):
            parent = "/".join(parts[:k])
            if parent in canonical:
                collided.update(by_norm[norm])
                collided.update(by_norm[parent])

    writes: list[tuple[str, str, str]] = []
    for i, (mode, oid, path, norm) in enumerate(keyed):
        if i in collided:
            gaps.append((path, PATH_COLLISION))
        elif path != norm:
            gaps.append((path, NON_CANONICAL_PATH))
        else:
            writes.append((mode, oid, path))
    return writes, gaps


@dataclass(frozen=True)
class _Written:
    path: str
    target: Path
    size: int
    key: tuple[int, int]  # (st_dev, st_ino)


def _occupant(
    dest: Path, target: Path, written: dict[tuple[int, int], _Written]
) -> _Written | None:
    """target（またはその親）に既にあって書き出しを妨げた、先に書いたファイルの記録。"""

    root = dest.resolve()
    for p in (target, *target.parents):
        if p == root or root not in p.parents:
            break
        try:
            st = p.lstat()
        except OSError:
            continue
        found = written.get((st.st_dev, st.st_ino))
        if found is not None:
            return found
    return None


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
    for ent in entries:
        mode, typ, oid, path = ent.mode, ent.typ, ent.oid, ent.path
        if mode == "120000":
            info.skipped.append((path, "symlink"))
        elif mode == "160000" or typ == "commit":
            info.skipped.append((path, "submodule"))
        elif _is_control_file(path):
            info.skipped.append((path, SCANNER_CONTROL_FILE))
        elif not ent.decodable:
            info.skipped.append((path, UNREPRESENTABLE_FILENAME))
        elif typ == "blob" and mode in ("100644", "100755"):
            regular.append((mode, oid, path))
        else:
            info.skipped.append((path, f"unsupported mode {mode}"))

    regular, path_gaps = _plan_paths(regular)
    info.skipped.extend(path_gaps)
    blobs = _read_blobs(repo, sorted({oid for _, oid, _ in regular}))
    written: dict[tuple[int, int], _Written] = {}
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
        try:
            _mkdirs_readable(dest, target.parent)
            # 既存のファイルを上書きしない・リンクを辿らない（AL-099）
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except (FileExistsError, NotADirectoryError):
            # 書き出し先のファイルシステムが、別の名前を同じ場所にした
            # （大文字小文字を区別しない等）。
            # 先に書いた方も消し、どちらも欠けにする（どれが本物かを推測しない）
            prior = _occupant(dest, target, written)
            if prior is not None:
                prior.target.unlink()
                del written[prior.key]
                info.files.remove(prior.path)
                info.total_bytes -= prior.size
                info.skipped.append((prior.path, PATH_COLLISION))
            info.skipped.append((path, PATH_COLLISION))
            continue
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            st = os.fstat(f.fileno())
        os.chmod(target, 0o755 if mode == "100755" else 0o644)
        key = (st.st_dev, st.st_ino)
        written[key] = _Written(path, target, len(data), key)
        info.files.append(path)  # _plan_paths を通った名前は正規化しても変わらない
        info.total_bytes += len(data)
    record_source_encoding_gaps(info)
    return info


def record_source_encoding_gaps(info: SnapshotInfo) -> None:
    """utf-8 以外の宣言を持つ Python のソースを、検査範囲の欠けとして記録する（AL-098）。

    Python は宣言（`raw_unicode_escape`・`utf_7` 等）に従って復号するが、検査器（Semgrep 等）と
    行の対応は UTF-8 として読むので、検査したコードと実行されるコードが食い違いうる（AL-094 F1）。
    ファイルは書き出したまま（テストの実行・他の検査器のため）にし、欠け（設計上の除外ではない）
    に数えて run を completed にしない。判定は先頭の行のバイト列だけを読む（実行・全体の復号を
    しない）。書き出し先を歩くので、書き出しのパスの扱いに依らない。
    """

    root = info.root
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if non_utf8_python_source(p, rel):
                info.skipped.append((rel, NON_UTF8_ENCODING))
