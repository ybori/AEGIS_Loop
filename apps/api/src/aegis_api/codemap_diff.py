"""2 つのコミットの間で変わった .py の行（AL-048 / ADR-021 §K、再レビュー対象の絞り込み）。

``git diff`` は使わない（リポジトリの属性による差分ドライバー・textconv を起動し得るため）。
gitsafe の ``ls-tree`` で両方のコミットのファイル一覧と blob を比べ、変わったファイルだけ
``cat-file --batch`` で読み、行の差分は ``difflib``
（``codemap.coverage.changed_line_ranges``）で取る。
戻り値は新しい側の行番号の範囲で、``coverage.slices_touching`` にそのまま渡せる。
"""

from __future__ import annotations

from pathlib import Path

from aegis_adapters.codemap.coverage import changed_line_ranges
from aegis_adapters.codemap.model import InvalidCodeMap, valid_path

from .gitsafe import resolve_commit, run_git
from .snapshot import MAX_FILE_BYTES, SnapshotError, _parse_ls_tree, _read_blobs

MAX_CHANGED_FILES = 5_000


def _py_blobs(repo: Path, sha: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for ent in _parse_ls_tree(run_git(repo, "ls-tree", "-r", "-z", "--full-tree", sha)):
        if ent.typ != "blob" or ent.mode not in ("100644", "100755"):
            continue  # シンボリックリンク・submodule は地図にも入らない
        if not ent.decodable:
            # 名前が UTF-8 でないファイルはスナップショットに書き出さない（AL-081）ので地図にも
            # 入らない。run 側は検査範囲の欠け（partial）として記録済み
            continue
        try:
            out[valid_path(ent.path)] = ent.oid
        except InvalidCodeMap:
            continue  # 地図に入らないパス（解析器も出力しない）
    return out


def changed_python_lines(repo: Path, base: str, head: str) -> dict[str, list[tuple[int, int]]]:
    """base → head で変わった .py ファイルごとの、head 側の行範囲。削除されたファイルは含めない。"""

    base_sha = resolve_commit(repo, base)
    head_sha = resolve_commit(repo, head)
    old = _py_blobs(repo, base_sha)
    new = _py_blobs(repo, head_sha)
    changed = sorted(p for p, oid in new.items() if old.get(p) != oid)
    if len(changed) > MAX_CHANGED_FILES:
        raise SnapshotError("too many changed files")
    oids = sorted({new[p] for p in changed} | {old[p] for p in changed if p in old})
    blobs = _read_blobs(repo, oids)
    result: dict[str, list[tuple[int, int]]] = {}
    for p in changed:
        new_data = blobs[new[p]]
        old_data = blobs[old[p]] if p in old else None
        if len(new_data) > MAX_FILE_BYTES or (
            old_data is not None and len(old_data) > MAX_FILE_BYTES
        ):
            # 大きすぎて比較しないファイルは全体を変更扱い（再レビューから漏らさない）
            result[p] = [(1, max(new_data.count(b"\n") + 1, 1))]
            continue
        ranges = changed_line_ranges(
            None if old_data is None else old_data.decode("utf-8", "replace"),
            new_data.decode("utf-8", "replace"),
        )
        if ranges:
            result[p] = ranges
    return result
