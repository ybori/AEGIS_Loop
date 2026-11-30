"""厳密な unified diff 適用器（AL-038 / ADR-013）。

`git apply` を使わず、スナップショットのコピーに差分を当てる。方針:
- 適用前に validate_patch（禁止パス・ヘッダー整合・リネーム/追加削除・サイズ）を必ず通す。
- 文脈行・削除行がファイルと完全一致しなければ失敗（あいまい一致・オフセット探索をしない）。
- 既存の通常ファイルのみ変更。シンボリックリンク・ルート外は拒否。
- 全ファイルの検証が終わってから書き込む（途中失敗で半端な状態を残さない）。
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .patching import validate_patch
from .scanning import normalize_path

_DIFF_GIT = re.compile(r"^diff --git a/(.+?) b/(.+)$")
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_NO_NL = "\\ No newline at end of file"


class ApplyError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class _Hunk:
    old_start: int
    old_len: int
    new_start: int
    lines: tuple[str, ...]  # 先頭記号付き（' ', '-', '+'）
    old_no_newline: bool
    new_no_newline: bool


def _parse(diff_text: str) -> dict[str, list[_Hunk]]:
    files: dict[str, list[_Hunk]] = {}
    current: str | None = None
    hunk_lines: list[str] = []
    header: tuple[int, int, int] | None = None
    old_nonl = new_nonl = False

    def flush() -> None:
        nonlocal hunk_lines, header, old_nonl, new_nonl
        if current is not None and header is not None:
            files[current].append(
                _Hunk(header[0], header[1], header[2], tuple(hunk_lines), old_nonl, new_nonl)
            )
        hunk_lines, header, old_nonl, new_nonl = [], None, False, False

    for raw in diff_text.replace("\r\n", "\n").split("\n"):
        m = _DIFF_GIT.match(raw)
        if m:
            flush()
            current = normalize_path(m.group(2))
            files.setdefault(current, [])
            continue
        h = _HUNK.match(raw)
        if h:
            flush()
            header = (
                int(h.group(1)),
                int(h.group(2)) if h.group(2) is not None else 1,
                int(h.group(3)),
            )
            continue
        if header is None:
            continue  # ---/+++ やメタ行
        if raw == _NO_NL:
            if hunk_lines and hunk_lines[-1].startswith("+"):
                new_nonl = True
            elif hunk_lines:
                old_nonl = True
                if hunk_lines[-1].startswith(" "):
                    new_nonl = True
            continue
        if raw[:1] in (" ", "-", "+"):
            hunk_lines.append(raw)
        elif raw == "":
            continue  # 末尾の空行
        else:
            raise ApplyError("malformed_hunk", f"unexpected line in hunk: {raw[:40]!r}")
    flush()
    return files


def _apply_file(text: str, hunks: list[_Hunk], path: str) -> str:
    ends_nl = text.endswith("\n")
    lines = text.split("\n")
    if ends_nl:
        lines = lines[:-1]
    out: list[str] = []
    cursor = 0  # lines の消費位置
    final_nonl = not ends_nl
    for hk in hunks:
        start = hk.old_start - 1 if hk.old_len > 0 else hk.old_start
        if start < cursor or start > len(lines):
            raise ApplyError("hunk_out_of_range", f"{path}: hunk at line {hk.old_start}")
        out.extend(lines[cursor:start])
        pos = start
        for ln in hk.lines:
            tag, body = ln[0], ln[1:]
            if tag in (" ", "-"):
                if pos >= len(lines) or lines[pos] != body:
                    raise ApplyError(
                        "context_mismatch", f"{path}: line {pos + 1} does not match the patch"
                    )
                pos += 1
                if tag == " ":
                    out.append(body)
            else:
                out.append(body)
        if pos - start != hk.old_len:
            raise ApplyError("hunk_length_mismatch", f"{path}: hunk length mismatch")
        cursor = pos
        if pos == len(lines):
            final_nonl = hk.new_no_newline
    out.extend(lines[cursor:])
    result = "\n".join(out)
    if out and not final_nonl:
        result += "\n"
    return result


def apply_patch(root: Path, diff_text: str) -> list[str]:
    """root（スナップショットのコピー）に差分を当て、変更したファイルの相対パスを返す。"""

    validate_patch(diff_text)  # 禁止パス等。PatchRejected はそのまま上位へ
    parsed = _parse(diff_text)
    root_real = root.resolve()
    staged: dict[Path, str] = {}
    for rel, hunks in parsed.items():
        if not hunks:
            raise ApplyError("no_hunks", f"{rel}: no hunks")
        target = root / rel
        if target.is_symlink():
            raise ApplyError("symlink_target", f"{rel}: refusing to modify a symlink")
        resolved = target.resolve()
        if os.path.commonpath([str(resolved), str(root_real)]) != str(root_real):
            raise ApplyError("outside_root", f"{rel}: outside snapshot root")
        if not resolved.is_file():
            raise ApplyError("missing_file", f"{rel}: file does not exist in snapshot")
        try:
            text = resolved.read_text(encoding="utf-8")
        except UnicodeDecodeError as e:
            raise ApplyError("binary_file", f"{rel}: not a UTF-8 text file") from e
        staged[resolved] = _apply_file(text, hunks, rel)
    for path, content in staged.items():
        path.write_text(content, encoding="utf-8")
    return sorted(parsed)


class LineMap:
    """差分適用後の行番号 → 適用前の行番号（追加行は None）。"""

    def __init__(self, hunks: list[_Hunk]) -> None:
        self._hunks = sorted(hunks, key=lambda h: h.new_start)

    def to_old(self, new_line: int) -> int | None:
        delta = 0  # (old - new) の累積
        for hk in self._hunks:
            first_new = hk.new_start if any(ln[0] != "-" for ln in hk.lines) else hk.new_start + 1
            if new_line < first_new:
                break
            old_pos = hk.old_start if hk.old_len > 0 else hk.old_start + 1
            new_pos = first_new
            for ln in hk.lines:
                tag = ln[0]
                if tag == " ":
                    if new_pos == new_line:
                        return old_pos
                    old_pos += 1
                    new_pos += 1
                elif tag == "-":
                    old_pos += 1
                else:
                    if new_pos == new_line:
                        return None
                    new_pos += 1
            delta = old_pos - new_pos
            if new_line < new_pos:
                return None  # ハンク内（到達しない想定）
        return new_line + delta


def line_maps(diff_text: str) -> dict[str, LineMap]:
    """差分の各ファイルについて、適用後→適用前の行対応を返す（指紋の比較用）。"""

    return {path: LineMap(hunks) for path, hunks in _parse(diff_text).items()}
