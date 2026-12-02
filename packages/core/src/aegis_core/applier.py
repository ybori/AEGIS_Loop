"""厳密な unified diff 適用器（AL-038 / ADR-013）。

`git apply` を使わず、スナップショットのコピーに差分を当てる。方針:
- 適用前に validate_patch（禁止パス・ヘッダー整合・リネーム/追加削除・サイズ）を必ず通す。
- 差分の解析は検証と同じ `patching.parse_patch`（AL-079）。パスは検証した値のまま使い、
  ハンクは @@ の行数どおりに読む。適用時も古い側・新しい側の行数を照合する。
- 文脈行・削除行がファイルと完全一致しなければ失敗（あいまい一致・オフセット探索をしない）。
- 既存の通常ファイルのみ変更。シンボリックリンク（途中の要素を含む）・ルート外は拒否。
- 全ファイルの検証が終わってから書き込む（途中失敗で半端な状態を残さない）。
"""

from __future__ import annotations

import os
from pathlib import Path

from .patching import Hunk, canonical_patch_path, parse_patch, validate_patch


class ApplyError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _apply_file(text: str, hunks: list[Hunk], path: str) -> str:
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
        produced = 0
        for ln in hk.lines:
            tag, body = ln[:1], ln[1:]
            if tag in (" ", "-"):
                if pos >= len(lines) or lines[pos] != body:
                    raise ApplyError(
                        "context_mismatch", f"{path}: line {pos + 1} does not match the patch"
                    )
                pos += 1
            elif tag != "+":
                raise ApplyError("malformed_hunk", f"{path}: unexpected line in hunk")
            if tag in (" ", "+"):
                out.append(body)
                produced += 1
        # 古い側・新しい側の両方の行数を @@ の値と照合する（AL-079 / AL-076 M2）
        if pos - start != hk.old_len or produced != hk.new_len:
            raise ApplyError("hunk_length_mismatch", f"{path}: hunk length mismatch")
        if (hk.old_no_newline or hk.new_no_newline) and pos != len(lines):
            raise ApplyError("no_newline_mismatch", f"{path}: 'No newline' marker before the end")
        if hk.old_no_newline and ends_nl:
            raise ApplyError("no_newline_mismatch", f"{path}: file ends with a newline")
        if pos == len(lines) and not hk.old_no_newline and not ends_nl:
            raise ApplyError("no_newline_mismatch", f"{path}: file does not end with a newline")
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

    # 禁止パス等。PatchRejected はそのまま上位へ。解析は検証と同じ関数（AL-079）で、
    # 書き込み先は検証したパスそのもの（正規化し直さない）。
    summary = validate_patch(diff_text)
    parsed = parse_patch(diff_text)
    if tuple(fp.path for fp in parsed) != summary.files:
        raise ApplyError("parse_mismatch", "patch parsed differently from validation")
    root_real = root.resolve()
    staged: dict[Path, str] = {}
    for fp in parsed:
        rel = canonical_patch_path(fp.path)
        target = root / rel
        if target.is_symlink():
            raise ApplyError("symlink_target", f"{rel}: refusing to modify a symlink")
        resolved = target.resolve()
        if os.path.commonpath([str(resolved), str(root_real)]) != str(root_real):
            raise ApplyError("outside_root", f"{rel}: outside snapshot root")
        # 途中の要素がリンクなら、検証したパスと別のファイルに当たるため拒否する
        if resolved != root_real.joinpath(*rel.split("/")):
            raise ApplyError("symlink_target", f"{rel}: path goes through a symlink")
        if not resolved.is_file():
            raise ApplyError("missing_file", f"{rel}: file does not exist in snapshot")
        try:
            text = resolved.read_text(encoding="utf-8")
        except UnicodeDecodeError as e:
            raise ApplyError("binary_file", f"{rel}: not a UTF-8 text file") from e
        staged[resolved] = _apply_file(text, list(fp.hunks), rel)
    for path, content in staged.items():
        path.write_text(content, encoding="utf-8")
    return sorted(fp.path for fp in parsed)


class LineMap:
    """差分適用後の行番号 → 適用前の行番号（追加行は None）。"""

    def __init__(self, hunks: list[Hunk]) -> None:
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

    return {fp.path: LineMap(list(fp.hunks)) for fp in parse_patch(diff_text)}
