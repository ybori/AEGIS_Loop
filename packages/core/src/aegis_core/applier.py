"""厳密な unified diff 適用器（AL-038 / ADR-013）。

`git apply` を使わず、スナップショットのコピーに差分を当てる。方針:
- 適用前に validate_patch（禁止パス・ヘッダー整合・リネーム/追加削除・サイズ）を必ず通す。
- 差分の解析は検証と同じ `patching.parse_patch`（AL-079）。パスは検証した値のまま使い、
  ハンクは @@ の行数どおりに読む。適用時も古い側・新しい側の行数を照合する。
- 文脈行・削除行がファイルと完全一致しなければ失敗（あいまい一致・オフセット探索をしない）。
- 既存の通常ファイルのみ変更。シンボリックリンク（途中の要素を含む）・ルート外は拒否。
- 全ファイルの検証が終わってから書き込む（途中失敗で半端な状態を残さない）。
- 対象ファイルは改行を変換せずに読み書きし、ハンクの外のバイト列（CRLF を含む）を変えない。
  単独の CR を含むファイルは当てずに拒否する（AL-084 / AL-082 F1）。
- 符号化の宣言（PEP 263）が utf-8 以外の Python のファイルには当てない。差分の前後で 1・2 行目の
  宣言の状態が変わるなら当てない（AL-098 / AL-094 F1。検証器は差分から見える行だけで判定するので、
  ファイル全体でやり直す）。
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .patching import Hunk, canonical_patch_path, parse_patch, validate_patch
from .source_encoding import (
    DECLARATION_LINES,
    NON_UTF8_ENCODING,
    DeclarationState,
    declaration_state,
    declares_utf8,
    is_python_source,
)


class ApplyError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


# 対象ファイルの単独の CR（`\r\n` でない `\r`）。Python（と構文木の行番号を使う Bandit）は改行、
# Semgrep 等は行の中の文字として数えるため、行の対応（LineMap）を全ての検査器と
# 一致させられない（AL-084）
_LONE_CR = re.compile("\r(?!\n)")


def split_file_lines(text: str) -> list[tuple[str, str]]:
    """対象ファイルを (行の内容, 改行) に分ける（AL-084）。

    改行は `\n`・`\r\n` で、最後の行だけは改行が空のこともある。

    差分の行（patching の `_Lines`）と同じ定義で、単独の `\r` が無いファイルでは Python の
    字句解析の行・`\n` の数と一致する。`\x0c`・U+2028 等は行の中の文字のまま（Python は改行と
    しない。差分の行には書けないので、そうした行はハンクに含められず、元のバイト列のまま残る）。
    """

    if _LONE_CR.search(text):
        raise ValueError("lone CR")
    parts = text.split("\n")
    out: list[tuple[str, str]] = []
    for part in parts[:-1]:
        out.append((part[:-1], "\r\n") if part.endswith("\r") else (part, "\n"))
    if parts[-1]:
        out.append((parts[-1], ""))
    return out


def _declarations(lines: list[tuple[str, str]]) -> DeclarationState:
    head: list[str | None] = [c for c, _ in lines[:DECLARATION_LINES]]
    head += [None] * (DECLARATION_LINES - len(head))
    return declaration_state(head[0], head[1])


def _apply_file(text: str, hunks: list[Hunk], path: str) -> str:
    """ハンクを当てる。ハンクの外の行と文脈行は、元の内容と改行（CRLF を含む）をそのまま残す。"""

    try:
        lines = split_file_lines(text)
    except ValueError as e:
        raise ApplyError(
            "lone_cr_in_file", f"{path}: file contains a CR that is not part of CRLF"
        ) from e
    # 足した行の改行: ファイルの改行がすべて CRLF なら CRLF、それ以外（LF・混在・改行なし）は LF
    eol = "\r\n" if {t for _, t in lines if t} == {"\r\n"} else "\n"
    # 最後の行に改行があるか。空のファイルには「改行の無い最後の行」が無い（AL-082 I3）
    ends_nl = not lines or lines[-1][1] != ""
    out: list[tuple[str, str]] = []
    cursor = 0  # lines の消費位置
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
                if pos >= len(lines) or lines[pos][0] != body:
                    raise ApplyError(
                        "context_mismatch", f"{path}: line {pos + 1} does not match the patch"
                    )
                if tag == " ":
                    out.append(lines[pos])  # 文脈行は元の改行のまま
                    produced += 1
                pos += 1
            elif tag == "+":
                out.append((body, eol))
                produced += 1
            else:
                raise ApplyError("malformed_hunk", f"{path}: unexpected line in hunk")
        # 古い側・新しい側の両方の行数を @@ の値と照合する（AL-079 / AL-076 M2）
        if pos - start != hk.old_len or produced != hk.new_len:
            raise ApplyError("hunk_length_mismatch", f"{path}: hunk length mismatch")
        if (hk.old_no_newline or hk.new_no_newline) and pos != len(lines):
            raise ApplyError("no_newline_mismatch", f"{path}: 'No newline' marker before the end")
        if hk.old_no_newline and ends_nl:
            raise ApplyError("no_newline_mismatch", f"{path}: file ends with a newline")
        if pos == len(lines) and not hk.old_no_newline and not ends_nl:
            raise ApplyError("no_newline_mismatch", f"{path}: file does not end with a newline")
        if hk.new_no_newline:
            # 印の後に新しい側の行は続かない（解析器が拒否する）ので、最後に出した行が末尾の行
            out[-1] = (out[-1][0], "")
        cursor = pos
    out.extend(lines[cursor:])
    # AL-098: 1・2 行目の宣言の状態（宣言の形の行・効いている宣言・BOM）を変える差分は当てない
    if _declarations(lines) != _declarations(out):
        raise ApplyError(
            "encoding_declaration", f"{path}: patch changes the encoding declaration (PEP 263)"
        )
    return "".join(c + t for c, t in out)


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
        data = resolved.read_bytes()
        if is_python_source(rel, data) and not declares_utf8(data):
            # AL-098: Python は宣言に従って復号するが、行の対応は UTF-8 の行で数える（食い違う）
            raise ApplyError(
                NON_UTF8_ENCODING, f"{rel}: declares a source encoding other than UTF-8"
            )
        try:
            # 改行を変換しない（AL-084 / AL-082 F1: read_text は `\r\n`・`\r` を `\n` にしていた）
            text = data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise ApplyError("binary_file", f"{rel}: not a UTF-8 text file") from e
        staged[resolved] = _apply_file(text, list(fp.hunks), rel)
    for path, content in staged.items():
        path.write_bytes(content.encode("utf-8"))
    return sorted(fp.path for fp in parsed)


class LineMap:
    """差分適用後の行番号 → 適用前の行番号（追加行は None）。

    行は差分の解析器（`parse_patch`）と適用器（`split_file_lines`）と同じ定義（AL-084）。
    ハンクの行に改行と見なされうる文字は無く、適用器は単独の CR を含むファイルを拒否するので、
    当てたファイルでは Python の行番号（`\n`・`\r\n`・`\r` で区切る）と一致する。
    適用器は utf-8 以外の宣言（PEP 263）を持つ Python のファイルに当てず、宣言を変える差分も
    当てないので、Python が宣言に従って復号しても行は変わらない（AL-098）。
    """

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
