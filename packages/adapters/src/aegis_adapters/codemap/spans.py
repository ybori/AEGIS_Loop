"""スライスのスパン本文を書き出し済みスナップショットから読む（ホスト側、AL-048 / ADR-021 §K）。

コードの地図（JSON）は本文を持たない。AI の入力を作るとき（§L）だけ、ここで本文を読む。
- パスは ``model.valid_path`` で検証し、スナップショットの外へ出ない。各階層をシンボリックリンクを
  たどらずに開く（``O_NOFOLLOW``）。通常ファイルだけ、大きさに上限。
- **秘密情報の除去は呼び出し側の関数を必ず通す**（``redact`` は省略できない引数）。除去の方式は
  §L（AI への送信、ADR-015 / AL-010 の除去）で決める。
- ``content_digest`` は除去前の本文の sha256（記憶の引き継ぎ判定用。本文そのものは保存しない）。
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .analyzer import MAX_FILE_BYTES, split_lines
from .model import valid_path
from .slicer import Slice, Span

MAX_SPAN_CHARS = 200_000


class SpanReadError(ValueError):
    """スパンの本文を安全に読めない。"""


def _read_no_follow(root: Path, rel: str) -> bytes:
    rel = valid_path(rel)
    parts = rel.split("/")
    flags_dir = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            try:
                nfd = os.open(part, flags_dir, dir_fd=fd)
            except OSError as exc:
                raise SpanReadError("cannot open directory") from exc
            os.close(fd)
            fd = nfd
        try:
            ffd = os.open(parts[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=fd)
        except OSError as exc:
            raise SpanReadError("cannot open file") from exc
        try:
            st = os.fstat(ffd)
            if not stat.S_ISREG(st.st_mode):
                raise SpanReadError("not a regular file")
            if st.st_size > MAX_FILE_BYTES:
                raise SpanReadError("file too large")
            chunks = []
            remaining = MAX_FILE_BYTES + 1
            while remaining > 0:
                b = os.read(ffd, min(remaining, 1 << 20))
                if not b:
                    break
                chunks.append(b)
                remaining -= len(b)
            data = b"".join(chunks)
            if len(data) > MAX_FILE_BYTES:
                raise SpanReadError("file too large")
            return data
        finally:
            os.close(ffd)
    finally:
        os.close(fd)


def _span_lines(root: Path, span: Span, cache: dict[str, list[str]]) -> list[str]:
    if span.path not in cache:
        cache[span.path] = split_lines(_read_no_follow(root, span.path).decode("utf-8", "replace"))
    lines = cache[span.path]
    if not 1 <= span.start <= span.end <= len(lines):
        raise SpanReadError("span outside the file")
    text = lines[span.start - 1 : span.end]
    if sum(len(x) for x in text) > MAX_SPAN_CHARS:
        raise SpanReadError("span too large")
    return text


@dataclass(frozen=True)
class SpanText:
    span: Span
    text: str  # 除去済みの本文


def read_slice_text(root: Path, sl: Slice, *, redact: Callable[[str], str]) -> list[SpanText]:
    """スライスの各スパンの本文を読み、``redact`` を通して返す（スパンの順）。"""

    cache: dict[str, list[str]] = {}
    out = []
    for span in sl.spans:
        raw = "".join(_span_lines(root, span, cache))
        out.append(SpanText(span, redact(raw)))
    return out


def content_digest(root: Path, spans: Sequence[Span]) -> str:
    """スパンの本文（除去前）の sha256。行番号に依らない（本文だけを連結する）。"""

    cache: dict[str, list[str]] = {}
    h = hashlib.sha256()
    for span in spans:
        h.update(span.path.encode())
        h.update(b"\0")
        h.update(span.qual.encode())
        h.update(b"\0")
        h.update("".join(_span_lines(root, span, cache)).encode("utf-8", "surrogatepass"))
        h.update(b"\0")
    return h.hexdigest()
