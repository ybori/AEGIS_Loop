"""試験用: Gitleaks 8.30.1 の標準エラーの記録（AL-121）。

アダプターは「scanned ~N bytes」の記録を検査した証拠として求める。固定イメージで実測した書式
（端末でなくても色のエスケープが付く）をそのまま写す（docs/evidence/AL-121-scanner-gaps.md）:

    \\x1b[90m3:33AM\\x1b[0m \\x1b[32mINF\\x1b[0m
    \\x1b[1mscanned ~6 bytes (6 bytes) in 4.57ms\\x1b[0m（実際は 1 行）
"""

from __future__ import annotations

import os
from pathlib import Path


def stats_stderr(nbytes: int) -> str:
    """読んだバイト数 nbytes の記録と、続く「no leaks found」の記録（実測の書式）。"""

    return (
        f"\x1b[90m3:33AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mscanned ~{nbytes} bytes "
        f"({nbytes} bytes) in 4.57ms\x1b[0m\n"
        "\x1b[90m3:33AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mno leaks found\x1b[0m\n"
    )


def all_bytes(root: str | Path | None) -> int:
    """root 以下の通常ファイルの大きさの合計（リンクは辿らない）。Gitleaks が全部読んだ場合の値。"""

    if root is None:
        return 0
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = Path(dirpath) / name
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
    return total
