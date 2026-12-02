#!/usr/bin/env python3
"""cve3 の各勧告に勧告レコード自身の深刻度を記録する（AL-061、検査結果ではない）。

AL-064 でセットを問わない scripts/advisory_severity.py に一般化した。本ファイルは互換の入口で、
`advisory_severity.py --set cve3` と同じ処理・同じ出力になる（cve3-targets.json は
バイト単位で同じ）。

    uv run python scripts/cve3_severity.py --dump all.zip [--check]

--check は書き換えずに、ファイルの記録が一括データから再計算した値と一致するかだけを確かめる。
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import advisory_severity as _sev

ROOT = _sev.ROOT
TARGETS = _sev.SETS["cve3"][0]
_roundup_31 = _sev._roundup_31
_roundup_30 = _sev._roundup_30
cvss3_base_score = _sev.cvss3_base_score
band = _sev.band
severity_of = _sev.severity_of


def main(argv: list[str] | None = None) -> int:
    rest = sys.argv[1:] if argv is None else argv
    return _sev.main(["--set", "cve3", *rest])


if __name__ == "__main__":
    sys.exit(main())
