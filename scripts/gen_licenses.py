#!/usr/bin/env python3
"""Python 依存のライセンス一覧を生成する（AL-031 / NFR08, T22）。

importlib.metadata から名前・版・ライセンスを集め、Markdown に出す。UNKNOWN は配布前に
手動確認が必要なものとして明示する。実測した版のみを記載する。
"""

from __future__ import annotations

import importlib.metadata as md
import sys


def collect() -> list[tuple[str, str, str]]:
    rows = set()
    for dist in md.distributions():
        name = dist.metadata.get("Name") or "?"
        if name.startswith("aegis-"):
            continue  # 自前パッケージ
        ver = dist.version
        lic = dist.metadata.get("License-Expression") or dist.metadata.get("License") or ""
        if not lic or len(lic) > 60:
            classifiers = dist.metadata.get_all("Classifier") or []
            cls = [c for c in classifiers if c.startswith("License ::")]
            lic = cls[0].split("::")[-1].strip() if cls else (lic[:40] if lic else "UNKNOWN")
        rows.add((name, ver, lic or "UNKNOWN"))
    return sorted(rows, key=lambda r: r[0].lower())


def main() -> int:
    rows = collect()
    unknown = [r for r in rows if r[2] == "UNKNOWN"]
    lines = [
        "# Python 依存ライセンス一覧（自動生成）",
        "",
        "`uv run python scripts/gen_licenses.py > docs/licenses-python.md` で再生成。",
        "UNKNOWN は配布前に手動確認が必要（T22: 未確認ライセンスは配布禁止）。",
        "",
        f"- 合計: {len(rows)} パッケージ / UNKNOWN: {len(unknown)}",
        "",
        "| パッケージ | 版 | ライセンス |",
        "|---|---|---|",
    ]
    lines += [f"| {n} | {v} | {lic} |" for n, v, lic in rows]
    print("\n".join(lines))
    if unknown:
        sys.stderr.write(f"WARNING: {len(unknown)} packages have UNKNOWN license\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
