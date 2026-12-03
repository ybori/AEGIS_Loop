#!/usr/bin/env bash
# pytest を実行し、safety マーカー付き試験の SKIP/XFAIL を失敗として扱う（03-testing: 安全関連の SKIP はリリース不可）。
# safety モジュールの収集時の SKIP（モジュールごと）は tests/conftest.py が収集の失敗に変える（AL-115）。
# この関門の試験は tests/unit/test_check_python_gate.py。
set -euo pipefail
cd "$(dirname "$0")/.."
report="$(mktemp)"
trap 'rm -f "$report"' EXIT
uv run pytest --junitxml="$report" "$@"
uv run python -I - "$report" <<'PY'
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()
bad = []
for case in root.iter("testcase"):
    props = {p.get("name"): p.get("value") for p in case.iter("property")}
    if props.get("safety") != "1":
        continue
    if case.find("skipped") is not None:
        bad.append(f"{case.get('classname')}::{case.get('name')}")
if bad:
    print("safety tests skipped (release-blocking):", *bad, sep="\n  ")
    sys.exit(1)
print("safety tests: no skips")
PY
