"""実アプリ相当の実測の代役（AL-034）: 正常な endpoint を多く含むアプリでの誤検出率。

実在 OSS アプリの隔離検査はこの環境では回せない（レジストリのレート制限、かつ典型的な
脆弱デモアプリは root・書き込み・DB を要し、ラボの非 root・読み取り専用・網なしに反する）。
代わりに、安全に実装した正常 endpoint を多数含む合成アプリで、総当たりの誤検出率と再現率を測る。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.realistic import BENIGN, RealisticApp, truth  # noqa: E402

from aegis_adapters.active_plan import enumerate_specs  # noqa: E402
from aegis_adapters.active_tester import LocalCanary, run_active_tester  # noqa: E402


def test_no_false_positives_across_many_benign_endpoints() -> None:
    data = json.loads((ROOT / "tests/fixtures/vulnlab/realistic_truth.json").read_text("utf-8"))
    vuln_eps = [(e["path"], e["param"]) for e in data["endpoints"]]
    all_eps = vuln_eps + list(BENIGN)
    specs = enumerate_specs(all_eps)
    with RealisticApp() as app, LocalCanary() as canary:
        findings = run_active_tester(app.base_url, specs, canary=canary)
    found = {(f.path, f.cls) for f in findings}
    gt = {(v["path"], v["class"]) for v in truth()}
    # 植えた脆弱性は全て検出。
    assert gt <= found, f"missed: {gt - found}"
    # 正常 endpoint（BENIGN）と安全な双子（/account, /download）には 1 件も出さない。
    benign = {p for p, _ in BENIGN} | {"/account", "/download"}
    assert not [f for f in findings if f.path in benign]
    # 検出は植えた脆弱性ちょうど（過検出 0）。
    assert len(findings) == len(gt)
