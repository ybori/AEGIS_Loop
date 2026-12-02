"""能動検査器の実測（AL-034/AL-035）: 合成アプリ vulnlab に対する再現率と誤検出。

ループバックの合成アプリに固定検査器をかけ、凍結した正解と照合する。隔離（コンテナラボ）
の安全性は test_boundary_docker.py が別途保証する。ここは検出の精度だけを測る。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab, ground_truth  # noqa: E402

from aegis_adapters.active_tester import (  # noqa: E402
    ACTIVE_CLASSES,
    LocalCanary,
    ProbeSpec,
    run_active_tester,
)

pytestmark = pytest.mark.safety


def _all_specs() -> list[ProbeSpec]:
    gt = ground_truth()
    specs = [ProbeSpec(v["path"], v["param"], v["class"]) for v in gt]
    # 安全な双子にも、脆弱版と同じクラスを狙って当てる（誤検出の確認）。
    import json

    data = json.loads((ROOT / "tests/fixtures/vulnlab/ground_truth.json").read_text("utf-8"))
    cls_by_suffix = {v["path"].replace("_vuln", ""): v["class"] for v in data["vulnerable"]}
    for s in data["safe_twins"]:
        cls = cls_by_suffix[s["path"].replace("_safe", "")]
        specs.append(ProbeSpec(s["path"], s["param"], cls))
    return specs


def test_tester_finds_all_vulns_and_no_false_positives_on_twins() -> None:
    with VulnLab() as lab, LocalCanary() as canary:
        findings = run_active_tester(lab.base_url, _all_specs(), canary=canary)
    found = {(f.path, f.cls) for f in findings}
    gt = {(v["path"], v["class"]) for v in ground_truth()}
    assert gt <= found, f"missed: {gt - found}"
    # 安全な双子（*_safe）には 1 件も出さない。
    false_pos = [f for f in findings if f.path.endswith("_safe")]
    assert not false_pos, f"false positives: {false_pos}"


def test_tester_ignores_unsupported_class() -> None:
    with VulnLab() as lab:
        findings = run_active_tester(lab.base_url, [ProbeSpec("/xss_vuln", "q", "rce-magic")])
    assert findings == []


def test_bruteforce_grid_over_discovered_endpoints() -> None:
    """計画なしの総当たり（全 path+param × 全クラス）でも全件検出・安全双子への誤検出 0。

    これは「どこを叩くか」を固定ツールが全探索した基準線。AI 計画（AL-036）はこの探索を
    絞って費用を下げるためのもので、判定（オラクル）は変えない。
    """

    import json

    from aegis_adapters.active_plan import enumerate_specs

    data = json.loads((ROOT / "tests/fixtures/vulnlab/ground_truth.json").read_text("utf-8"))
    endpoints = [(e["path"], e["param"]) for e in data["vulnerable"] + data["safe_twins"]]
    specs = enumerate_specs(endpoints)
    assert len(specs) == len(endpoints) * len(ACTIVE_CLASSES)
    with VulnLab() as lab, LocalCanary() as canary:
        findings = run_active_tester(lab.base_url, specs, canary=canary)
    found = {(f.path, f.cls) for f in findings}
    gt = {(v["path"], v["class"]) for v in ground_truth()}
    assert gt <= found, f"missed: {gt - found}"
    assert not [f for f in findings if f.path.endswith("_safe")]
    # 脆弱な件数ちょうど（過検出なし）。
    assert len(findings) == len(ground_truth())


def test_ssti_and_xxe_detected_and_safe_twins_clean() -> None:
    specs = [
        ProbeSpec("/ssti_vuln", "tpl", "ssti"),
        ProbeSpec("/xml_vuln", "doc", "xxe"),
        ProbeSpec("/ssti_safe", "tpl", "ssti"),
        ProbeSpec("/xml_safe", "doc", "xxe"),
    ]
    with VulnLab() as lab:
        findings = run_active_tester(lab.base_url, specs)
    found = {(f.path, f.cls) for f in findings}
    assert found == {("/ssti_vuln", "ssti"), ("/xml_vuln", "xxe")}


def test_ssrf_needs_canary_and_safe_twin_is_clean() -> None:
    specs = [ProbeSpec("/fetch_vuln", "url", "ssrf"), ProbeSpec("/fetch_safe", "url", "ssrf")]
    with VulnLab() as lab:
        # canary 無しでは SSRF を確証しない（確認できないものを指摘にしない）。
        assert run_active_tester(lab.base_url, specs) == []
        with LocalCanary() as canary:
            found = {(f.path, f.cls) for f in run_active_tester(lab.base_url, specs, canary=canary)}
    assert found == {("/fetch_vuln", "ssrf")}
