"""cve3 の深刻度メタデータ（scripts/cve3_severity.py）の CVSS v3 基本値。固定データのみ。"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "cve3_severity", ROOT / "scripts" / "cve3_severity.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = _load()


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss3_base_score_reference_vectors(vector: str, score: float) -> None:
    assert S.cvss3_base_score(vector)[1] == score


def test_roundup_31_avoids_float_noise_and_30_does_not() -> None:
    assert S._roundup_31(4.000000000000001) == 4.0
    assert S._roundup_31(4.02) == 4.1
    assert S._roundup_30(4.02) == 4.1


def test_bad_vectors_are_rejected_not_guessed() -> None:
    for bad in ("CVSS:4.0/AV:N", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:N/AV:N/AC:L"):
        with pytest.raises(ValueError):
            S.cvss3_base_score(bad)


def test_severity_of_keeps_v4_unscored_and_missing_as_null() -> None:
    rec = {
        "severity": [
            {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H"}
        ],
        "database_specific": {"severity": "HIGH"},
    }
    got = S.severity_of(rec)
    assert got["cvss_v3_base_score"] is None and got["cvss_v3_band"] is None
    assert got["cvss"][0]["base_score"] is None and got["cvss"][0]["version"] == "4.0"
    assert got["ghsa_severity"] == "HIGH"
    empty = S.severity_of({})
    assert empty["cvss"] == [] and empty["ghsa_severity"] is None


def test_cve3_targets_record_severity_consistently() -> None:
    data = json.loads(S.TARGETS.read_text(encoding="utf-8"))
    for t in data["targets"]:
        sev = t["severity"]
        v3 = [e for e in sev["cvss"] if e["type"] == "CVSS_V3"]
        if v3:
            assert S.cvss3_base_score(v3[-1]["vector"])[1] == sev["cvss_v3_base_score"]
            assert S.band(sev["cvss_v3_base_score"]) == sev["cvss_v3_band"]
        else:
            assert sev["cvss_v3_base_score"] is None and sev["cvss_v3_band"] is None
