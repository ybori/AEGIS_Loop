"""能動検査の確認済み所見 → SARIF（AL-037）。既存の取り込みを通して確かめる。"""

from __future__ import annotations

import json

import pytest

from aegis_adapters.active_sarif import ActiveSarifError, active_findings_to_sarif
from aegis_adapters.active_tester import ActiveFinding
from aegis_adapters.sarif import parse_sarif
from aegis_core.states import Severity

pytestmark = pytest.mark.safety


def _f(path: str, param: str, cls: str, ev: str = "confirmed") -> ActiveFinding:
    return ActiveFinding(path=path, param=param, cls=cls, evidence=ev)


def test_roundtrip_confirmed_high_severity() -> None:
    doc = active_findings_to_sarif(
        [_f("/a", "q", "reflected-xss"), _f("/b", "id", "sql-injection")]
    )
    parsed = parse_sarif(doc, source_name="active-test")
    obs = {o.relative_path: o for o in parsed.observations}
    assert set(obs) == {"a", "b"}
    assert obs["a"].rule_id == "active-test/reflected-xss"
    assert obs["a"].severity is Severity.HIGH  # 悪用成立の確認済み


def test_dedup_and_deterministic() -> None:
    a = [_f("/a", "q", "reflected-xss"), _f("/a", "q", "reflected-xss")]
    doc = active_findings_to_sarif(a)
    assert len(doc["runs"][0]["results"]) == 1  # type: ignore[index]
    b = [_f("/b", "x", "open-redirect"), _f("/a", "q", "reflected-xss")]
    assert json.dumps(active_findings_to_sarif(b)) == json.dumps(active_findings_to_sarif(b[::-1]))


def test_rejects_unknown_class() -> None:
    with pytest.raises(ActiveSarifError):
        active_findings_to_sarif([_f("/a", "q", "rce-magic")])
