"""AL-080 L4（AL-076 c3）: SARIF のルール ID の検査は fullmatch（末尾の改行を通さない）。

`$` は末尾の改行の前でも一致するため、`re.match` と `^…$` の組では `"abc\\n"` がそのままルール ID に
なった。合わないものはハッシュ形（`rule-<32 桁>`）にする。合成の値のみ。
"""

from __future__ import annotations

from typing import Any

import pytest

from aegis_adapters import sarif
from aegis_adapters.sarif import parse_sarif, safe_rule_id

pytestmark = pytest.mark.safety


@pytest.mark.parametrize("raw", ["abc\n", "demo.rule\n", "a\nb", "x\r", "rule\x00", "\nabc"])
def test_rule_id_with_control_characters_is_hashed(raw: str) -> None:
    out = safe_rule_id(raw)
    assert out.startswith("rule-") and len(out) == len("rule-") + 32
    assert out != raw and "\n" not in out


@pytest.mark.parametrize("raw", ["abc", "demo.rule", "python.lang.security.audit.x", "CKV_AWS_20"])
def test_plain_rule_ids_are_kept(raw: str) -> None:
    assert safe_rule_id(raw) == raw


def test_identifier_like_parts_use_fullmatch() -> None:
    assert sarif._identifier_like("dangerous-subprocess-use-audit")
    assert not sarif._identifier_like("abc\n")
    assert not sarif._identifier_like("ABC\n")


def _doc(rule_id: str) -> dict[str, Any]:
    result = {
        "ruleId": rule_id,
        "level": "error",
        "message": {"text": "demo finding"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "app/x.py"},
                    "region": {"startLine": 3},
                }
            }
        ],
    }
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "demo"}}, "results": [result]}],
    }


def test_parse_sarif_does_not_keep_trailing_newline_rule_id() -> None:
    (obs,) = parse_sarif(_doc("abc\n"), source_name="demo").observations
    assert obs.rule_id != "abc\n" and "\n" not in obs.rule_id
    assert obs.rule_id == safe_rule_id("abc\n")
    (ok,) = parse_sarif(_doc("abc"), source_name="demo").observations
    assert ok.rule_id == "abc"
    assert obs.rule_id != ok.rule_id  # 別のルールとして扱う（同じ ID に寄せない）
