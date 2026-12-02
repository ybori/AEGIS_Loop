"""AL-065 / 脅威モデル §8 G5: SARIF の取り込み元の名前の予約と、外部の指摘の確度の上限（純粋関数）。

製品内部の経路（能動検査の確認済み ``active-test``・AI 監査の仮説 ``ai-audit``）が使う名前と
その似た表記を予約名として判定できること、外部の指摘の確度（precision 由来）が上限で抑えられ、
重大度（level 由来）は文書の値のまま残ることを確認する。
"""

from __future__ import annotations

import pytest

from aegis_adapters import active_sarif, audit_sarif
from aegis_adapters.sarif import (
    EXTERNAL_MAX_CONFIDENCE,
    INTERNAL_SOURCE_NAMES,
    RESERVED_SOURCE_NAMES,
    SarifError,
    cap_external_confidence,
    is_reserved_source_name,
    namespace_for,
    parse_sarif,
    reserved_source_match,
    source_name_skeleton,
)
from aegis_core.states import Confidence, Severity

pytestmark = pytest.mark.safety


def test_internal_producers_use_reserved_names() -> None:
    # 内部で SARIF を書き出す経路の取り込み元の名前は、すべて 1 つの定数集合にある
    assert active_sarif.SOURCE_NAME in INTERNAL_SOURCE_NAMES
    assert audit_sarif.SOURCE_NAME in INTERNAL_SOURCE_NAMES
    assert {"active-test", "ai-audit"} == INTERNAL_SOURCE_NAMES
    assert INTERNAL_SOURCE_NAMES <= RESERVED_SOURCE_NAMES
    # 製品そのもの（内蔵の検査の出どころ "aegis"）を名乗る名前も予約（誰も取り込めない）
    assert "aegis" in RESERVED_SOURCE_NAMES and "aegis" not in INTERNAL_SOURCE_NAMES


@pytest.mark.parametrize(
    ("name", "reserved"),
    [
        ("active-test", "active-test"),
        ("Active-Test", "active-test"),
        ("ACTIVE-TEST", "active-test"),
        ("active_test", "active-test"),
        ("active.test", "active-test"),
        ("Active_Test", "active-test"),
        ("activetest", "active-test"),
        ("active--test", "active-test"),
        ("-active-test-", "active-test"),
        (" active-test", "active-test"),
        ("active-test ", "active-test"),
        ("\tactive-test\n", "active-test"),
        ("active-test\n", "active-test"),
        ("active test", "active-test"),
        ("active-test.v2", "active-test"),
        ("active-test-extra", "active-test"),
        ("ａｃｔｉｖｅ－ｔｅｓｔ", "active-test"),  # 全角（NFKC で同じ）
        ("ai-audit", "ai-audit"),
        ("AI-AUDIT", "ai-audit"),
        ("ai_audit", "ai-audit"),
        ("ai.audit", "ai-audit"),
        ("Ai.Audit", "ai-audit"),
        ("aiaudit", "ai-audit"),
        (" ai-audit ", "ai-audit"),
        ("ai-audit-2", "ai-audit"),
        ("aegis", "aegis"),
        ("AEGIS", "aegis"),
        ("aegis-scan", "aegis"),
        ("Aegis.Loop", "aegis"),
    ],
)
def test_reserved_names_and_lookalikes(name: str, reserved: str) -> None:
    assert is_reserved_source_name(name)
    assert reserved_source_match(name) == reserved


@pytest.mark.parametrize(
    "name",
    [
        "ext-tool",
        "ext-tool.v2",
        "semgrep",
        "codeql",
        "review-team",
        "manual-review",
        "demo",
        "x",
        "active",
        "test",
        "audit",
        "ai",
        "test-active",
        "my-active-test",  # 先頭でなければ予約名を名乗っていない
        "auditor-team",
        "a-i-r",
    ],
)
def test_ordinary_names_not_reserved(name: str) -> None:
    assert not is_reserved_source_name(name)
    assert reserved_source_match(name) is None


def test_skeleton_rule() -> None:
    # 正規化の規則: NFKC → casefold → 英数字以外をすべて取り除く
    assert source_name_skeleton(" Active_Test.v2 ") == "activetestv2"
    assert source_name_skeleton("ＡＩ．ａｕｄｉｔ") == "aiaudit"
    assert source_name_skeleton("--") == ""


def test_empty_skeleton_is_not_reserved() -> None:
    # 英数字を含まない名前は予約名ではない（形式検査で別途拒否される）
    assert not is_reserved_source_name("---")
    assert not is_reserved_source_name("")


@pytest.mark.parametrize("name", ["ext\n", "ext\r\n", "a b", "名前"])
def test_namespace_rejects_trailing_newline_and_non_ascii(name: str) -> None:
    # 正規表現の `$` は末尾の改行の前でも一致するため、全体一致で検査する
    with pytest.raises(SarifError):
        namespace_for(name)


def _doc(precision: str, level: str) -> dict[str, object]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "x",
                        "rules": [{"id": "r", "properties": {"precision": precision}}],
                    }
                },
                "results": [
                    {
                        "ruleId": "r",
                        "level": level,
                        "message": {"text": "m"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "app/main.py"}}}
                        ],
                    }
                ],
            }
        ],
    }


@pytest.mark.parametrize(
    ("precision", "expected"),
    [
        ("very-high", Confidence.MEDIUM),
        ("high", Confidence.MEDIUM),
        ("HIGH", Confidence.MEDIUM),
        ("medium", Confidence.MEDIUM),
        ("low", Confidence.LOW),
        ("bogus", Confidence.UNKNOWN),
    ],
)
def test_external_confidence_is_capped(precision: str, expected: Confidence) -> None:
    [obs] = parse_sarif(_doc(precision, "error"), source_name="ext-tool").observations
    capped = cap_external_confidence(obs)
    assert capped.confidence is expected
    # 確度以外は変えない（重大度は文書の値のまま。指紋も同じ）
    assert capped.severity is obs.severity is Severity.HIGH
    assert capped.fingerprint("p", "external:ext-tool") == obs.fingerprint("p", "external:ext-tool")
    assert (capped.rule_id, capped.relative_path, capped.line, capped.safe_summary) == (
        obs.rule_id,
        obs.relative_path,
        obs.line,
        obs.safe_summary,
    )


def test_cap_is_medium() -> None:
    assert EXTERNAL_MAX_CONFIDENCE is Confidence.MEDIUM
