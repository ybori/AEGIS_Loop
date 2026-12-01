"""AL-044 / ADR-020 §2: SARIF 2.1.0 の解析（純粋関数）。

SARIF は信頼しないデータ。対応付け・上限・パスの攻撃・秘密情報・コード片を確認する。
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters.base import assert_observation_safe
from aegis_adapters.sarif import (
    FIXED_SUMMARY,
    MAX_RESULTS,
    MAX_RUNS,
    SarifError,
    build_result,
    parse_sarif,
    safe_relative_path,
    safe_rule_id,
    safe_summary,
)
from aegis_core.scanning import Category
from aegis_core.states import Confidence, ScannerRunStatus, Severity

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
SEMGREP_SARIF = ROOT / "fixtures" / "expected" / "semgrep-1.187.0-semgrep-cases.sarif"


def _result(**kw: Any) -> dict[str, Any]:
    r: dict[str, Any] = {
        "ruleId": "demo.rule",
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
    r.update(kw)
    return r


def _doc(*results: dict[str, Any], **run_kw: Any) -> dict[str, Any]:
    run: dict[str, Any] = {"tool": {"driver": {"name": "demo"}}, "results": list(results)}
    run.update(run_kw)
    return {"version": "2.1.0", "runs": [run]}


def _with_uri(uri: object) -> dict[str, Any]:
    r = _result()
    r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = uri
    return r


def _one(doc: dict[str, Any]) -> Any:
    p = parse_sarif(doc, source_name="demo")
    assert len(p.observations) == 1, p
    return p.observations[0]


# --- 対応付け ------------------------------------------------------------------------


def test_basic_mapping() -> None:
    o = _one(_doc(_result()))
    assert (o.rule_id, o.relative_path, o.line) == ("demo.rule", "app/x.py", 3)
    assert o.severity is Severity.HIGH
    assert o.safe_summary == "demo finding"
    assert o.category is Category.OTHER
    assert o.confidence is Confidence.UNKNOWN
    assert len(o.evidence_digest) == 64


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        ("error", Severity.HIGH),
        ("warning", Severity.MEDIUM),
        ("note", Severity.LOW),
        ("none", Severity.INFO),
        (None, Severity.MEDIUM),  # SARIF の既定は warning
        ("bogus", Severity.UNKNOWN),
    ],
)
def test_level_to_severity(level: str | None, expected: Severity) -> None:
    r = _result()
    if level is None:
        del r["level"]
    else:
        r["level"] = level
    assert _one(_doc(r)).severity is expected


def test_level_from_rule_default_configuration_by_rule_id_and_index() -> None:
    rules = [
        {"id": "a.rule", "defaultConfiguration": {"level": "note"}},
        {"id": "b.rule", "defaultConfiguration": {"level": "error"}},
    ]
    by_id = _result(ruleId="a.rule")
    del by_id["level"]
    by_index = _result(ruleIndex=1)
    del by_index["level"]
    del by_index["ruleId"]
    by_index["locations"][0]["physicalLocation"]["region"]["startLine"] = 30
    p = parse_sarif(_doc(by_id, by_index, tool={"driver": {"rules": rules}}), source_name="d")
    got = {o.rule_id: o.severity for o in p.observations}
    assert got == {"a.rule": Severity.LOW, "b.rule": Severity.HIGH}


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        ("9.8", Severity.CRITICAL),
        ("9.0", Severity.CRITICAL),
        ("7.5", Severity.HIGH),
        (4.0, Severity.MEDIUM),
        ("3.9", Severity.LOW),
        ("0", Severity.LOW),
    ],
)
def test_security_severity_overrides_level(score: object, expected: Severity) -> None:
    rules = [{"id": "demo.rule", "properties": {"security-severity": score}}]
    r = _result(level="note")
    assert _one(_doc(r, tool={"driver": {"rules": rules}})).severity is expected


@pytest.mark.parametrize("score", ["NaN", "inf", "11", "-1", "high", True, "9" * 40])
def test_invalid_security_severity_ignored(score: object) -> None:
    r = _result(level="note", properties={"security-severity": score})
    assert _one(_doc(r)).severity is Severity.LOW


@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        (["CWE-78: OS Command Injection"], Category.INPUT),
        (["external/cwe/cwe-089"], Category.INPUT),
        (["CWE-79"], Category.INPUT),
        (["cwe-22"], Category.INPUT),
        (["CWE-798: Hard-coded Credentials"], Category.SECRETS),
        (["CWE-327"], Category.SECRETS),
        (["CWE-489"], Category.CONFIG),
        (["CWE-16"], Category.CONFIG),
        (["CWE-400"], Category.OTHER),
        (["CWE-798", "CWE-89"], Category.INPUT),  # 決定的な優先順
        ([], Category.OTHER),
    ],
)
def test_cwe_category(tags: list[str], expected: Category) -> None:
    rules = [{"id": "demo.rule", "properties": {"tags": tags}}]
    assert _one(_doc(_result(), tool={"driver": {"rules": rules}})).category is expected


def test_cwe_from_taxa_and_relationships() -> None:
    r = _result(taxa=[{"id": "89", "toolComponent": {"name": "CWE"}}])
    assert _one(_doc(r)).category is Category.INPUT
    rules = [
        {
            "id": "demo.rule",
            "relationships": [{"target": {"id": "798", "toolComponent": {"name": "CWE"}}}],
        }
    ]
    assert _one(_doc(_result(), tool={"driver": {"rules": rules}})).category is Category.SECRETS


def test_rule_id_fallbacks() -> None:
    r = _result(rule={"id": "via.rule.ref"})
    del r["ruleId"]
    assert _one(_doc(r)).rule_id == "via.rule.ref"
    r2 = _result(ruleIndex=0)
    del r2["ruleId"]
    assert _one(_doc(r2, tool={"driver": {"rules": [{"id": "via.index"}]}})).rule_id == "via.index"


def test_missing_rule_or_location_is_dropped_not_fatal() -> None:
    no_rule = _result()
    del no_rule["ruleId"]
    no_loc = _result(locations=[])
    p = parse_sarif(_doc(no_rule, no_loc, _result(), "not-an-object"), source_name="d")  # type: ignore[arg-type]
    assert len(p.observations) == 1 and p.dropped_invalid == 3 and p.total_results == 4


def test_non_failure_kinds_skipped() -> None:
    p = parse_sarif(
        _doc(_result(kind="pass"), _result(kind="notApplicable"), _result(kind="fail")),
        source_name="d",
    )
    assert len(p.observations) == 1 and p.skipped_non_failure == 2


def test_artifact_index_location() -> None:
    r = _result()
    r["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 0}
    o = _one(_doc(r, artifacts=[{"location": {"uri": "lib/y.py"}}]))
    assert o.relative_path == "lib/y.py"


def test_invalid_line_becomes_none() -> None:
    for bad in (0, -1, True, "3", 10**12):
        r = _result()
        r["locations"][0]["physicalLocation"]["region"]["startLine"] = bad
        assert _one(_doc(r)).line is None


def test_deterministic_order_and_duplicates_merged() -> None:
    a = _result(ruleId="z.rule")
    b = _result(ruleId="a.rule")
    c = copy.deepcopy(b)
    c["level"] = "note"
    p1 = parse_sarif(_doc(a, b, c), source_name="d")
    p2 = parse_sarif(_doc(c, b, a), source_name="d")
    assert p1.observations == p2.observations
    assert [o.rule_id for o in p1.observations] == ["a.rule", "z.rule"]
    assert p1.merged_duplicates == 1
    assert p1.observations[0].severity is Severity.HIGH


def test_evidence_digest_stable_and_location_dependent() -> None:
    o1 = _one(_doc(_result()))
    o2 = _one(_doc(_result(message={"text": "different words"})))
    assert o1.evidence_digest == o2.evidence_digest
    r = _result()
    r["locations"][0]["physicalLocation"]["region"]["startLine"] = 4
    assert _one(_doc(r)).evidence_digest != o1.evidence_digest


# --- 文書全体の検査・上限 --------------------------------------------------------------


@pytest.mark.parametrize(
    "doc",
    [
        [],
        "x",
        {"version": "2.0.0", "runs": []},
        {"runs": []},
        {"version": "2.1.0"},
        {"version": "2.1.0", "runs": {}},
        {"version": "2.1.0", "runs": ["x"]},
        {"version": "2.1.0", "runs": [{"results": {}}]},
    ],
)
def test_invalid_documents_rejected(doc: object) -> None:
    with pytest.raises(SarifError):
        parse_sarif(doc, source_name="d")


def test_run_limit() -> None:
    doc = {"version": "2.1.0", "runs": [{"results": []} for _ in range(MAX_RUNS + 1)]}
    with pytest.raises(SarifError, match="runs"):
        parse_sarif(doc, source_name="d")
    doc["runs"] = doc["runs"][:MAX_RUNS]
    assert parse_sarif(doc, source_name="d").total_results == 0


def test_result_limit_across_runs() -> None:
    half = MAX_RESULTS // 2 + 1
    doc = {"version": "2.1.0", "runs": [{"results": [{}] * half}, {"results": [{}] * half}]}
    with pytest.raises(SarifError, match="results"):
        parse_sarif(doc, source_name="d")


@pytest.mark.parametrize("name", ["", "a b", "x" * 65, "../x", "a:b", "名前"])
def test_invalid_source_name(name: str) -> None:
    with pytest.raises(SarifError):
        parse_sarif(_doc(_result()), source_name=name)


# --- パスの攻撃 ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "uri",
    [
        "../etc/passwd",
        "app/../../etc/passwd",
        "app/../x.py",  # 畳み込みで中に戻る形も認めない
        "/etc/passwd",
        "file:///etc/passwd",
        "file://evil.example/app/x.py",
        "file:app/x.py",
        "http://example.invalid/app/x.py",
        "https://example.invalid/x.py",
        "data:text/plain,hello",
        "C:/Windows/win.ini",
        "C:\\Windows\\win.ini",
        "app\\..\\..\\x.py",
        "%2e%2e/%2e%2e/etc/passwd",
        "app/%2e%2e/%2e%2e/x.py",
        "%2Fetc%2Fpasswd",
        "app/x.py%00.txt",
        "app/x.py\x00",
        "app/\nx.py",
        "app/x\u202e.py",  # 双方向制御文字
        "%ff%fe",  # 不正な UTF-8
        "app/x.py?raw=1",
        "app/x.py#L1",
        ".git/config",
        "",
        ".",
        "x" * 5000,
        None,
        42,
        ["app/x.py"],
    ],
)
def test_path_attacks_rejected(uri: object) -> None:
    assert safe_relative_path(uri) is None
    p = parse_sarif(_doc(_with_uri(uri)), source_name="d")
    assert p.observations == () and p.dropped_invalid == 1


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("app/x.py", "app/x.py"),
        ("./app/x.py", "app/x.py"),
        ("app//x.py", "app/x.py"),
        ("app/my%20file.py", "app/my file.py"),
        ("app/%E3%83%86.py", "app/テ.py"),
        ("app/%252e%252e/x.py", "app/%2e%2e/x.py"),  # デコードは 1 回だけ
    ],
)
def test_relative_paths_normalized(uri: str, expected: str) -> None:
    assert safe_relative_path(uri) == expected


def test_absolute_file_uri_only_under_original_base() -> None:
    bases = {"SRCROOT": {"uri": "file:///home/runner/work/repo/"}}
    ok = _with_uri("file:///home/runner/work/repo/app/x.py")
    o = _one(_doc(ok, originalUriBaseIds=bases))
    assert o.relative_path == "app/x.py"
    for bad in (
        "file:///etc/passwd",
        "file:///home/runner/work/repo/../../../etc/passwd",
        "file:///home/runner/work/repo2/app/x.py",
        "file:///home/runner/work/repo/%2e%2e/x.py",
    ):
        p = parse_sarif(_doc(_with_uri(bad), originalUriBaseIds=bases), source_name="d")
        assert p.observations == (), bad
    # 基準そのものが不正（相対・http・親参照）なら絶対パスは受け付けない
    for base in ("repo/", "https://example.invalid/", "file:///a/../b/"):
        p = parse_sarif(
            _doc(_with_uri("file:///a/b/app/x.py"), originalUriBaseIds={"S": {"uri": base}}),
            source_name="d",
        )
        assert p.observations == (), base


def test_uri_base_id_ignored_for_relative() -> None:
    r = _result()
    r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "%SRCROOT%"
    assert _one(_doc(r)).relative_path == "app/x.py"


# --- ルール ID・要約 -----------------------------------------------------------------


def test_rule_id_sanitized() -> None:
    assert safe_rule_id("py/sql-injection") == "py/sql-injection"
    assert safe_rule_id("python.lang.security.audit.dangerous-subprocess-use-audit") == (
        "python.lang.security.audit.dangerous-subprocess-use-audit"
    )
    for bad in ("x" * 121, "a b", "rule;rm -rf /", "r\x00", "<script>", "ルール"):
        got = safe_rule_id(bad)
        assert got.startswith("rule-") and len(got) == 37, bad
    # 既知の秘密の形はルール ID として残さない
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    assert safe_rule_id(token).startswith("rule-")
    assert safe_rule_id(token) == safe_rule_id(token)


def test_long_rule_id_in_document_hashed() -> None:
    o = _one(_doc(_result(ruleId="r" * 10000)))
    assert o.rule_id.startswith("rule-") and len(o.rule_id) == 37


@pytest.mark.parametrize(
    "text",
    [
        "token ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4 leaked",
        "AKIA" + "ABCDEFGHIJKLMNOP found",
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123",
        "password=hunter2hunter2",
        "x" * 201,
        "",
        "   ",
        "zero\u200bwidth",
    ],
)
def test_unsafe_messages_replaced_with_fixed_summary(text: str) -> None:
    summary, fixed = safe_summary(text)
    assert fixed and summary == FIXED_SUMMARY
    p = parse_sarif(_doc(_result(message={"text": text})), source_name="d")
    assert p.observations[0].safe_summary == FIXED_SUMMARY
    assert p.summarized_fixed == 1


def test_multiline_message_collapsed() -> None:
    assert safe_summary("line one\n  line two\tend") == ("line one line two end", False)


def test_message_falls_back_to_rule_short_description() -> None:
    r = _result(message={})
    rules = [{"id": "demo.rule", "shortDescription": {"text": "short desc"}}]
    assert _one(_doc(r, tool={"driver": {"rules": rules}})).safe_summary == "short desc"


def test_code_fields_never_read() -> None:
    """snippet・contextRegion・fixes・codeFlows 等の内容は観測に一切現れない。"""

    marker = "UNIQUE_SNIPPET_MARKER_7f3a"
    r = _result(
        fixes=[{"description": {"text": marker}}],
        codeFlows=[{"message": {"text": marker}}],
        attachments=[{"description": {"text": marker}}],
        graphs=[{"description": {"text": marker}}],
        webRequest={"body": {"text": marker}},
        webResponse={"body": {"text": marker}},
        relatedLocations=[{"message": {"text": marker}}],
    )
    region = r["locations"][0]["physicalLocation"]["region"]
    region["snippet"] = {"text": marker}
    r["locations"][0]["physicalLocation"]["contextRegion"] = {"snippet": {"text": marker}}
    o = _one(_doc(r))
    assert marker not in repr(o)


def test_observations_pass_contract_check_and_result_status() -> None:
    p = parse_sarif(_doc(_result()), source_name="demo")
    for o in p.observations:
        assert_observation_safe(o)
    res = build_result("demo", p.observations, partial=False, document_digest="0" * 64)
    assert res.status is ScannerRunStatus.SUCCESS
    assert res.scanner == res.rule_namespace == "external:demo"
    partial = build_result("demo", p.observations, partial=True, document_digest="0" * 64)
    assert partial.status is ScannerRunStatus.PARTIAL


# --- 実ツールの出力（固定版 Semgrep 1.187.0 で記録した SARIF） ----------------------------


def test_recorded_semgrep_sarif() -> None:
    doc = json.loads(SEMGREP_SARIF.read_text(encoding="utf-8"))
    p = parse_sarif(doc, source_name="semgrep")
    assert p.total_results == 89
    assert len(p.observations) == 88 and p.merged_duplicates == 1
    assert p.dropped_invalid == 0 and p.summarized_fixed == 0
    assert {o.severity for o in p.observations} == {Severity.HIGH, Severity.MEDIUM}
    assert all(o.confidence is Confidence.HIGH for o in p.observations)  # precision very-high
    # 記録した SARIF はコード片（snippet）を含むが、観測には現れない
    snippets = [
        r["locations"][0]["physicalLocation"]["region"]["snippet"]["text"]
        for r in doc["runs"][0]["results"]
    ]
    assert snippets
    blob = repr(p.observations)
    assert not any(s.strip() and s.strip() in blob for s in snippets if len(s.strip()) > 20)
