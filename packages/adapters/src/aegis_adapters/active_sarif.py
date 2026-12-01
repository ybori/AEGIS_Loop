"""能動検査の確認済み所見を SARIF 2.1.0 に書き出す（AL-037 / ADR-020 §2, ADR-024）。

固定オラクルが「実際に悪用が成立した」と確認した所見だけを、既存の外部取り込み（AL-044）へ渡す。
AI の仮説（audit_sarif、未検証・精度 low）とは別物で、黒箱で確認済みのため精度 high・重大度は
クラス相当。evidence は固定オラクルの短い英文のみ（AI の自由文・生ペイロードは含めない）。
取り込み後も ADR-020 の検証ループ（人の採用した再現テスト）を経て「確認済み」として扱う方針は不変。
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from .active_tester import ACTIVE_CLASSES, ActiveFinding
from .audit_sarif import CLASS_CWE

TOOL_NAME: Final = "aegis-active-tester"
RULE_PREFIX: Final = "active-test/"
SOURCE_NAME: Final = "active-test"  # 名前空間 external:active-test

# 能動検査で確認できたクラスは悪用成立が黒箱で示されているため error（high）とする。
_LEVEL: Final = "error"


class ActiveSarifError(ValueError):
    pass


def _rule(cls: str) -> dict[str, object]:
    props: dict[str, object] = {
        "tags": ["security", "active-test", "exploit-confirmed"],
        "precision": "high",
    }
    cwe = CLASS_CWE.get(cls)
    if cwe is not None:
        props["cwe"] = [f"CWE-{cwe}"]
    return {
        "id": RULE_PREFIX + cls,
        "shortDescription": {"text": f"Active-test confirmed: {cls}"},
        "properties": props,
    }


def active_findings_to_sarif(findings: Iterable[ActiveFinding]) -> dict[str, object]:
    """確認済みの ActiveFinding を SARIF にする。path+param+class の重複は 1 件。出力は決定的。"""

    picked: dict[tuple[str, str, str], ActiveFinding] = {}
    for f in findings:
        if f.cls not in ACTIVE_CLASSES:
            raise ActiveSarifError(f"unknown active class: {f.cls}")
        picked.setdefault((f.path, f.param, f.cls), f)
    results: list[dict[str, object]] = []
    classes: set[str] = set()
    for path, param, cls in sorted(picked):
        f = picked[(path, param, cls)]
        classes.add(cls)
        results.append(
            {
                "ruleId": RULE_PREFIX + cls,
                "level": _LEVEL,
                "message": {"text": f"Active-test confirmed ({cls}) via parameter {param}"},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": path.lstrip("/") or path}}}
                ],
                "properties": {
                    "aegis": {"confirmed_by": "active-test", "evidence": f.evidence, "param": param}
                },
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {"name": TOOL_NAME, "rules": [_rule(c) for c in sorted(classes)]}
                },
                "results": results,
            }
        ],
    }
