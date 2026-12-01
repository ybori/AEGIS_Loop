"""AI 監査の仮説を SARIF 2.1.0 に書き出す（AL-051 / ADR-021 §L, ADR-020 §2）。

AI の仮説を製品の検査結果へ入れる唯一の経路は、既存の外部取り込み（AL-044）である。
取り込まれた指摘は外部の指摘として扱われ、「確認済み」になるのは人が採用した再現テスト
（security_tests/、AL-045）と検証ループ（ADR-020）を通ったときだけ。この変換は次を守る:

- **未検証を明示する**: 各結果は ``properties.aegis.unverified = true``、ルール名は
  ``ai-hypothesis/<クラス>``。重大度は確からしさで水増ししない（high でも warning 止まり、
  それ以外は note）。精度（precision）は一律 low。
  実測（docs/evidence/AL-049-blind-review-cve2.md）で high でも 4〜7 割しか当たらないため。
- **AI の自由文を画面に出さない**: ``message.text`` は固定文（クラス名のみ）。rationale・
  source/sink の説明は書き出さない。
- **repro_test は書き出さない**: AI が書いたテストは実行も取り込みもしない（ADR-021 §L5）。
  人がレビューして security_tests/ に置いたものだけが検証に使われる。
- 既定では low を除外する（``min_confidence="med"``）。
- 出力は決定的（パス・行・クラス順、同じ位置とクラスの重複は 1 件）。
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from .audit_review import HYPOTHESIS_CLASSES, Hypothesis

TOOL_NAME: Final = "aegis-ai-audit"
RULE_PREFIX: Final = "ai-hypothesis/"
SOURCE_NAME: Final = "ai-audit"  # 取り込み時の source_name（名前空間 external:ai-audit）

_RANK: Final = {"low": 0, "med": 1, "high": 2}
_LEVEL: Final = {"high": "warning", "med": "note", "low": "note"}

# クラス → CWE（取り込み側の分類に使う。該当が曖昧なものは付けない）
CLASS_CWE: Final[Mapping[str, int | None]] = {
    "auth-logic": 287,
    "code-eval": 95,
    "command-injection": 78,
    "csrf": 352,
    "debug-enabled": 489,
    "deserialization": 502,
    "hardcoded-secret": 798,
    "idor/authz": 639,
    "insecure-random": 330,
    "jwt-verification": 347,
    "open-redirect": 601,
    "path-traversal": 22,
    "session-forgery": 565,
    "sql-injection": 89,
    "ssrf": 918,
    "ssti": 1336,
    "weak-password-hash": 916,
    "xss": 79,
    "xxe": 611,
    "yaml-load": 502,
    "other": None,
}


class AuditSarifError(ValueError):
    pass


def _rule(cls: str) -> dict[str, object]:
    # 取り込み側は精度をルール単位で読む。AI の仮説は一律 low（未検証）とする。
    props: dict[str, object] = {
        "tags": ["security", "ai-hypothesis", "unverified"],
        "precision": "low",
    }
    cwe = CLASS_CWE.get(cls)
    if cwe is not None:
        props["cwe"] = [f"CWE-{cwe}"]
    return {
        "id": RULE_PREFIX + cls,
        "shortDescription": {"text": f"AI hypothesis (unverified): {cls}"},
        "properties": props,
    }


def hypotheses_to_sarif(
    hypotheses: Iterable[Hypothesis], *, min_confidence: str = "med"
) -> dict[str, object]:
    """検証済みの Hypothesis（validate_hypotheses_obj を通ったもの）を SARIF にする。"""

    if min_confidence not in _RANK:
        raise AuditSarifError(f"unknown min_confidence: {min_confidence}")
    floor = _RANK[min_confidence]
    picked: dict[tuple[str, int, str], Hypothesis] = {}
    for h in hypotheses:
        if h.cls not in HYPOTHESIS_CLASSES or h.confidence not in _RANK:
            raise AuditSarifError("hypothesis was not validated")
        if _RANK[h.confidence] < floor:
            continue
        key = (h.path, h.line, h.cls)
        prev = picked.get(key)
        if prev is None or _RANK[h.confidence] > _RANK[prev.confidence]:
            picked[key] = h
    results: list[dict[str, object]] = []
    classes: set[str] = set()
    for path, line, cls in sorted(picked):
        h = picked[(path, line, cls)]
        classes.add(cls)
        results.append(
            {
                "ruleId": RULE_PREFIX + cls,
                "level": _LEVEL[h.confidence],
                "message": {"text": f"AI hypothesis (unverified): {cls}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": path},
                            "region": {"startLine": line},
                        }
                    }
                ],
                "properties": {"aegis": {"unverified": True, "ai_confidence": h.confidence}},
            }
        )
    rules = [_rule(c) for c in sorted(classes)]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": TOOL_NAME, "rules": rules}},
                "results": results,
            }
        ],
    }
