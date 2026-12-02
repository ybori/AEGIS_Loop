"""修正の確認結果を平易な言葉で説明する固定文（AL-046 / ADR-011, ADR-020, FR17, NFR13）。

判定結果（pass / fail / unknown）と理由コードごとの文を、リポジトリ内の
`config/explanations/verification-reasons.json` から読む。AI には書かせない。
読み込み時に、全ての判定結果・理由コードに文があること、禁止語（断定・煽り）を含まないことを
確かめる（足りない・禁止語があれば起動しない）。未知の理由コードは固定の代替文で表示し、
推測で書かない。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .explanations import FORBIDDEN_TERMS, ForbiddenTermError
from .states import VerificationResult
from .verification import ResultBasis, TestOutcome, VerificationReason

STEP_KEYS = ("isolate", "scan", "tests", "repro", "compare")
# 判定の根拠ごとの注記（AL-072 / ADR-026 推奨 3、AL-073）。
# テストの結果を使わない確認（none）は注記しない
BASIS_NOTE_KEYS = (ResultBasis.IN_PROCESS.value, ResultBasis.HOST_JUDGED.value)


@dataclass(frozen=True)
class ResultText:
    headline: str
    lead: str
    next_action: str


@dataclass(frozen=True)
class ReasonText:
    code: str
    text: str
    action: str
    known: bool


def _check_terms(where: str, text: str) -> None:
    for term in FORBIDDEN_TERMS:
        if term in text:
            raise ForbiddenTermError(f"forbidden term {term!r} in {where}")


def _str(raw: dict[str, Any], key: str, where: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str):
        raise ValueError(f"missing text {where}.{key}")
    _check_terms(f"{where}.{key}", value)
    return value


@dataclass(frozen=True)
class VerificationTexts:
    results: dict[str, ResultText]
    steps: dict[str, str]
    outcomes: dict[str, str]
    repro_expectation: str
    reasons: dict[str, ReasonText]
    fallback: ReasonText
    basis_notes: dict[str, str]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> VerificationTexts:
        results: dict[str, ResultText] = {}
        for res in VerificationResult:
            entry = raw.get("results", {}).get(res.value)
            if not isinstance(entry, dict):
                raise ValueError(f"missing result text for {res.value}")
            w = f"results.{res.value}"
            results[res.value] = ResultText(
                _str(entry, "headline", w), _str(entry, "lead", w), _str(entry, "next_action", w)
            )
        steps_raw = raw.get("steps", {})
        steps = {k: _str(steps_raw, k, "steps") for k in STEP_KEYS}
        outcomes_raw = raw.get("outcomes", {})
        outcomes = {o.value: _str(outcomes_raw, o.value, "outcomes") for o in TestOutcome}
        reasons: dict[str, ReasonText] = {}
        reasons_raw = raw.get("reasons", {})
        for reason in VerificationReason:
            entry = reasons_raw.get(reason.value)
            if not isinstance(entry, dict):
                raise ValueError(f"missing reason text for {reason.value}")
            w = f"reasons.{reason.value}"
            reasons[reason.value] = ReasonText(
                reason.value, _str(entry, "text", w), _str(entry, "action", w), True
            )
        extra = set(reasons_raw) - set(reasons)
        if extra:
            raise ValueError(f"unknown reason codes in texts: {sorted(extra)}")
        basis_raw = raw.get("test_basis", {})
        if not isinstance(basis_raw, dict):
            raise ValueError("missing test_basis texts")
        basis_notes = {k: _str(basis_raw, k, "test_basis") for k in BASIS_NOTE_KEYS}
        extra_basis = set(basis_raw) - set(basis_notes)
        if extra_basis:
            raise ValueError(f"unknown test_basis keys in texts: {sorted(extra_basis)}")
        fb = raw.get("fallback_reason", {})
        fallback = ReasonText(
            "", _str(fb, "text", "fallback_reason"), _str(fb, "action", "fallback_reason"), False
        )
        return cls(
            results=results,
            steps=steps,
            outcomes=outcomes,
            repro_expectation=_str(raw, "repro_expectation", "root"),
            reasons=reasons,
            fallback=fallback,
            basis_notes=basis_notes,
        )

    @classmethod
    def load(cls, path: Path) -> VerificationTexts:
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def result(self, result: str) -> ResultText:
        # 未知の結果は「確かめられなかった」として扱う（成功に見せない）
        return self.results.get(result) or self.results[VerificationResult.UNKNOWN.value]

    def reason(self, code: str) -> ReasonText:
        found = self.reasons.get(code)
        if found is not None:
            return found
        return ReasonText(code, self.fallback.text, self.fallback.action, False)

    def basis_note(self, basis: str | None) -> str | None:
        """判定の根拠の注記。注記の無い根拠（none）・記録なし・未知の値は None（推測しない）。"""

        return self.basis_notes.get(basis or "")

    def outcome(self, value: str | None) -> str:
        return self.outcomes.get(value or "", self.outcomes[TestOutcome.UNKNOWN.value])
