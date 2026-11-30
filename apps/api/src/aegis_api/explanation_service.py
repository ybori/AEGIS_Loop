"""Finding に説明テンプレートを適用する（AL-017/AL-025 / FR17, ADR-011）。"""

from __future__ import annotations

from aegis_core.explanations import ExplanationLibrary, RenderedExplanation
from aegis_core.scanning import Category

from .db.models import Finding


def render_for_finding(finding: Finding, lib: ExplanationLibrary) -> RenderedExplanation:
    category = (
        Category(finding.category)
        if finding.category in Category._value2member_map_
        else Category.OTHER
    )
    rule_id = finding.explanation_rule_id or ""
    return lib.render(rule_id, category)
