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


def finding_source(finding: Finding) -> tuple[str, str | None]:
    """指摘の出どころ（ADR-020 §2）: ("aegis", None) か ("external", <取り込み元の名前>)。

    外部の取り込みは説明キーが ``external:<名前>/<ルール>`` になる（ingest.explanation_key）。
    取り込み元の名前は英数字と ``-_.`` だけ（``/`` を含まない）ので、最初の ``/`` で切る。
    """

    key = finding.explanation_rule_id or ""
    prefix = "external:"
    if key.startswith(prefix):
        name = key[len(prefix) :].split("/", 1)[0]
        return "external", name or None
    return "aegis", None
