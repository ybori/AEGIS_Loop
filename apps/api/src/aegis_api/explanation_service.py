"""Finding に説明テンプレートを適用する（AL-017/AL-025 / FR17, ADR-011）。"""

from __future__ import annotations

from dataclasses import replace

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
    rendered = lib.render(rule_id, category)
    source, name = finding_source(finding)
    if source == "external" and not rendered.registered:
        # 外部の指摘は説明テンプレートが無いのが普通。推測で書かず（ADR-011）、
        # 出どころ・分類・取り込み元が付けた種類名だけを示す（AL-046）。
        kind = rule_id.split("/", 1)[1] if "/" in rule_id else rule_id
        return replace(
            rendered,
            headline=f"外部の検査（{name or '不明'}）が報告した問題（{rendered.category_label}）",
            lead=(
                f"取り込み元が付けた種類名は「{kind}」です。AEGIS にはこの種類の平易な説明が"
                "まだ登録されていません。取り込み元の報告と詳細を見て対応してください。"
            ),
        )
    return rendered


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
