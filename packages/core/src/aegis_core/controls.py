"""ASVS 等の要件対応表（AL-028 / FR16, T16）。

要件ごとに「検査済 / 未検査 / 対象外」を表示する。適合は主張しない。
分類（Category）に紐づく指摘が1件でもあれば「検査済（指摘あり/なし）」、対応する検査が
実行されていなければ「未検査」。要件の充足は判定しない。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .scanning import Category
from .states import ControlStatus


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    categories: frozenset[Category]


@dataclass(frozen=True)
class ControlStandard:
    standard: str
    version: str
    controls: tuple[Control, ...]

    @classmethod
    def load(cls, path: Path) -> ControlStandard:
        raw = json.loads(path.read_text(encoding="utf-8"))
        controls = tuple(
            Control(
                id=c["id"],
                title=c["title"],
                categories=frozenset(Category(x) for x in c.get("maps_categories", [])),
            )
            for c in raw["controls"]
        )
        return cls(standard=raw["standard"], version=raw["version"], controls=controls)


@dataclass(frozen=True)
class ControlResult:
    control_id: str
    title: str
    status: ControlStatus
    detail: str


def evaluate_controls(
    standard: ControlStandard,
    *,
    scanned_categories: frozenset[Category],
    categories_with_findings: frozenset[Category],
) -> list[ControlResult]:
    """各要件の検査状態を返す。適合判定はしない（FR16）。

    - 要件に紐づく分類の検査がどれも実行されていなければ not_verified（未検査）。
    - 実行済みなら verified（＝「この観点を検査した」。合格の意味ではない）。
      detail に指摘の有無を書く。
    - 紐づく分類が無い要件は not_applicable。
    """

    results: list[ControlResult] = []
    for c in standard.controls:
        if not c.categories:
            results.append(
                ControlResult(c.id, c.title, ControlStatus.NOT_APPLICABLE, "対象分類なし")
            )
            continue
        if not (c.categories & scanned_categories):
            results.append(ControlResult(c.id, c.title, ControlStatus.NOT_VERIFIED, "未検査"))
            continue
        has_findings = bool(c.categories & categories_with_findings)
        detail = (
            "検査済（この観点で指摘あり）"
            if has_findings
            else "検査済（この観点で指摘なし。合格の意味ではない）"
        )
        results.append(ControlResult(c.id, c.title, ControlStatus.VERIFIED, detail))
    return results
