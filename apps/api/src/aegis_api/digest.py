"""週刊まとめ（AL-033 / FR18, NFR14）。

期間（既定 7 日）ごとに「今週の要対応 / 今週直ったこと / まだ分からないこと」を集計し、
平易な文章で出す。数値は DB と一致し、未検査・不完全・失敗・境界未確認で未実施の検査を
「まだ分からないこと」に必ず含める。説明テンプレート（ADR-011）の見出しを使う。
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_core.explanations import ExplanationLibrary
from aegis_core.scanning import Category
from aegis_core.states import FindingStatus, RepairStatus, ScannerRunStatus

from .db.models import Finding, Repair, ScannerRun
from .reporting import DYNAMIC_TESTING_NOT_PERFORMED

OPEN_STATUSES = (
    FindingStatus.NEW.value,
    FindingStatus.REVIEWED.value,
    FindingStatus.CONFIRMED.value,
    FindingStatus.REOPENED.value,
)


@dataclass(frozen=True)
class DigestItem:
    headline: str
    category_label: str
    severity: str


@dataclass(frozen=True)
class WeeklyDigest:
    period_start: str
    period_end: str
    needs_action: list[DigestItem]
    fixed: list[DigestItem]
    unknowns: list[str]
    headline: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _item(finding: Finding, lib: ExplanationLibrary) -> DigestItem:
    cat = (
        Category(finding.category)
        if finding.category in Category._value2member_map_
        else Category.OTHER
    )
    exp = lib.render(finding.explanation_rule_id or "", cat)
    return DigestItem(
        headline=exp.headline, category_label=exp.category_label, severity=finding.severity
    )


def build_weekly_digest(
    db: Session,
    *,
    now: datetime,
    lib: ExplanationLibrary,
    days: int = 7,
) -> WeeklyDigest:
    start = now - timedelta(days=days)

    needs = [
        _item(f, lib)
        for f in db.scalars(
            select(Finding).where(Finding.status.in_(OPEN_STATUSES)).order_by(Finding.severity)
        )
    ]
    fixed = [
        _item(db.get(Finding, r.finding_id), lib)  # type: ignore[arg-type]
        for r in db.scalars(
            select(Repair).where(
                Repair.status.in_((RepairStatus.VERIFIED.value, RepairStatus.PUBLISHED.value)),
                Repair.created_at >= start,
            )
        )
        if db.get(Finding, r.finding_id) is not None
    ]

    unknowns: list[str] = []
    for sr in db.scalars(
        select(ScannerRun).where(
            ScannerRun.status.in_(
                (
                    ScannerRunStatus.PARTIAL.value,
                    ScannerRunStatus.ERROR.value,
                    ScannerRunStatus.NOT_RUN.value,
                )
            )
        )
    ):
        label = {
            ScannerRunStatus.PARTIAL.value: "一部のみ確認（partial）",
            ScannerRunStatus.ERROR.value: "失敗（error）",
            ScannerRunStatus.NOT_RUN.value: "未実施",
        }[sr.status]
        unknowns.append(f"{sr.scanner}: {label}")
    unknowns.append(DYNAMIC_TESTING_NOT_PERFORMED)

    headline = (
        f"今週のまとめ：要対応 {len(needs)} 件、直ったこと {len(fixed)} 件、"
        f"まだ分からないこと {len(unknowns)} 件"
    )
    return WeeklyDigest(
        period_start=start.isoformat(),
        period_end=now.isoformat(),
        needs_action=needs,
        fixed=fixed,
        unknowns=unknowns,
        headline=headline,
    )


_SEV = {
    "critical": "早めに対応",
    "high": "早めに対応",
    "medium": "確認推奨",
    "low": "低",
    "info": "低",
    "unknown": "影響不明",
}


def render_markdown(digest: WeeklyDigest) -> str:
    lines = [
        f"# {digest.headline}",
        "",
        f"- 期間: {digest.period_start} 〜 {digest.period_end}",
        "",
    ]
    lines.append("## 今週の要対応")
    if digest.needs_action:
        for it in digest.needs_action:
            lines.append(
                f"- **[{_SEV.get(it.severity, it.severity)}] {it.category_label}**: {it.headline}"
            )
    else:
        lines.append("- 確認した範囲では、対応待ちはありません。")
    lines.append("")
    lines.append("## 今週直ったこと")
    if digest.fixed:
        for it in digest.fixed:
            lines.append(f"- {it.category_label}: {it.headline}")
    else:
        lines.append("- （なし）")
    lines.append("")
    lines.append("## まだ分からないこと")
    for u in digest.unknowns:
        lines.append(f"- {u}")
    return "\n".join(lines) + "\n"
