"""レポート生成（AL-018 / FR15, FR17, T15, T25）。

run の結果から JSON と Markdown を生成する。方針:
- 4層（いま/次にやること/やったこと/詳細）の順（ADR-011 / NFR14）。
- 対象 SHA・検査範囲・失敗・未検査を必ず含める（T15）。秘密情報は含めない（マスク済みデータのみ）。
- 平易な見出しは説明テンプレートから。断定・煽り語を含めない（NFR13）。
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_core.explanations import ExplanationLibrary
from aegis_core.redaction import redact_text
from aegis_core.scanning import Category
from aegis_core.states import FindingStatus, ScannerRunStatus

from .db.models import Finding, Project, Run, ScannerRun

# AL-078: 動的検査・能動検査を行っていないことの注記（レポートの「既知の制限」と週刊まとめの
# 「まだ分からないこと」に必ず入る）。理由は事実どおり「製品から起動できない」（能動検査は
# ライブラリのみで API・CLI に未配線、ZAP を起動する実行コードは無い）。VM の有無には触れない。
DYNAMIC_TESTING_NOT_PERFORMED = (
    "アプリを実際に動かして確かめる検査（動的検査・能動検査）は、"
    "この版の製品からは起動できないため、行っていません。"
)


@dataclass(frozen=True)
class ScannerSummary:
    scanner: str
    version: str | None
    status: str
    duration_ms: int | None
    db_updated_at: str | None


@dataclass(frozen=True)
class FindingSummary:
    id: str
    category: str
    category_label: str
    severity: str
    status: str
    headline: str


@dataclass(frozen=True)
class Report:
    run_id: str
    project: str
    commit_sha: str
    generated_at: str
    run_status: str
    scanners: list[ScannerSummary]
    findings: list[FindingSummary]
    not_scanned: list[str]  # 未検査・不完全の明示
    limitations: list[str]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _not_scanned(scanner_runs: list[ScannerRun]) -> list[str]:
    out: list[str] = []
    for sr in scanner_runs:
        if sr.status == ScannerRunStatus.NOT_RUN.value:
            out.append(f"{sr.scanner}: 未実施")
        elif sr.status == ScannerRunStatus.PARTIAL.value:
            fresh = f"（DB 鮮度: {sr.db_updated_at}）" if sr.db_updated_at else ""
            out.append(f"{sr.scanner}: 一部のみ（partial）{fresh}")
        elif sr.status == ScannerRunStatus.ERROR.value:
            out.append(f"{sr.scanner}: 失敗（error）")
    return out


def build_report(
    db: Session, *, run_id: uuid.UUID, lib: ExplanationLibrary, now: datetime
) -> Report:
    run = db.get(Run, run_id)
    if run is None:
        raise KeyError("run not found")
    project = db.get(Project, run.project_id)
    scanner_runs = list(db.scalars(select(ScannerRun).where(ScannerRun.run_id == run_id)))
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.project_id == run.project_id)
            .order_by(Finding.severity, Finding.last_seen.desc())
        )
    )
    f_summaries: list[FindingSummary] = []
    for f in findings:
        cat = Category(f.category) if f.category in Category._value2member_map_ else Category.OTHER
        exp = lib.render(f.explanation_rule_id or "", cat)
        f_summaries.append(
            FindingSummary(
                id=str(f.id),
                category=f.category,
                category_label=exp.category_label,
                severity=f.severity,
                status=f.status,
                headline=exp.headline,
            )
        )
    limitations = [
        "この結果は、確認できた範囲のものです。確認できなかった範囲は『未検査』に記載しています。",
        DYNAMIC_TESTING_NOT_PERFORMED,
    ]
    return Report(
        run_id=str(run.id),
        project=project.name if project else "",
        commit_sha=run.commit_sha,
        generated_at=now.isoformat(),
        run_status=run.status,
        scanners=[
            ScannerSummary(
                sr.scanner,
                sr.version,
                sr.status,
                sr.duration_ms,
                sr.db_updated_at.isoformat() if sr.db_updated_at else None,
            )
            for sr in scanner_runs
        ],
        findings=f_summaries,
        not_scanned=_not_scanned(scanner_runs),
        limitations=limitations,
    )


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=False)


_SEV_LABEL = {
    "critical": "早めに対応",
    "high": "早めに対応",
    "medium": "確認推奨",
    "low": "低",
    "info": "低",
    "unknown": "影響不明",
}


def _inline(value: object) -> str:
    """1 行・表セル用に無害化する。改行・制御文字で見出しや行を偽装させない。"""

    text = "" if value is None else str(value)
    return "".join(c if c.isprintable() else " " for c in text).replace("|", "\\|")


def render_markdown(report: Report) -> str:
    open_findings = [
        f
        for f in report.findings
        if f.status
        in (
            FindingStatus.NEW.value,
            FindingStatus.REVIEWED.value,
            FindingStatus.CONFIRMED.value,
            FindingStatus.REOPENED.value,
        )
    ]
    lines: list[str] = []
    lines.append(f"# 検査レポート: {_inline(report.project)}")
    lines.append("")
    lines.append(f"- 対象コミット: `{_inline(report.commit_sha)}`")
    lines.append(f"- 実行状態: {_inline(report.run_status)}")
    lines.append(f"- 生成: {_inline(report.generated_at)}")
    lines.append("")
    lines.append("## 要対応・確認が必要なこと")
    if open_findings:
        for f in open_findings:
            lines.append(
                f"- **[{_SEV_LABEL.get(f.severity, f.severity)}] {f.category_label}**: {f.headline}"
            )
    else:
        lines.append("- 確認した範囲では、対応待ちの指摘はありません。")
    lines.append("")
    lines.append("## まだ分からないこと・未検査")
    if report.not_scanned:
        for n in report.not_scanned:
            lines.append(f"- {n}")
    else:
        lines.append("- （未検査の検査はありません）")
    for lim in report.limitations:
        lines.append(f"- {lim}")
    lines.append("")
    lines.append("## 検査の内訳（詳細）")
    lines.append("")
    lines.append("| 検査 | 版 | 状態 | 所要(ms) | DB鮮度 |")
    lines.append("|---|---|---|---|---|")
    for s in report.scanners:
        dur = s.duration_ms if s.duration_ms is not None else "-"
        fresh = _inline(s.db_updated_at or "-")
        lines.append(
            f"| {_inline(s.scanner)} | {_inline(s.version or '-')} | {_inline(s.status)} "
            f"| {dur} | {fresh} |"
        )
    out = "\n".join(lines) + "\n"
    # 多重防御: レポート全文を再マスク（秘密値がテンプレート経由でも入らないよう）
    return redact_text(out)
