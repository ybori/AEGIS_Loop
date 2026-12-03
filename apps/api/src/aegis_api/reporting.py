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

from .db.models import AuditEvent, Finding, Project, Run, ScannerRun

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

    def to_safe_dict(self) -> dict[str, object]:
        """API で返す JSON。識別子以外の文字列をすべて再マスクする（AL-118 / G4-F6）。

        Markdown（render_markdown）は全文を再マスクする。JSON も同じく多重防御として伏せるが、
        run・指摘の ID（サーバーが作る UUID）・コミット SHA・作成日時はマスクの高エントロピー規則に
        当たって壊れるため、そのまま返す（どれも利用者や対象リポジトリの文字列ではない）。
        """

        return {k: _mask_report_value(v, k) for k, v in self.to_dict().items()}


# JSON のレポートで再マスクしない鍵（サーバーが作る識別子・検証済みの SHA・日時）
_REPORT_ID_KEYS = frozenset({"run_id", "id", "commit_sha", "generated_at"})


def _mask_report_value(value: object, key: str | None) -> object:
    if isinstance(value, str):
        return value if key in _REPORT_ID_KEYS else redact_text(value)
    if isinstance(value, dict):
        return {k: _mask_report_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_report_value(v, None) for v in value]
    return value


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


# スナップショットで書き出せなかった理由（snapshot.py の記録）の平易な言い換え
_GAP_LABELS = {
    "unrepresentable_filename": "名前を UTF-8 として読めないファイル",
    "file too large": "大きすぎるファイル",
    "snapshot size limit": "合計サイズの上限を超えた分のファイル",
    "submodule": "サブモジュール",
    "unsafe path": "安全でない場所を指すファイル",
    # AL-098: 書き出したが、Python が UTF-8 以外の宣言に従って読むため検査の結果を信頼できない
    "non_utf8_encoding": (
        "UTF-8 以外の符号化の宣言（# -*- coding: … -*-）を持つ Python のファイル"
        "（検査器が読んだ内容と、Python が実行する内容が食い違うおそれがある）"
    ),
    # AL-099（AL-094 F2）
    "non_canonical_path": (
        "名前の前後の空白・バックスラッシュ等のため、書き出すと別の名前になってしまうファイル"
    ),
    "path_collision": "書き出すと別のファイルと同じ場所になってしまうファイル（名前の重複）",
}


def _snapshot_gaps(db: Session, run: Run) -> list[str]:
    """書き出せなかった（＝どの検査器にも渡していない）ファイルを未検査として示す（AL-081）。

    理由と件数は scan_worker が終端の遷移の監査（coverage_gaps）に残す。監査に無い古い run でも
    error_code が snapshot_incomplete なら、理由を付けずに未検査であることだけは示す。
    """

    counts: list[str] = []
    for ev in db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run.id)
        )
    ):
        try:
            meta = json.loads(ev.metadata_redacted)
        except ValueError:
            continue
        gaps = meta.get("coverage_gaps") if isinstance(meta, dict) else None
        if isinstance(gaps, list):
            counts = [g for g in gaps if isinstance(g, str)]
    if not counts and run.error_code != "snapshot_incomplete":
        return []
    parts = []
    for item in counts:
        reason, _, n = item.rpartition(":")
        label = _GAP_LABELS.get(reason, "その他の理由で書き出せなかったもの")
        parts.append(f"{label} {n} 件")
    detail = f"（{'、'.join(parts)}）" if parts else ""
    return [
        f"対象のコミット: 一部のファイルを検査に含められませんでした{detail}。その分は未検査です。"
    ]


# 検査器が黙って飛ばした理由（aegis_adapters.coverage の固定の語）の平易な言い換え（AL-085）
_SCANNER_GAP_LABELS = {
    "excluded_by_default": "検査器の既定の除外（tests/・vendor/・build/ 等）に当たるファイル",
    "too_large": "大きすぎるため検査器が飛ばしたファイル",
    "other": "検査したと報告されなかったファイル",
    # AL-092（Gitleaks）
    "archive": (
        "名前から圧縮ファイルと見なされ検査器が開かなかったファイル"
        "（名前に .zip・.gz・.br・.tar 等を含む）"
    ),
    "binary": "先頭の内容から文書・実行形式等のバイナリと見なされ検査器が飛ばしたファイル",
    "control_file": (
        "検査器の結果を変えうる設定・除外ファイル（最上位の .gitleaksignore・.gitleaks.toml）"
    ),
    # AL-092（Trivy）
    "unsupported_name": "検査器が読まない名前の依存定義ファイル（requirements-dev.txt 等）",
    "not_parsed": (
        "検査器が依存として読んだと報告しなかった依存定義ファイル（解析できない・版の固定が無い等）"
    ),
    # AL-099（AL-094 F3・F4・I5・I6）
    "long_line": (
        "検査器の読み込みの区切りが行の途中に来るファイル"
        "（改行の無い長い行・空行の無い大きなファイル。区切りをまたぐ値を検出できない）"
    ),
    "wide_encoding": "UTF-16・UTF-32 で書かれたテキストファイル（検査器の規則が当たらない）",
    "include_not_followed": (
        "requirements の -r・-c で読み込まれるが、検査器が読まない依存定義ファイル"
    ),
    "nonstandard_python_name": (
        "Python のコードだが検査器が Python と見なさない名前のファイル"
        "（.pyw・.py3・.PY・拡張子の無いシバンの実行ファイル等）"
    ),
    # AL-121（G6-F1・G7-F7・G6-F3）
    "withheld_control_file": (
        "検査器の設定・除外ファイルの名前のため、検査に渡さなかったファイル"
        "（.gitleaksignore・.semgrepignore・trivy.yaml 等。どの階層でも。中身の秘密情報は未確認）"
    ),
    "no_lockfile": (
        "依存を定義しているが、その依存が同じ場所の検査器が読むロックファイルに無いファイル"
        "（pyproject.toml・setup.py・Pipfile・package.json・build.gradle・*.csproj・*.gemspec 等。"
        "依存の脆弱性は未確認）"
    ),
    # AL-121 再レビュー（R4-N2）
    "unpinned_dependency": (
        "版を == で固定していないため、検査器が脆弱性と照合しなかった依存の指定"
        "（requirements.txt の範囲・URL・VCS・-e 等の行。件数は行の数）"
    ),
    "dev_dependency": (
        "開発用等の依存（devDependencies・require-dev・dev グループ・dev-dependencies 等）を"
        "定義しているファイル。ロックファイルにあっても検査器の固定の設定では照合しない"
    ),
    # AL-121 再々レビュー（N1・N2・N3）
    "sbom_only": (
        "依存を定義しているが、検査器が脆弱性と照合しない形式のファイル"
        "（conda の environment.yml・environment.yaml。版を固定していても照合しない。"
        "依存の脆弱性は未確認）"
    ),
    "unverified_manifest": (
        "検査器が読んだが、全ての依存が照合されたかを確かめられない依存定義ファイル"
        "（pip と行の区切りがずれる requirements.txt・変数の版や親の POM のある pom.xml・"
        "ローカルの replace のある go.mod 等）"
    ),
}


def _scanner_gaps(db: Session, run: Run) -> list[str]:
    """検査器が黙って飛ばしたファイルを、検査器ごとに理由と件数つきで未検査として示す（AL-085）。

    理由と件数は scan_worker が終端の遷移の監査（scanner_coverage_gaps）に残す。
    """

    items: list[str] = []
    for ev in db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run.id)
        )
    ):
        try:
            meta = json.loads(ev.metadata_redacted)
        except ValueError:
            continue
        gaps = meta.get("scanner_coverage_gaps") if isinstance(meta, dict) else None
        if isinstance(gaps, list):
            items = [g for g in gaps if isinstance(g, str)]
    by_scanner: dict[str, list[str]] = {}
    for item in items:
        scanner, _, rest = item.partition(":")
        reason, _, n = rest.rpartition(":")
        label = _SCANNER_GAP_LABELS.get(reason, _SCANNER_GAP_LABELS["other"])
        by_scanner.setdefault(scanner, []).append(f"{label} {n} 件")
    return [
        f"{scanner}: 検査できなかったファイルがあります（{'、'.join(parts)}）。その分は未検査です。"
        for scanner, parts in by_scanner.items()
    ]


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
        not_scanned=(_snapshot_gaps(db, run) + _not_scanned(scanner_runs) + _scanner_gaps(db, run)),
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
