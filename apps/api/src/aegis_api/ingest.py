"""検査結果の正規化・取り込み（AL-016 / FR08, T08）。

アダプターの ScannerResult を DB に取り込む。方針:
- 指紋（project + ルール名前空間 + ルール + 正規化相対パス + 安定位置）で Finding を一意化。
- 同じ観測が再登場したら Finding を統合し出現履歴(Observation)を追加保持する。
  検出されなくなっても Finding を消さない（02-design §8）。
- ツール間の同一性は自動統合しない（別ツールの指摘は別 Finding）。
- 取り込みは観測の安全性を再検証（AL-010/011）してから行う。
- 相対パスはマスクしてから保存する（AL-118 / AL-101 G4-F2）。指紋（重複の統合）と、取り込み・
  再検証での突き合わせは、保存前の元のパスでメモリ上で行うため、マスクしても変わらない。
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_adapters.base import assert_observation_safe
from aegis_core.redaction import redact_path
from aegis_core.scanning import Observation, ScannerResult
from aegis_core.states import FindingStatus

from .db.models import Finding, ScannerRun

EXTERNAL_PREFIX = "external:"


def explanation_key(rule_namespace: str, rule_id: str) -> str:
    """説明テンプレートの引き当てキー。

    外部の取り込み（ADR-020）は、AEGIS 固定のテンプレート（``aegis.*``・``bandit.*``・
    Gitleaks のルール名など）と同じ ID を名乗っても AEGIS の説明を借りられないよう、
    名前空間付きのキーにする（該当テンプレートが無ければ「説明がまだ用意されていない」）。
    """

    if rule_namespace.startswith(EXTERNAL_PREFIX):
        return f"{rule_namespace}/{rule_id}"
    return rule_id


def _upsert_finding(
    db: Session, project_id: uuid.UUID, rule_namespace: str, obs: Observation, now: datetime
) -> tuple[Finding, bool]:
    fp = obs.fingerprint(str(project_id), rule_namespace)
    existing = db.scalar(
        select(Finding).where(Finding.project_id == project_id, Finding.fingerprint == fp)
    )
    if existing is not None:
        existing.last_seen = now
        # 重大度/確度は「最も高い」を保持（弱める方向に自動更新しない）
        existing.severity = _max_severity(existing.severity, obs.severity.value)
        # 解決済みが再観測されたら reopened に戻す
        if existing.status == FindingStatus.RESOLVED.value:
            existing.status = FindingStatus.REOPENED.value
        return existing, False
    finding = Finding(
        project_id=project_id,
        fingerprint=fp,
        category=obs.category.value,
        severity=obs.severity.value,
        confidence=obs.confidence.value,
        status=FindingStatus.NEW.value,
        first_seen=now,
        last_seen=now,
        explanation_rule_id=explanation_key(rule_namespace, obs.rule_id),
    )
    db.add(finding)
    db.flush()
    return finding, True


_SEV_ORDER = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def _max_severity(a: str, b: str) -> str:
    return a if _SEV_ORDER.get(a, 0) >= _SEV_ORDER.get(b, 0) else b


def ingest_result(
    db: Session, *, run_id: uuid.UUID, project_id: uuid.UUID, result: ScannerResult, now: datetime
) -> ScannerRun:
    """1 つのスキャナー結果を取り込み、ScannerRun と Finding/Observation を記録する。"""

    scanner_run = ScannerRun(
        run_id=run_id,
        scanner=result.scanner,
        version=result.version,
        rules_digest=result.rules_digest,
        status=result.status.value,
        duration_ms=result.duration_ms,
    )
    if result.db_updated_at is not None:
        scanner_run.db_updated_at = _parse_iso(result.db_updated_at)
    db.add(scanner_run)
    db.flush()

    from .db.models import Observation as ObsRow

    for obs in result.observations:
        assert_observation_safe(obs)  # 多重防御（AL-010/011）
        finding, _ = _upsert_finding(db, project_id, result.rule_namespace, obs, now)
        # 出現履歴として常に 1 行追加（統合しても履歴は残す）
        db.add(
            ObsRow(
                finding_id=finding.id,
                scanner_run_id=scanner_run.id,
                rule_id=obs.rule_id,
                relative_path=stored_path(obs.relative_path),
                line=obs.line,
                safe_summary=obs.safe_summary,
                evidence_digest=obs.evidence_digest,
                observed_at=now,
            )
        )
    return scanner_run


# observations.relative_path の長さの上限（DB の制約と同じ）
_MAX_PATH = 4096
_PATH_TOO_LONG = "[REDACTED:path]"


def stored_path(relative_path: str) -> str:
    """DB に保存する相対パス。秘密らしい部分を区切りごとに伏せる（AL-118 / G4-F2）。

    ファイル名・ディレクトリ名にトークン等があっても、原文を DB（とバックアップ）に残さない。
    伏せた結果が上限を超えたら固定の文字列にする（原文に戻さない）。
    """

    masked = redact_path(relative_path)
    return masked if len(masked) <= _MAX_PATH else _PATH_TOO_LONG


def _parse_iso(value: str) -> datetime:
    from datetime import UTC

    v = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(v)
    return dt.astimezone(UTC)
