"""テーブル定義（02-design §5）。

方針:
- 全 ID は UUID、日時は UTC（UTCDateTime）、外部キー有効。
- 状態・区分は aegis_core.states の値に CHECK 制約で限定する。
- 生の秘密情報・HTTP 本文・資格情報を保存する列は持たない。根拠は要約とダイジェストのみ。
- 金額は浮動小数を避け、100 万分の 1 単位の整数（*_micros）で持つ。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from aegis_core.states import (
    ApprovalKind,
    AuditOutcome,
    Cadence,
    Confidence,
    ControlStatus,
    FindingStatus,
    ModelRunStatus,
    ProjectStatus,
    RepairStatus,
    RunStatus,
    RunTrigger,
    ScannerRunStatus,
    Severity,
    VerificationResult,
)

from .types import UTCDateTime

NAMING = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)


def _in(column: str, enum: type[StrEnum]) -> str:
    values = ", ".join(f"'{v.value}'" for v in enum)
    return f"{column} IN ({values})"


def _hex(column: str, length: int) -> str:
    return f"length({column}) = {length} AND {column} NOT GLOB '*[^0-9a-f]*'"


def _sha(column: str) -> str:
    return _hex(column, 64)


def _id() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


def _fk(target: str, *, nullable: bool = False) -> Mapped[uuid.UUID]:
    return mapped_column(
        Uuid, ForeignKey(target, ondelete="RESTRICT"), nullable=nullable, index=True
    )


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint(_in("status", ProjectStatus), name="status"),
        CheckConstraint("length(name) BETWEEN 1 AND 200", name="name_len"),
        CheckConstraint("length(root_ref) BETWEEN 1 AND 4096", name="root_ref_len"),
        CheckConstraint(
            "registered_commit_sha IS NULL OR (" + _hex("registered_commit_sha", 40) + ")",
            name="registered_sha",
        ),
        UniqueConstraint("root_ref"),
    )

    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(200))
    # 許可ルートからの正規化済み参照（検証は AL-006）
    root_ref: Mapped[str] = mapped_column(String(4096))
    owner_attested_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    # 登録時点の HEAD（AL-006 / FR01）。0003 で追加
    registered_commit_sha: Mapped[str | None] = mapped_column(String(40))
    display_path: Mapped[str | None] = mapped_column(String(4096))
    status: Mapped[str] = mapped_column(String(16), default=ProjectStatus.ACTIVE.value)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())


class Policy(Base):
    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("project_id", "version"),
        CheckConstraint("version >= 1", name="version_pos"),
        CheckConstraint("max_runtime_sec BETWEEN 1 AND 86400", name="runtime_range"),
        CheckConstraint(
            "max_ai_cost_micros IS NULL OR max_ai_cost_micros >= 0", name="ai_cost_nonneg"
        ),
        CheckConstraint(_sha("digest"), name="digest_sha256"),
        CheckConstraint("json_valid(allowed_operations)", name="ops_json"),
        CheckConstraint("ai_enabled IN (0, 1)", name="ai_enabled_bool"),
    )

    id: Mapped[uuid.UUID] = _id()
    project_id: Mapped[uuid.UUID] = _fk("projects.id")
    version: Mapped[int] = mapped_column(Integer)
    allowed_profile: Mapped[str] = mapped_column(String(100))
    # 02-design に追加: 許可操作（aegis_core.safety.Operation の JSON 配列）。ADR-010
    allowed_operations: Mapped[str] = mapped_column(Text, default="[]")
    # 期限なしの許可は認めない（FR02）
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    # 02-design に追加: 取消時刻。ADR-010
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    max_runtime_sec: Mapped[int] = mapped_column(Integer, default=1800)
    ai_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    max_ai_cost_micros: Mapped[int | None] = mapped_column(Integer)
    digest: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())


class Run(Base):
    __tablename__ = "runs"
    __table_args__ = (
        UniqueConstraint("idempotency_key"),
        CheckConstraint(_in("status", RunStatus), name="status"),
        CheckConstraint(_in("trigger", RunTrigger), name="trigger"),
        CheckConstraint(_hex("commit_sha", 40), name="commit_sha"),
        CheckConstraint("length(idempotency_key) BETWEEN 8 AND 200", name="idem_len"),
        CheckConstraint(
            "ended_at IS NULL OR started_at IS NULL OR ended_at >= started_at",
            name="time_order",
        ),
    )

    id: Mapped[uuid.UUID] = _id()
    project_id: Mapped[uuid.UUID] = _fk("projects.id")
    policy_id: Mapped[uuid.UUID] = _fk("policies.id")
    commit_sha: Mapped[str] = mapped_column(String(40))
    trigger: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default=RunStatus.QUEUED.value)
    idempotency_key: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    error_code: Mapped[str | None] = mapped_column(String(64))


class RunLease(Base):
    """run を取り出したワーカーと、その最後の生存の印（AL-117 / T24, NFR03）。

    再起動時の孤児清掃は、この印が期限切れ（または行が無い）の実行中 run だけを倒す。
    runs の終端不変トリガーに触れないよう別表にする。
    """

    __tablename__ = "run_leases"
    __table_args__ = (CheckConstraint("length(worker_id) BETWEEN 8 AND 64", name="worker_len"),)

    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("runs.id", ondelete="RESTRICT"), primary_key=True
    )
    worker_id: Mapped[str] = mapped_column(String(64))
    heartbeat_at: Mapped[datetime] = mapped_column(UTCDateTime())


class ScannerRun(Base):
    __tablename__ = "scanner_runs"
    __table_args__ = (
        UniqueConstraint("run_id", "scanner"),
        CheckConstraint(_in("status", ScannerRunStatus), name="status"),
        CheckConstraint(
            "rules_digest IS NULL OR (" + _sha("rules_digest") + ")", name="rules_digest"
        ),
        CheckConstraint("duration_ms IS NULL OR duration_ms >= 0", name="duration_nonneg"),
    )

    id: Mapped[uuid.UUID] = _id()
    run_id: Mapped[uuid.UUID] = _fk("runs.id")
    scanner: Mapped[str] = mapped_column(String(50))
    version: Mapped[str | None] = mapped_column(String(50))
    rules_digest: Mapped[str | None] = mapped_column(String(64))
    # Trivy 等の脆弱性 DB の更新時刻（FR05/T05: 鮮度記録）
    db_updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    status: Mapped[str] = mapped_column(String(16), default=ScannerRunStatus.PENDING.value)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    artifact_id: Mapped[uuid.UUID | None] = _fk("artifacts.id", nullable=True)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("project_id", "fingerprint"),
        CheckConstraint(_in("status", FindingStatus), name="status"),
        CheckConstraint(_in("severity", Severity), name="severity"),
        CheckConstraint(_in("confidence", Confidence), name="confidence"),
        CheckConstraint(_sha("fingerprint"), name="fingerprint_sha256"),
        CheckConstraint("last_seen >= first_seen", name="seen_order"),
    )

    id: Mapped[uuid.UUID] = _id()
    project_id: Mapped[uuid.UUID] = _fk("projects.id")
    fingerprint: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(16), default=Severity.UNKNOWN.value)
    confidence: Mapped[str] = mapped_column(String(16), default=Confidence.UNKNOWN.value)
    status: Mapped[str] = mapped_column(String(16), default=FindingStatus.NEW.value)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime())
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime())
    # 判定（AL-017 / FR09）。0004 で追加
    decision_reason: Mapped[str | None] = mapped_column(String(1000))
    decided_by: Mapped[str | None] = mapped_column(String(100))
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    # accepted_risk の受容期限。超過で reviewed に戻す
    risk_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    # 説明テンプレートの紐付け（ADR-011）。0004 で追加
    explanation_rule_id: Mapped[str | None] = mapped_column(String(200))


class Observation(Base):
    __tablename__ = "observations"
    __table_args__ = (
        CheckConstraint("line IS NULL OR line >= 1", name="line_pos"),
        # 相対パスのみ（絶対パス・親ディレクトリ参照・バックスラッシュを拒否）
        CheckConstraint(
            "length(relative_path) BETWEEN 1 AND 4096"
            " AND substr(relative_path, 1, 1) <> '/'"
            " AND relative_path <> '..'"
            " AND substr(relative_path, 1, 3) <> '../'"
            " AND instr(relative_path, '/../') = 0"
            " AND substr(relative_path, -3) <> '/..'"
            " AND instr(relative_path, char(92)) = 0",
            name="relative_path",
        ),
        CheckConstraint("length(safe_summary) <= 1000", name="summary_len"),
        CheckConstraint(_sha("evidence_digest"), name="evidence_sha256"),
    )

    id: Mapped[uuid.UUID] = _id()
    finding_id: Mapped[uuid.UUID] = _fk("findings.id")
    scanner_run_id: Mapped[uuid.UUID] = _fk("scanner_runs.id")
    rule_id: Mapped[str] = mapped_column(String(200))
    relative_path: Mapped[str] = mapped_column(String(4096))
    line: Mapped[int | None] = mapped_column(Integer)
    # マスク済み要約のみ（秘密値・コード行・HTTP 本文は入れない。AL-010）
    safe_summary: Mapped[str] = mapped_column(String(1000))
    evidence_digest: Mapped[str] = mapped_column(String(64))
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime())


class Repair(Base):
    __tablename__ = "repairs"
    __table_args__ = (
        CheckConstraint(_in("status", RepairStatus), name="status"),
        CheckConstraint(_hex("base_sha", 40), name="base_sha"),
        CheckConstraint("patch_digest IS NULL OR (" + _sha("patch_digest") + ")", name="patch"),
        CheckConstraint("send_digest IS NULL OR (" + _sha("send_digest") + ")", name="send_digest"),
    )

    id: Mapped[uuid.UUID] = _id()
    finding_id: Mapped[uuid.UUID] = _fk("findings.id")
    base_sha: Mapped[str] = mapped_column(String(40))
    patch_artifact_id: Mapped[uuid.UUID | None] = _fk("artifacts.id", nullable=True)
    patch_digest: Mapped[str | None] = mapped_column(String(64))
    # AI 送信承認が紐付くマスク済み送信内容のダイジェスト（AL-019）。0005 で追加
    send_digest: Mapped[str | None] = mapped_column(String(64))
    rationale: Mapped[str | None] = mapped_column(Text)
    model_ref: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20), default=RepairStatus.DRAFT.value)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (
        CheckConstraint(_in("kind", ApprovalKind), name="kind"),
        CheckConstraint(_sha("subject_digest"), name="subject_sha256"),
        CheckConstraint(_sha("policy_digest"), name="policy_sha256"),
        CheckConstraint("expires_at IS NULL OR expires_at > created_at", name="expiry_order"),
    )

    id: Mapped[uuid.UUID] = _id()
    repair_id: Mapped[uuid.UUID] = _fk("repairs.id")
    kind: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(100))
    subject_digest: Mapped[str] = mapped_column(String(64))
    policy_digest: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class SendApproval(Base):
    """AI への送信の承認（AL-119 / AL-101 G4-F10, NFR06）。0008 で追加。

    人が確認した送信プレビューの承認を、送るときにサーバーに記録して使い切る。
    1 つの下書き（repair）につき 1 件だけ（repair_id の一意制約）で、
    失敗のあとの再送には新しい下書きと承認が要る。
    subject_digest は送信プレビュー（マスク後の内容と、送信先の全体・モデル）のダイジェスト、
    policy_digest は送るときのポリシー版。expires_at は下書き（プレビュー）の作成からの期限。
    """

    __tablename__ = "send_approvals"
    __table_args__ = (
        UniqueConstraint("repair_id"),
        CheckConstraint(_sha("subject_digest"), name="subject_sha256"),
        CheckConstraint(_sha("policy_digest"), name="policy_sha256"),
        CheckConstraint("expires_at > created_at", name="expiry_order"),
    )

    id: Mapped[uuid.UUID] = _id()
    repair_id: Mapped[uuid.UUID] = _fk("repairs.id")
    actor: Mapped[str] = mapped_column(String(100))
    subject_digest: Mapped[str] = mapped_column(String(64))
    policy_digest: Mapped[str] = mapped_column(String(64))
    provider: Mapped[str] = mapped_column(String(50))
    model: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())


class Verification(Base):
    __tablename__ = "verifications"
    __table_args__ = (
        CheckConstraint(_in("result", VerificationResult), name="result"),
        CheckConstraint(_sha("test_manifest_digest"), name="manifest_sha256"),
        # 元と候補は別の run（別環境）で検査する（FR11）
        CheckConstraint("baseline_run_id <> candidate_run_id", name="distinct_runs"),
    )

    id: Mapped[uuid.UUID] = _id()
    repair_id: Mapped[uuid.UUID] = _fk("repairs.id")
    baseline_run_id: Mapped[uuid.UUID] = _fk("runs.id")
    candidate_run_id: Mapped[uuid.UUID] = _fk("runs.id")
    test_manifest_digest: Mapped[str] = mapped_column(String(64))
    result: Mapped[str] = mapped_column(String(16), default=VerificationResult.UNKNOWN.value)
    reason: Mapped[str | None] = mapped_column(String(1000))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())


class Schedule(Base):
    __tablename__ = "schedules"
    __table_args__ = (
        UniqueConstraint("project_id"),
        CheckConstraint(_in("cadence", Cadence), name="cadence"),
        CheckConstraint("enabled IN (0, 1)", name="enabled_bool"),
    )

    id: Mapped[uuid.UUID] = _id()
    project_id: Mapped[uuid.UUID] = _fk("projects.id")
    cadence: Mapped[str] = mapped_column(String(16))
    timezone: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    next_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class AuditEvent(Base):
    """追記専用（UPDATE/DELETE・既存行の置き換えは DB トリガーで拒否。0001 / 0007）。"""

    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint(_in("outcome", AuditOutcome), name="outcome"),
        CheckConstraint("json_valid(metadata_redacted)", name="metadata_json"),
    )

    id: Mapped[uuid.UUID] = _id()
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(100))
    entity_type: Mapped[str] = mapped_column(String(50))
    entity_id: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16))
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    metadata_redacted: Mapped[str] = mapped_column(Text, default="{}")


class Artifact(Base):
    __tablename__ = "artifacts"
    __table_args__ = (
        UniqueConstraint("sha256"),
        CheckConstraint(_sha("sha256"), name="sha256"),
        CheckConstraint("bytes >= 0", name="bytes_nonneg"),
        # 成果物ディレクトリからの相対パスのみ
        CheckConstraint(
            "length(safe_path) BETWEEN 1 AND 512"
            " AND substr(safe_path, 1, 1) <> '/'"
            " AND instr(safe_path, '..') = 0"
            " AND instr(safe_path, char(92)) = 0",
            name="safe_path",
        ),
    )

    id: Mapped[uuid.UUID] = _id()
    sha256: Mapped[str] = mapped_column(String(64))
    content_type: Mapped[str] = mapped_column(String(100))
    bytes: Mapped[int] = mapped_column(Integer)
    safe_path: Mapped[str] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), index=True)


class ModelRun(Base):
    __tablename__ = "model_runs"
    __table_args__ = (
        CheckConstraint(_in("status", ModelRunStatus), name="status"),
        CheckConstraint("input_tokens >= 0 AND output_tokens >= 0", name="tokens_nonneg"),
        CheckConstraint("cost_estimate_micros >= 0", name="cost_nonneg"),
    )

    id: Mapped[uuid.UUID] = _id()
    repair_id: Mapped[uuid.UUID] = _fk("repairs.id")
    provider: Mapped[str] = mapped_column(String(50))
    model: Mapped[str] = mapped_column(String(100))
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    cost_estimate_micros: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default=ModelRunStatus.PENDING.value)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())


class ControlCheck(Base):
    __tablename__ = "control_checks"
    __table_args__ = (
        UniqueConstraint("run_id", "standard_version", "control_id"),
        CheckConstraint(_in("status", ControlStatus), name="status"),
    )

    id: Mapped[uuid.UUID] = _id()
    run_id: Mapped[uuid.UUID] = _fk("runs.id")
    standard_version: Mapped[str] = mapped_column(String(50))
    control_id: Mapped[str] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(16), default=ControlStatus.NOT_VERIFIED.value)
    evidence_artifact_id: Mapped[uuid.UUID | None] = _fk("artifacts.id", nullable=True)


class LocalCredential(Base):
    """単一利用者のログイン秘密（scrypt ハッシュのみ保存）。AL-005。"""

    __tablename__ = "local_credentials"
    __table_args__ = (
        CheckConstraint("id = 1", name="single_row"),
        CheckConstraint(_hex("salt", 32), name="salt_hex"),
        CheckConstraint(_hex("secret_hash", 64), name="hash_hex"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    salt: Mapped[str] = mapped_column(String(32))
    secret_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())


class AuthSession(Base):
    """ログインセッション。トークンと CSRF トークンは SHA-256 ハッシュのみ保存。AL-005。"""

    __tablename__ = "auth_sessions"
    __table_args__ = (
        UniqueConstraint("token_hash"),
        CheckConstraint(_sha("token_hash"), name="token_sha256"),
        CheckConstraint(_sha("csrf_hash"), name="csrf_sha256"),
        CheckConstraint("expires_at > created_at", name="expiry_order"),
    )

    id: Mapped[uuid.UUID] = _id()
    actor: Mapped[str] = mapped_column(String(100))
    token_hash: Mapped[str] = mapped_column(String(64))
    csrf_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
