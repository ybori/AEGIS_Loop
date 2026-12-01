"""状態・区分の列挙（02-design §4, §5）。

遷移規則は AL-008（Run）、AL-016/017（Finding）、AL-019〜022（Repair）で実装する。
ここでは値の集合だけを定義し、DB の CHECK 制約と共有する。
"""

from __future__ import annotations

from enum import StrEnum


class RunStatus(StrEnum):
    QUEUED = "queued"
    POLICY_CHECK = "policy_check"
    RUNNING = "running"
    NORMALIZING = "normalizing"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELED = "canceled"
    BLOCKED = "blocked"


RUN_TERMINAL: frozenset[RunStatus] = frozenset(
    {
        RunStatus.COMPLETED,
        RunStatus.PARTIAL,
        RunStatus.FAILED,
        RunStatus.CANCELED,
        RunStatus.BLOCKED,
    }
)


class RunTrigger(StrEnum):
    MANUAL = "manual"
    SCHEDULE = "schedule"
    IMPORT = "import"  # 外部の検出結果（SARIF）の取り込み（ADR-020 / AL-044）


class ScannerRunStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    PARTIAL = "partial"
    ERROR = "error"
    NOT_RUN = "not_run"  # 未検査（FR08: 未検査を区別）


class FindingStatus(StrEnum):
    NEW = "new"
    REVIEWED = "reviewed"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    RESOLVED = "resolved"
    REOPENED = "reopened"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class RepairStatus(StrEnum):
    DRAFT = "draft"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    VERIFYING = "verifying"
    VERIFIED = "verified"
    REJECTED = "rejected"
    FAILED = "failed"
    AWAITING_PUBLISH = "awaiting_publish"
    PUBLISHED = "published"


class ApprovalKind(StrEnum):
    AI_SEND = "ai_send"  # AI への送信内容（NFR06）
    PATCH = "patch"  # 差分の適用
    VERIFY = "verify"
    PUBLISH = "publish"


class VerificationResult(StrEnum):
    PASS = "pass"  # noqa: S105 - 状態名であり秘密値ではない
    FAIL = "fail"
    UNKNOWN = "unknown"


class ProjectStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"
    ARCHIVED = "archived"


class Cadence(StrEnum):
    DAILY = "daily"
    WEEKLY = "weekly"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    ERROR = "error"


class ModelRunStatus(StrEnum):
    PENDING = "pending"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BLOCKED = "blocked"


class ControlStatus(StrEnum):
    """FR16: 検査済 / 未検査 / 対象外。適合を意味する値は持たない。"""

    VERIFIED = "verified"
    NOT_VERIFIED = "not_verified"
    NOT_APPLICABLE = "not_applicable"


# Finding の判定遷移（AL-017 / FR09）。レビューで取りうる手動遷移。
FINDING_DECISION_TRANSITIONS: dict[FindingStatus, frozenset[FindingStatus]] = {
    FindingStatus.NEW: frozenset(
        {FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK}
    ),
    FindingStatus.REVIEWED: frozenset(
        {FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK}
    ),
    FindingStatus.REOPENED: frozenset(
        {FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK}
    ),
    FindingStatus.CONFIRMED: frozenset({FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK}),
    FindingStatus.FALSE_POSITIVE: frozenset({FindingStatus.CONFIRMED, FindingStatus.ACCEPTED_RISK}),
    FindingStatus.ACCEPTED_RISK: frozenset({FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE}),
}

# リスク受容は期限が必須（FR09）。期限超過で reviewed に戻す。
DECISIONS_REQUIRING_REASON: frozenset[FindingStatus] = frozenset(
    {FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK}
)
