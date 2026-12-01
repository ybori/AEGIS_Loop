"""initial schema（AL-004, 02-design §5）

自動生成後にレビューし、トリガーを追加。適用済みマイグレーションは変更しない。

Revision ID: 0001
Revises:
Create Date: 2026-11-30 05:02:35.504647
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import aegis_api.db.types

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# 定義時点の値を固定で埋め込む（後から列挙を変えても既存マイグレーションは変わらない）
_TRIGGERS = {
    # NFR07: 監査記録はアプリ経由では追記のみ
    "trg_audit_events_no_update": (
        "CREATE TRIGGER trg_audit_events_no_update BEFORE UPDATE ON audit_events "
        "BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END"
    ),
    "trg_audit_events_no_delete": (
        "CREATE TRIGGER trg_audit_events_no_delete BEFORE DELETE ON audit_events "
        "BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END"
    ),
    # 02-design §4: Run の終端状態は変更不可（遷移規則本体は AL-008）
    "trg_runs_terminal_immutable": (
        "CREATE TRIGGER trg_runs_terminal_immutable BEFORE UPDATE ON runs "
        "WHEN OLD.status IN ('blocked', 'canceled', 'completed', 'failed', 'partial') "
        "BEGIN SELECT RAISE(ABORT, 'terminal run is immutable'); END"
    ),
}


def upgrade() -> None:
    op.create_table(
        "artifacts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("content_type", sa.String(length=100), nullable=False),
        sa.Column("bytes", sa.Integer(), nullable=False),
        sa.Column("safe_path", sa.String(length=512), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("expires_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.CheckConstraint(
            "length(safe_path) BETWEEN 1 AND 512 AND substr(safe_path, 1, 1) <> '/' AND instr(safe_path, '..') = 0 AND instr(safe_path, char(92)) = 0",
            name=op.f("ck_artifacts_safe_path"),
        ),
        sa.CheckConstraint(
            "length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_artifacts_sha256"),
        ),
        sa.CheckConstraint("bytes >= 0", name=op.f("ck_artifacts_bytes_nonneg")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_artifacts")),
        sa.UniqueConstraint("sha256", name=op.f("uq_artifacts_sha256")),
    )
    with op.batch_alter_table("artifacts", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_artifacts_expires_at"), ["expires_at"], unique=False)

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("actor", sa.String(length=100), nullable=False),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("entity_type", sa.String(length=50), nullable=False),
        sa.Column("entity_id", sa.String(length=64), nullable=True),
        sa.Column("outcome", sa.String(length=16), nullable=False),
        sa.Column("timestamp", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("metadata_redacted", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "outcome IN ('success', 'denied', 'error')", name=op.f("ck_audit_events_outcome")
        ),
        sa.CheckConstraint(
            "json_valid(metadata_redacted)", name=op.f("ck_audit_events_metadata_json")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_events")),
    )
    with op.batch_alter_table("audit_events", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_audit_events_timestamp"), ["timestamp"], unique=False)

    op.create_table(
        "projects",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("root_ref", sa.String(length=4096), nullable=False),
        sa.Column("owner_attested_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "status IN ('active', 'disabled', 'archived')", name=op.f("ck_projects_status")
        ),
        sa.CheckConstraint("length(name) BETWEEN 1 AND 200", name=op.f("ck_projects_name_len")),
        sa.CheckConstraint(
            "length(root_ref) BETWEEN 1 AND 4096", name=op.f("ck_projects_root_ref_len")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_projects")),
        sa.UniqueConstraint("root_ref", name=op.f("uq_projects_root_ref")),
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("first_seen", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("last_seen", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "confidence IN ('high', 'medium', 'low', 'unknown')",
            name=op.f("ck_findings_confidence"),
        ),
        sa.CheckConstraint(
            "length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_findings_fingerprint_sha256"),
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name=op.f("ck_findings_severity"),
        ),
        sa.CheckConstraint(
            "status IN ('new', 'reviewed', 'confirmed', 'false_positive', 'accepted_risk', 'resolved', 'reopened')",
            name=op.f("ck_findings_status"),
        ),
        sa.CheckConstraint("last_seen >= first_seen", name=op.f("ck_findings_seen_order")),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name=op.f("fk_findings_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
        sa.UniqueConstraint(
            "project_id", "fingerprint", name=op.f("uq_findings_project_id_fingerprint")
        ),
    )
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_findings_project_id"), ["project_id"], unique=False)

    op.create_table(
        "policies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("allowed_profile", sa.String(length=100), nullable=False),
        sa.Column("allowed_operations", sa.Text(), nullable=False),
        sa.Column("expires_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("revoked_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.Column("max_runtime_sec", sa.Integer(), nullable=False),
        sa.Column("ai_enabled", sa.Boolean(), nullable=False),
        sa.Column("max_ai_cost_micros", sa.Integer(), nullable=True),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_policies_digest_sha256"),
        ),
        sa.CheckConstraint("ai_enabled IN (0, 1)", name=op.f("ck_policies_ai_enabled_bool")),
        sa.CheckConstraint("json_valid(allowed_operations)", name=op.f("ck_policies_ops_json")),
        sa.CheckConstraint(
            "max_ai_cost_micros IS NULL OR max_ai_cost_micros >= 0",
            name=op.f("ck_policies_ai_cost_nonneg"),
        ),
        sa.CheckConstraint(
            "max_runtime_sec BETWEEN 1 AND 86400", name=op.f("ck_policies_runtime_range")
        ),
        sa.CheckConstraint("version >= 1", name=op.f("ck_policies_version_pos")),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name=op.f("fk_policies_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policies")),
        sa.UniqueConstraint("project_id", "version", name=op.f("uq_policies_project_id_version")),
    )
    with op.batch_alter_table("policies", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_policies_project_id"), ["project_id"], unique=False)

    op.create_table(
        "schedules",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("cadence", sa.String(length=16), nullable=False),
        sa.Column("timezone", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("next_run_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.CheckConstraint("cadence IN ('daily', 'weekly')", name=op.f("ck_schedules_cadence")),
        sa.CheckConstraint("enabled IN (0, 1)", name=op.f("ck_schedules_enabled_bool")),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name=op.f("fk_schedules_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_schedules")),
        sa.UniqueConstraint("project_id", name=op.f("uq_schedules_project_id")),
    )
    with op.batch_alter_table("schedules", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_schedules_project_id"), ["project_id"], unique=False)

    op.create_table(
        "repairs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("base_sha", sa.String(length=40), nullable=False),
        sa.Column("patch_artifact_id", sa.Uuid(), nullable=True),
        sa.Column("patch_digest", sa.String(length=64), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("model_ref", sa.String(length=200), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "length(base_sha) = 40 AND base_sha NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_repairs_base_sha"),
        ),
        sa.CheckConstraint(
            "patch_digest IS NULL OR (length(patch_digest) = 64 AND patch_digest NOT GLOB '*[^0-9a-f]*')",
            name=op.f("ck_repairs_patch"),
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'awaiting_approval', 'approved', 'verifying', 'verified', 'rejected', 'failed', 'awaiting_publish', 'published')",
            name=op.f("ck_repairs_status"),
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_repairs_finding_id_findings"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["patch_artifact_id"],
            ["artifacts.id"],
            name=op.f("fk_repairs_patch_artifact_id_artifacts"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_repairs")),
    )
    with op.batch_alter_table("repairs", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_repairs_finding_id"), ["finding_id"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_repairs_patch_artifact_id"), ["patch_artifact_id"], unique=False
        )

    op.create_table(
        "runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("policy_id", sa.Uuid(), nullable=False),
        sa.Column("commit_sha", sa.String(length=40), nullable=False),
        sa.Column("trigger", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("idempotency_key", sa.String(length=200), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("started_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.Column("ended_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "length(commit_sha) = 40 AND commit_sha NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_runs_commit_sha"),
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'policy_check', 'running', 'normalizing', 'completed', 'partial', 'failed', 'canceled', 'blocked')",
            name=op.f("ck_runs_status"),
        ),
        sa.CheckConstraint("trigger IN ('manual', 'schedule')", name=op.f("ck_runs_trigger")),
        sa.CheckConstraint(
            "ended_at IS NULL OR started_at IS NULL OR ended_at >= started_at",
            name=op.f("ck_runs_time_order"),
        ),
        sa.CheckConstraint(
            "length(idempotency_key) BETWEEN 8 AND 200", name=op.f("ck_runs_idem_len")
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["policies.id"],
            name=op.f("fk_runs_policy_id_policies"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name=op.f("fk_runs_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_runs")),
        sa.UniqueConstraint("idempotency_key", name=op.f("uq_runs_idempotency_key")),
    )
    with op.batch_alter_table("runs", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_runs_policy_id"), ["policy_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_runs_project_id"), ["project_id"], unique=False)

    op.create_table(
        "approvals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("repair_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("actor", sa.String(length=100), nullable=False),
        sa.Column("subject_digest", sa.String(length=64), nullable=False),
        sa.Column("policy_digest", sa.String(length=64), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.Column("expires_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.CheckConstraint(
            "kind IN ('ai_send', 'patch', 'verify', 'publish')", name=op.f("ck_approvals_kind")
        ),
        sa.CheckConstraint(
            "length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_approvals_policy_sha256"),
        ),
        sa.CheckConstraint(
            "length(subject_digest) = 64 AND subject_digest NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_approvals_subject_sha256"),
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > created_at", name=op.f("ck_approvals_expiry_order")
        ),
        sa.ForeignKeyConstraint(
            ["repair_id"],
            ["repairs.id"],
            name=op.f("fk_approvals_repair_id_repairs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approvals")),
    )
    with op.batch_alter_table("approvals", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_approvals_repair_id"), ["repair_id"], unique=False)

    op.create_table(
        "control_checks",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("standard_version", sa.String(length=50), nullable=False),
        sa.Column("control_id", sa.String(length=50), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("evidence_artifact_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "status IN ('verified', 'not_verified', 'not_applicable')",
            name=op.f("ck_control_checks_status"),
        ),
        sa.ForeignKeyConstraint(
            ["evidence_artifact_id"],
            ["artifacts.id"],
            name=op.f("fk_control_checks_evidence_artifact_id_artifacts"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"], ["runs.id"], name=op.f("fk_control_checks_run_id_runs"), ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_control_checks")),
        sa.UniqueConstraint(
            "run_id",
            "standard_version",
            "control_id",
            name=op.f("uq_control_checks_run_id_standard_version_control_id"),
        ),
    )
    with op.batch_alter_table("control_checks", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_control_checks_evidence_artifact_id"),
            ["evidence_artifact_id"],
            unique=False,
        )
        batch_op.create_index(batch_op.f("ix_control_checks_run_id"), ["run_id"], unique=False)

    op.create_table(
        "model_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("repair_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(length=50), nullable=False),
        sa.Column("model", sa.String(length=100), nullable=False),
        sa.Column("input_tokens", sa.Integer(), nullable=False),
        sa.Column("output_tokens", sa.Integer(), nullable=False),
        sa.Column("cost_estimate_micros", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'succeeded', 'failed', 'blocked')",
            name=op.f("ck_model_runs_status"),
        ),
        sa.CheckConstraint("cost_estimate_micros >= 0", name=op.f("ck_model_runs_cost_nonneg")),
        sa.CheckConstraint(
            "input_tokens >= 0 AND output_tokens >= 0", name=op.f("ck_model_runs_tokens_nonneg")
        ),
        sa.ForeignKeyConstraint(
            ["repair_id"],
            ["repairs.id"],
            name=op.f("fk_model_runs_repair_id_repairs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_model_runs")),
    )
    with op.batch_alter_table("model_runs", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_model_runs_repair_id"), ["repair_id"], unique=False)

    op.create_table(
        "scanner_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("scanner", sa.String(length=50), nullable=False),
        sa.Column("version", sa.String(length=50), nullable=True),
        sa.Column("rules_digest", sa.String(length=64), nullable=True),
        sa.Column("db_updated_at", aegis_api.db.types.UTCDateTime(length=27), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("artifact_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "rules_digest IS NULL OR (length(rules_digest) = 64 AND rules_digest NOT GLOB '*[^0-9a-f]*')",
            name=op.f("ck_scanner_runs_rules_digest"),
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'success', 'partial', 'error', 'not_run')",
            name=op.f("ck_scanner_runs_status"),
        ),
        sa.CheckConstraint(
            "duration_ms IS NULL OR duration_ms >= 0", name=op.f("ck_scanner_runs_duration_nonneg")
        ),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["artifacts.id"],
            name=op.f("fk_scanner_runs_artifact_id_artifacts"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"], ["runs.id"], name=op.f("fk_scanner_runs_run_id_runs"), ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scanner_runs")),
        sa.UniqueConstraint("run_id", "scanner", name=op.f("uq_scanner_runs_run_id_scanner")),
    )
    with op.batch_alter_table("scanner_runs", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_scanner_runs_artifact_id"), ["artifact_id"], unique=False
        )
        batch_op.create_index(batch_op.f("ix_scanner_runs_run_id"), ["run_id"], unique=False)

    op.create_table(
        "verifications",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("repair_id", sa.Uuid(), nullable=False),
        sa.Column("baseline_run_id", sa.Uuid(), nullable=False),
        sa.Column("candidate_run_id", sa.Uuid(), nullable=False),
        sa.Column("test_manifest_digest", sa.String(length=64), nullable=False),
        sa.Column("result", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=1000), nullable=True),
        sa.Column("created_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "length(test_manifest_digest) = 64 AND test_manifest_digest NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_verifications_manifest_sha256"),
        ),
        sa.CheckConstraint(
            "result IN ('pass', 'fail', 'unknown')", name=op.f("ck_verifications_result")
        ),
        sa.CheckConstraint(
            "baseline_run_id <> candidate_run_id", name=op.f("ck_verifications_distinct_runs")
        ),
        sa.ForeignKeyConstraint(
            ["baseline_run_id"],
            ["runs.id"],
            name=op.f("fk_verifications_baseline_run_id_runs"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["candidate_run_id"],
            ["runs.id"],
            name=op.f("fk_verifications_candidate_run_id_runs"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["repair_id"],
            ["repairs.id"],
            name=op.f("fk_verifications_repair_id_repairs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_verifications")),
    )
    with op.batch_alter_table("verifications", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_verifications_baseline_run_id"), ["baseline_run_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_verifications_candidate_run_id"), ["candidate_run_id"], unique=False
        )
        batch_op.create_index(batch_op.f("ix_verifications_repair_id"), ["repair_id"], unique=False)

    op.create_table(
        "observations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("scanner_run_id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(length=200), nullable=False),
        sa.Column("relative_path", sa.String(length=4096), nullable=False),
        sa.Column("line", sa.Integer(), nullable=True),
        sa.Column("safe_summary", sa.String(length=1000), nullable=False),
        sa.Column("evidence_digest", sa.String(length=64), nullable=False),
        sa.Column("observed_at", aegis_api.db.types.UTCDateTime(length=27), nullable=False),
        sa.CheckConstraint(
            "length(evidence_digest) = 64 AND evidence_digest NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_observations_evidence_sha256"),
        ),
        sa.CheckConstraint(
            "length(relative_path) BETWEEN 1 AND 4096 AND substr(relative_path, 1, 1) <> '/' AND relative_path <> '..' AND substr(relative_path, 1, 3) <> '../' AND instr(relative_path, '/../') = 0 AND substr(relative_path, -3) <> '/..' AND instr(relative_path, char(92)) = 0",
            name=op.f("ck_observations_relative_path"),
        ),
        sa.CheckConstraint(
            "length(safe_summary) <= 1000", name=op.f("ck_observations_summary_len")
        ),
        sa.CheckConstraint("line IS NULL OR line >= 1", name=op.f("ck_observations_line_pos")),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_observations_finding_id_findings"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["scanner_run_id"],
            ["scanner_runs.id"],
            name=op.f("fk_observations_scanner_run_id_scanner_runs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_observations")),
    )
    with op.batch_alter_table("observations", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_observations_finding_id"), ["finding_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_observations_scanner_run_id"), ["scanner_run_id"], unique=False
        )

    for sql in _TRIGGERS.values():
        op.execute(sql)


def downgrade() -> None:
    for name in _TRIGGERS:
        op.execute(f"DROP TRIGGER IF EXISTS {name}")
    with op.batch_alter_table("observations", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_observations_scanner_run_id"))
        batch_op.drop_index(batch_op.f("ix_observations_finding_id"))

    op.drop_table("observations")
    with op.batch_alter_table("verifications", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_verifications_repair_id"))
        batch_op.drop_index(batch_op.f("ix_verifications_candidate_run_id"))
        batch_op.drop_index(batch_op.f("ix_verifications_baseline_run_id"))

    op.drop_table("verifications")
    with op.batch_alter_table("scanner_runs", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_scanner_runs_run_id"))
        batch_op.drop_index(batch_op.f("ix_scanner_runs_artifact_id"))

    op.drop_table("scanner_runs")
    with op.batch_alter_table("model_runs", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_model_runs_repair_id"))

    op.drop_table("model_runs")
    with op.batch_alter_table("control_checks", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_control_checks_run_id"))
        batch_op.drop_index(batch_op.f("ix_control_checks_evidence_artifact_id"))

    op.drop_table("control_checks")
    with op.batch_alter_table("approvals", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_approvals_repair_id"))

    op.drop_table("approvals")
    with op.batch_alter_table("runs", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_runs_project_id"))
        batch_op.drop_index(batch_op.f("ix_runs_policy_id"))

    op.drop_table("runs")
    with op.batch_alter_table("repairs", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_repairs_patch_artifact_id"))
        batch_op.drop_index(batch_op.f("ix_repairs_finding_id"))

    op.drop_table("repairs")
    with op.batch_alter_table("schedules", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_schedules_project_id"))

    op.drop_table("schedules")
    with op.batch_alter_table("policies", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_policies_project_id"))

    op.drop_table("policies")
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_findings_project_id"))

    op.drop_table("findings")
    op.drop_table("projects")
    with op.batch_alter_table("audit_events", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_audit_events_timestamp"))

    op.drop_table("audit_events")
    with op.batch_alter_table("artifacts", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_artifacts_expires_at"))

    op.drop_table("artifacts")
