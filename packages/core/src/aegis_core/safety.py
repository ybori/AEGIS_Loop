"""安全ポリシーの判定（AL-003 / FR02, NFR01, NFR02, NFR12）。

原則:
- 既定拒否。判定に必要な情報が欠ける・不明な場合は拒否する。
- 境界（隔離）が確認できない操作は実行しない。動的検査（START_DYNAMIC_SCAN）は、動的 VM 境界
  （DYNAMIC_VM）か能動検査コンテナラボの境界（DYNAMIC_CONTAINER、ADR-024）のいずれかが
  VERIFIED でなければ拒否する。静的コンテナ境界では代替できない。VM 方式は未提供のため、
  現状 VERIFIED になりうるのはコンテナラボだけ
  （`aegis_api.boundary_check.check_dynamic_vm_boundary` は常に不合格）。
- 能動検査は API・CLI に配線していない（AL-058 の時点）。START_DYNAMIC_SCAN を判定するのは
  ライブラリの無人キャンペーン（`campaign.campaign_step` → `stop_reasons`）だけで、連続検査
  （`aegis_adapters.active_campaign`）が送信ごとにラボの境界を測り直して渡す（AL-122）。
- 判定結果は理由コードを持ち、監査記録（AL-004 以降）にそのまま残せる。

永続化・バージョン管理されたポリシーの評価は AL-007 でこの判定の上に構築する。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from decimal import Decimal
from enum import StrEnum


class Operation(StrEnum):
    """管理面で受け付ける操作。任意 URL・任意コマンドに相当する操作は存在しない。"""

    START_STATIC_SCAN = "start_static_scan"
    START_DYNAMIC_SCAN = "start_dynamic_scan"
    REQUEST_AI_REPAIR = "request_ai_repair"
    APPLY_REPAIR = "apply_repair"
    VERIFY_REPAIR = "verify_repair"
    PUBLISH_BRANCH = "publish_branch"
    # ADR-028（AL-075）: 外部・内部の検出結果（SARIF）の取り込み。対象コードを実行せず隔離境界を
    # 使わないため REQUIRED_BOUNDARY に載せない。登録・所有確認・ポリシー（有効・期限・この操作の
    # 明示の許可）は他の操作と同じく要求する。既存のポリシーには自動で付け足さない（既定拒否）
    IMPORT_FINDINGS = "import_findings"


class PolicyState(StrEnum):
    VALID = "valid"
    MISSING = "missing"
    EXPIRED = "expired"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


class BoundaryStatus(StrEnum):
    """隔離境界の確認状態。VERIFIED 以外は全て「確認できていない」扱い。"""

    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    FAILED = "failed"
    UNKNOWN = "unknown"


class BoundaryKind(StrEnum):
    # ADR-009: 静的検査用の使い捨てコンテナ（network none / read-only / cap-drop ALL）
    STATIC_CONTAINER = "static_container"
    # 動的検査用の専用 VM（ADR-009・ADR-012。将来の選択肢）。VM 方式が未提供のため、
    # 境界検証（boundary_check.check_dynamic_vm_boundary）は常に不合格で VERIFIED にならない
    DYNAMIC_VM = "dynamic_vm"
    # ADR-024: 動的・能動検査用の隔離コンテナラボ。対象アプリを network=none で起動し、
    # 固定検査器を対象の network namespace だけに参加させる。外部・ホスト管理面・
    # クラウドメタデータへ到達できず、対象アプリにだけ届くとプローブで確認したときのみ VERIFIED。
    # VM よりカーネル共有の分だけ弱い（ADR-024 に既知リスクとして明記）。
    DYNAMIC_CONTAINER = "dynamic_container"


class Reason(StrEnum):
    """拒否・停止理由コード（監査記録用）。"""

    UNKNOWN_OPERATION = "unknown_operation"
    TARGET_NOT_REGISTERED = "target_not_registered"
    OWNER_NOT_ATTESTED = "owner_not_attested"
    POLICY_MISSING = "policy_missing"
    POLICY_EXPIRED = "policy_expired"
    POLICY_REVOKED = "policy_revoked"
    POLICY_UNKNOWN = "policy_unknown"
    OPERATION_NOT_PERMITTED = "operation_not_permitted"
    PROFILE_MISMATCH = "profile_mismatch"
    BOUNDARY_NOT_VERIFIED = "boundary_not_verified"
    AI_DISABLED = "ai_disabled"
    BUDGET_UNKNOWN = "budget_unknown"
    BUDGET_EXHAUSTED = "budget_exhausted"
    HUMAN_APPROVAL_MISSING = "human_approval_missing"
    CLOCK_NOT_UTC = "clock_not_utc"
    TIMEOUT = "timeout"
    LOG_LIMIT_EXCEEDED = "log_limit_exceeded"
    CANCEL_REQUESTED = "cancel_requested"
    # 無人キャンペーン（AL-037）
    UNATTENDED_DISABLED = "unattended_disabled"
    ITERATION_LIMIT = "iteration_limit"
    REQUEST_LIMIT = "request_limit"
    CAMPAIGN_LEASE_HELD = "campaign_lease_held"


# 操作ごとに受け入れ可能な隔離境界（いずれか 1 つが VERIFIED なら可）。
# ここに無い操作は境界不要（管理面内で完結する。取り込み IMPORT_FINDINGS もここ、ADR-028）。
# 動的検査は VM でもコンテナラボ（ADR-024）でもよいが、静的コンテナでは不可
# （静的コンテナは対象アプリへ到達できず能動検査にならない）。
REQUIRED_BOUNDARY: Mapping[Operation, frozenset[BoundaryKind]] = {
    Operation.START_STATIC_SCAN: frozenset({BoundaryKind.STATIC_CONTAINER}),
    Operation.START_DYNAMIC_SCAN: frozenset(
        {BoundaryKind.DYNAMIC_VM, BoundaryKind.DYNAMIC_CONTAINER}
    ),
    # 再検証は検査と同じ境界で行う（02-design §7 Verifier）。製品の再検証（verify_worker、
    # AL-038）は静的コンテナ境界。能動検査での修正の再検証（aegis_adapters.active_reverify、
    # AL-037/AL-056/AL-058）はこの表を通らず、各側のラボ（製品の実装は AppLab、境界は
    # DYNAMIC_CONTAINER）の境界が VERIFIED のときだけ送る（API・CLI には未配線）。
    Operation.VERIFY_REPAIR: frozenset({BoundaryKind.STATIC_CONTAINER}),
}

# 人間の明示承認が必須の操作（承認対象の検証は AL-019〜022）。
REQUIRES_HUMAN_APPROVAL: frozenset[Operation] = frozenset(
    {
        Operation.REQUEST_AI_REPAIR,  # 送信内容の承認（NFR06）
        Operation.APPLY_REPAIR,  # 差分の承認
        Operation.VERIFY_REPAIR,  # 承認済み差分のみ検証
        Operation.PUBLISH_BRANCH,  # 公開の承認
    }
)

# 費用が発生しうる操作（予算が不明なら拒否）。
COSTED_OPERATIONS: frozenset[Operation] = frozenset({Operation.REQUEST_AI_REPAIR})


@dataclass(frozen=True)
class PolicySnapshot:
    """判定時点のポリシー内容（AL-007 で DB の policies 行から生成）。"""

    state: PolicyState
    allowed_profile: str | None
    allowed_operations: frozenset[Operation]
    expires_at: datetime | None
    ai_enabled: bool = False  # NFR05: AI は初期無効
    ai_budget_remaining: Decimal | None = None


@dataclass(frozen=True)
class SafetyContext:
    target_registered: bool
    owner_attested: bool
    policy: PolicySnapshot | None
    requested_profile: str | None
    boundaries: Mapping[BoundaryKind, BoundaryStatus]
    human_approved: bool
    now: datetime


@dataclass(frozen=True)
class Decision:
    allowed: bool
    operation: str
    reasons: tuple[Reason, ...] = field(default_factory=tuple)

    def as_audit_metadata(self) -> dict[str, object]:
        return {
            "operation": self.operation,
            "allowed": self.allowed,
            "reasons": [r.value for r in self.reasons],
        }


def _is_utc(t: datetime) -> bool:
    return t.utcoffset() == timedelta(0)


def _effective_policy_state(policy: PolicySnapshot | None, now: datetime) -> PolicyState:
    if policy is None:
        return PolicyState.MISSING
    if policy.state is not PolicyState.VALID:
        return policy.state
    # 期限なしの許可は認めない（FR02: 期限を設定）
    if policy.expires_at is None or not _is_utc(policy.expires_at):
        return PolicyState.UNKNOWN
    if now >= policy.expires_at:
        return PolicyState.EXPIRED
    return PolicyState.VALID


_POLICY_REASON: Mapping[PolicyState, Reason] = {
    PolicyState.MISSING: Reason.POLICY_MISSING,
    PolicyState.EXPIRED: Reason.POLICY_EXPIRED,
    PolicyState.REVOKED: Reason.POLICY_REVOKED,
    PolicyState.UNKNOWN: Reason.POLICY_UNKNOWN,
}


def evaluate(operation: Operation | str, ctx: SafetyContext) -> Decision:
    """操作の可否を判定する。理由は全て列挙する（最初の理由で打ち切らない）。"""

    try:
        op = Operation(operation)
    except ValueError:
        return Decision(False, str(operation), (Reason.UNKNOWN_OPERATION,))

    # 時刻が UTC でなければ期限判定が信用できないため、他の判定をせず拒否する
    if not _is_utc(ctx.now):
        return Decision(False, op.value, (Reason.CLOCK_NOT_UTC,))

    reasons: list[Reason] = []

    if not ctx.target_registered:
        reasons.append(Reason.TARGET_NOT_REGISTERED)
    if not ctx.owner_attested:
        reasons.append(Reason.OWNER_NOT_ATTESTED)

    state = _effective_policy_state(ctx.policy, ctx.now)
    if state is not PolicyState.VALID:
        reasons.append(_POLICY_REASON[state])

    policy = ctx.policy
    if policy is not None:
        if op not in policy.allowed_operations:
            reasons.append(Reason.OPERATION_NOT_PERMITTED)
        if (
            policy.allowed_profile is None
            or ctx.requested_profile is None
            or ctx.requested_profile != policy.allowed_profile
        ):
            reasons.append(Reason.PROFILE_MISMATCH)
        if op is Operation.REQUEST_AI_REPAIR and not policy.ai_enabled:
            reasons.append(Reason.AI_DISABLED)
        if op in COSTED_OPERATIONS:
            budget = policy.ai_budget_remaining
            if budget is None:
                reasons.append(Reason.BUDGET_UNKNOWN)
            elif budget <= 0:
                reasons.append(Reason.BUDGET_EXHAUSTED)

    kinds = REQUIRED_BOUNDARY.get(op)
    if kinds is not None and not any(
        ctx.boundaries.get(k) is BoundaryStatus.VERIFIED for k in kinds
    ):
        reasons.append(Reason.BOUNDARY_NOT_VERIFIED)

    if op in REQUIRES_HUMAN_APPROVAL and not ctx.human_approved:
        reasons.append(Reason.HUMAN_APPROVAL_MISSING)

    return Decision(not reasons, op.value, tuple(dict.fromkeys(reasons)))


# --- 停止条件（NFR04, NFR12, T17） -------------------------------------------------

DEFAULT_MAX_RUNTIME_SEC = 30 * 60
DEFAULT_MAX_LOG_BYTES = 50 * 1024 * 1024


@dataclass(frozen=True)
class RunUsage:
    started_at: datetime
    log_bytes: int
    ai_cost_spent: Decimal
    cancel_requested: bool


def stop_reasons(
    usage: RunUsage,
    ctx: SafetyContext,
    operation: Operation,
    *,
    max_runtime_sec: int = DEFAULT_MAX_RUNTIME_SEC,
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES,
) -> tuple[Reason, ...]:
    """実行中ジョブを止めるべき理由。空なら継続可。

    開始時の判定を実行中も再評価し、ポリシー失効・境界喪失でも停止する。
    """

    reasons: list[Reason] = []
    if usage.cancel_requested:
        reasons.append(Reason.CANCEL_REQUESTED)
    if not (_is_utc(ctx.now) and _is_utc(usage.started_at)):
        reasons.append(Reason.CLOCK_NOT_UTC)
        return tuple(reasons)
    elapsed = (ctx.now - usage.started_at).total_seconds()
    if elapsed >= max_runtime_sec:
        reasons.append(Reason.TIMEOUT)
    if usage.log_bytes >= max_log_bytes:
        reasons.append(Reason.LOG_LIMIT_EXCEEDED)

    # 実行中は承認済みであることを前提に、承認以外の条件を再評価する
    ongoing = evaluate(operation, replace(ctx, human_approved=True))
    reasons.extend(r for r in ongoing.reasons if r is not Reason.HUMAN_APPROVAL_MISSING)

    if operation in COSTED_OPERATIONS and ctx.policy is not None:
        budget = ctx.policy.ai_budget_remaining
        if budget is not None and usage.ai_cost_spent >= budget:
            reasons.append(Reason.BUDGET_EXHAUSTED)

    return tuple(dict.fromkeys(reasons))
