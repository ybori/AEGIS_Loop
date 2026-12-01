"""モデル（AI）アダプター契約と、送信前プレビュー（AL-019 / FR10, NFR05, NFR06）。

方針:
- AI には「マスク済みの確認済み指摘」と「承認済みの最小コード範囲」だけを渡す。
- モデル出力は未信頼データ。差分テキスト・説明・テスト候補のみを受け取り、実行しない。
- 送信前に、送る内容のプレビューを人間が確認して承認する（NFR06）。承認は内容ダイジェストに紐付く。
- 初期はモックアダプター（外部送信なし）。実モデルは承認済み API のみ。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from aegis_core.redaction import redact, redact_text


@dataclass(frozen=True)
class ModelInput:
    """AI へ送る内容。すべてマスク済み・承認済み範囲に限定する。"""

    finding_summary: str  # マスク済みの指摘要約
    code_excerpt: str  # 承認済みの最小コード範囲（前後 N 行）
    relative_path: str
    rule_id: str

    def redacted(self) -> ModelInput:
        """送信前に全フィールドを再マスクする（多重防御）。

        AL-059: ルール ID と相対パスも含め、文字列の項目はすべて同じマスク（redact_text）を通す。
        プレビュー・承認ダイジェスト・送信本文はどれもこの戻り値から作るため、人が承認した内容と
        実際に送る内容は一致する。
        """

        return ModelInput(
            finding_summary=redact_text(self.finding_summary),
            code_excerpt=redact_text(self.code_excerpt),
            relative_path=redact_text(self.relative_path),
            rule_id=redact_text(self.rule_id),
        )

    def preview(self) -> str:
        """人間が承認するための送信プレビュー（マスク済み）。"""

        r = self.redacted()
        return json.dumps(
            {
                "rule_id": r.rule_id,
                "path": r.relative_path,
                "finding_summary": r.finding_summary,
                "code_excerpt": r.code_excerpt,
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )

    def digest(self) -> str:
        """承認が紐付く内容ダイジェスト（マスク後）。"""

        return hashlib.sha256(self.preview().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ModelUsage:
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    cost_micros: int  # 100 万分の 1 単位
    # AL-050: ローカルの AI エージェント CLI が報告した値（記録のみ。予算判定には使わない）
    duration_ms: int | None = None
    num_turns: int | None = None
    reported_cost_usd: str | None = None


@dataclass(frozen=True)
class ModelProposal:
    """AI の提案。差分はテキストのみ。実行しない。"""

    rationale: str
    candidate_diff: str
    tests_suggested: tuple[str, ...]
    usage: ModelUsage

    def redacted(self) -> ModelProposal:
        return ModelProposal(
            rationale=redact_text(self.rationale),
            candidate_diff=redact_text(self.candidate_diff),
            tests_suggested=self.tests_suggested,
            usage=self.usage,
        )


@runtime_checkable
class ModelAdapter(Protocol):
    name: str

    def estimate_cost_micros(self, model_input: ModelInput) -> int: ...

    def propose(self, model_input: ModelInput) -> ModelProposal: ...


class BudgetExceeded(Exception):
    pass


CALL_BUDGET_UNKNOWN = "ai_call_budget_unknown"
CALL_BUDGET_EXHAUSTED = "ai_call_budget_exhausted"


class MockModel:
    """外部送信しないモック。決定的な提案を返す（NFR05: AI 初期無効の既定）。"""

    name = "mock-model"
    cost_per_call_micros: int = 0

    def estimate_cost_micros(self, model_input: ModelInput) -> int:
        return self.cost_per_call_micros

    def propose(self, model_input: ModelInput) -> ModelProposal:
        mi = model_input.redacted()
        diff = (
            f"--- a/{mi.relative_path}\n+++ b/{mi.relative_path}\n"
            "@@\n-    # unsafe usage\n+    # fixed usage (mock suggestion)\n"
        )
        return ModelProposal(
            rationale=f"ルール {mi.rule_id} に対するモック修正案（外部送信なし）。",
            candidate_diff=diff,
            tests_suggested=(f"test_{mi.rule_id.replace('.', '_')}_fixed",),
            usage=ModelUsage(
                provider="mock", model=self.name, input_tokens=0, output_tokens=0, cost_micros=0
            ),
        ).redacted()


def check_send_approval(
    expected_digest: str,
    approved_digest: str,
    *,
    ai_enabled: bool,
    budget_remaining_micros: int | None,
    estimated_cost_micros: int,
    calls_required: bool = False,
    calls_remaining: int | None = None,
    call_units: int = 1,
) -> None:
    """送信してよいかを判定する（AL-019 / NFR05, NFR06）。満たさなければ例外。

    - AI 無効なら送らない。
    - 承認ダイジェストが現在の送信内容と一致しなければ送らない（内容が変われば承認失効）。
    - 予算が不明、または見積もりが残予算を超えるなら送らない。
    """

    from aegis_core.safety import Reason

    if not ai_enabled:
        raise BudgetExceeded(Reason.AI_DISABLED.value)
    if not approved_digest or approved_digest != expected_digest:
        raise BudgetExceeded("send_approval_mismatch")
    if budget_remaining_micros is None:
        raise BudgetExceeded(Reason.BUDGET_UNKNOWN.value)
    # 残予算 0 以下は見積もり 0 でも送らない（evaluate の BUDGET_EXHAUSTED と同じ基準）
    if budget_remaining_micros <= 0 or estimated_cost_micros > budget_remaining_micros:
        raise BudgetExceeded(Reason.BUDGET_EXHAUSTED.value)
    # AL-050 / ADR-022: 料金が分からないサブスクリプション（ローカルの AI エージェント CLI）は
    # 金額に加えて回数で上限を設ける。上限が未設定・使い切りなら送らない
    if calls_required:
        if calls_remaining is None:
            raise BudgetExceeded(CALL_BUDGET_UNKNOWN)
        if calls_remaining < max(1, call_units):
            raise BudgetExceeded(CALL_BUDGET_EXHAUSTED)


def assert_proposal_safe(proposal: ModelProposal) -> ModelProposal:
    """モデル出力が安全な範囲であることの基本検証（未信頼データ、実行しない）。"""

    redacted = proposal.redacted()
    # 差分・説明を再マスクして秘密が残らないようにする（未信頼データ、実行しない）
    redact({"rationale": redacted.rationale, "diff": redacted.candidate_diff})
    return redacted
