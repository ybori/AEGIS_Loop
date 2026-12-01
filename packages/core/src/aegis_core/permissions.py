"""構成要素ごとの権限表（AL-003 / NFR02 最小権限）。

ここに列挙しない権限は誰にも与えない。実装（AL-008 以降）は各構成要素を起動する際に
この表から実際に渡す資源を決め、表にない資源を渡さない。
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum


class Principal(StrEnum):
    HUMAN_OPERATOR = "human_operator"  # localhost の UI を操作する人間
    MANAGEMENT_API = "management_api"  # API・ジョブ管理・ポリシー判定・DB
    WORKER_CONTROLLER = "worker_controller"  # 固定テンプレートでコンテナ/VM を起動
    SCANNER = "scanner"  # 使い捨てコンテナ内の検査ツール
    MODEL_ADAPTER = "model_adapter"  # 外部/ローカル AI への送受信（テキストのみ）
    VERIFIER = "verifier"  # 隔離環境での固定テスト・再検査
    PUBLISHER = "publisher"  # 承認済みブランチの push / PR 作成のみ


class Capability(StrEnum):
    APPROVE = "approve"  # 承認操作（人間のみ）
    MANAGEMENT_DB = "management_db"
    CONTAINER_RUNTIME = "container_runtime"  # Docker ソケット等
    READ_TARGET_SNAPSHOT = "read_target_snapshot"  # 承認済みコミットの読み取り専用コピー
    WRITE_REPAIR_BRANCH = "write_repair_branch"  # ローカルの修正用ブランチへの適用
    NETWORK_EGRESS = "network_egress"
    EXTERNAL_AI_API = "external_ai_api"  # 承認済みの AI API 宛先のみ
    GIT_PUSH_CREDENTIALS = "git_push_credentials"
    SHELL_EXEC = "shell_exec"  # 任意コマンド実行（誰にも与えない）


PERMISSIONS: Mapping[Principal, frozenset[Capability]] = {
    Principal.HUMAN_OPERATOR: frozenset({Capability.APPROVE}),
    Principal.MANAGEMENT_API: frozenset({Capability.MANAGEMENT_DB, Capability.WRITE_REPAIR_BRANCH}),
    Principal.WORKER_CONTROLLER: frozenset({Capability.CONTAINER_RUNTIME}),
    Principal.SCANNER: frozenset({Capability.READ_TARGET_SNAPSHOT}),
    Principal.MODEL_ADAPTER: frozenset({Capability.EXTERNAL_AI_API}),
    Principal.VERIFIER: frozenset({Capability.READ_TARGET_SNAPSHOT}),
    Principal.PUBLISHER: frozenset({Capability.GIT_PUSH_CREDENTIALS}),
}


def has(principal: Principal, capability: Capability) -> bool:
    return capability in PERMISSIONS.get(principal, frozenset())


def holders(capability: Capability) -> frozenset[Principal]:
    return frozenset(p for p, caps in PERMISSIONS.items() if capability in caps)
