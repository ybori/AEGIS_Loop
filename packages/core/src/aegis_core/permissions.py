"""構成要素ごとの権限表（AL-003 / NFR02 最小権限）。設計上の宣言であり、実行時には強制しない。

この表は「各構成要素に与えてよい権限」の設計上の宣言である（ADR-027 採用、AL-074）。
製品コードはこの表を読まず、起動時に表から資源を組み立てる仕組みは無い。資源を絞る処理
（``--network none``・読み取り専用マウント・非 root 等）は各起動箇所に個別に書かれている。

実際に動く部品（外部プロセス・コンテナ・ネットワークの到達先）は ``aegis_core.components`` の
台帳に載せ、表と異なるものは根拠の ADR つきの例外として登録する。台帳と製品コードの起動箇所・
起動引数の一致は ``tests/unit/test_components.py`` が確かめる（起動を止める強制ではない）。

ここに列挙しない権限は宣言の上で誰にも与えない
（``NETWORK_EGRESS``・``SHELL_EXEC`` は誰も持たない）。
台帳の例外（外向き通信を持つ部品など）は、この宣言からの既知の逸脱として台帳側に明記する。
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Final

# この表は宣言であり、製品コードの起動時に強制していない（ADR-027）。強制を実装したら
# 台帳の試験とあわせて見直す。
ENFORCED_AT_RUNTIME: Final = False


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
