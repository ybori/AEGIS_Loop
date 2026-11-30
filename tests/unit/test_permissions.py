"""AL-003 / NFR02: 構成要素の権限分離。"""

import pytest

from aegis_core.permissions import PERMISSIONS, Capability, Principal, has, holders

pytestmark = pytest.mark.safety


def test_every_principal_listed() -> None:
    assert set(PERMISSIONS) == set(Principal)


def test_nobody_gets_shell() -> None:
    assert holders(Capability.SHELL_EXEC) == frozenset()


def test_model_adapter_has_only_ai_api() -> None:
    # NFR02: AI にシェル/ネットワーク(承認済み API 以外)/Git 資格情報を渡さない
    assert PERMISSIONS[Principal.MODEL_ADAPTER] == frozenset({Capability.EXTERNAL_AI_API})


def test_git_credentials_only_for_publisher() -> None:
    assert holders(Capability.GIT_PUSH_CREDENTIALS) == frozenset({Principal.PUBLISHER})


def test_approval_only_by_human() -> None:
    assert holders(Capability.APPROVE) == frozenset({Principal.HUMAN_OPERATOR})


@pytest.mark.parametrize("p", [Principal.SCANNER, Principal.VERIFIER])
def test_execution_side_isolated(p: Principal) -> None:
    for cap in (
        Capability.NETWORK_EGRESS,
        Capability.MANAGEMENT_DB,
        Capability.CONTAINER_RUNTIME,
        Capability.GIT_PUSH_CREDENTIALS,
        Capability.EXTERNAL_AI_API,
    ):
        assert not has(p, cap)


def test_container_runtime_not_with_db_or_credentials() -> None:
    # 02-design §1: 実行ワーカーに管理 DB、Git トークン、資格情報を渡さない
    caps = PERMISSIONS[Principal.WORKER_CONTROLLER]
    assert Capability.MANAGEMENT_DB not in caps
    assert Capability.GIT_PUSH_CREDENTIALS not in caps
    assert Capability.EXTERNAL_AI_API not in caps


def test_network_egress_granted_to_nobody() -> None:
    # 一般的な外向き通信は誰にも与えない（AI API と Git push は専用権限で宛先を限定）
    assert holders(Capability.NETWORK_EGRESS) == frozenset()
