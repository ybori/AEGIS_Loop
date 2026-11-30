"""AL-022 / T12: 公開判定。main・SHA不一致・未検証・未承認を拒否。"""

import pytest

from aegis_core.publishing import (
    PublishReason,
    PublishRequest,
    evaluate_publish,
)

pytestmark = pytest.mark.safety

SHA = "a" * 40


def _req(**kw: object) -> PublishRequest:
    base: dict[str, object] = {
        "repair_verified": True,
        "target_branch": "aegis/fix-123",
        "base_sha": SHA,
        "head_sha": SHA,
        "publish_approved": True,
    }
    base.update(kw)
    return PublishRequest(**base)  # type: ignore[arg-type]


def test_allowed() -> None:
    d = evaluate_publish(_req())
    assert d.allowed and d.reasons == (PublishReason.OK,)


@pytest.mark.parametrize("branch", ["main", "master", "develop", "MAIN", "production", "feature/x"])
def test_protected_or_nonprefixed_branch_rejected(branch: str) -> None:
    d = evaluate_publish(_req(target_branch=branch))
    assert not d.allowed and PublishReason.PROTECTED_BRANCH in d.reasons


@pytest.mark.parametrize("branch", ["aegis/", "aegis/UPPER", "aegis/has space", "aegis/..x"])
def test_invalid_branch_name_rejected(branch: str) -> None:
    d = evaluate_publish(_req(target_branch=branch))
    assert not d.allowed
    assert {PublishReason.INVALID_BRANCH_NAME, PublishReason.PROTECTED_BRANCH} & set(d.reasons)


def test_sha_mismatch_rejected() -> None:
    d = evaluate_publish(_req(head_sha="b" * 40))
    assert not d.allowed and PublishReason.SHA_MISMATCH in d.reasons


def test_not_verified_rejected() -> None:
    d = evaluate_publish(_req(repair_verified=False))
    assert not d.allowed and PublishReason.NOT_VERIFIED in d.reasons


def test_no_publish_approval_rejected() -> None:
    d = evaluate_publish(_req(publish_approved=False))
    assert not d.allowed and PublishReason.NO_PUBLISH_APPROVAL in d.reasons


def test_invalid_sha_rejected() -> None:
    d = evaluate_publish(_req(head_sha="main"))
    assert not d.allowed and PublishReason.INVALID_SHA in d.reasons
