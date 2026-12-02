"""Git 公開（ブランチ/PR）の安全判定（AL-022 / FR12, T12）。

承認された差分のみを、専用ブランチに公開する。方針:
- main（および保護ブランチ）への直接公開を禁止。公開先ブランチ名は固定の接頭辞に限定。
- 公開は repair が verified で、対象コミット SHA が現在の HEAD と一致するときだけ。
- 公開用の権限（Git 資格情報）は公開工程だけに分離（権限表 AL-003）。ここは判定のみ。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

PROTECTED_BRANCHES: frozenset[str] = frozenset(
    {"main", "master", "develop", "release", "production", "prod"}
)
PUBLISH_PREFIX = "aegis/"
_BRANCH_RE = re.compile(r"^aegis/[a-z0-9][a-z0-9._-]{0,80}$")
# fullmatch で照合する（AL-083: `$` は末尾の改行の直前にも一致するため使わない）。
_SHA = re.compile(r"[0-9a-f]{40}")


class PublishReason(StrEnum):
    OK = "ok"
    NOT_VERIFIED = "not_verified"
    PROTECTED_BRANCH = "protected_branch"
    INVALID_BRANCH_NAME = "invalid_branch_name"
    SHA_MISMATCH = "sha_mismatch"
    NO_PUBLISH_APPROVAL = "no_publish_approval"
    INVALID_SHA = "invalid_sha"


@dataclass(frozen=True)
class PublishRequest:
    repair_verified: bool
    target_branch: str
    base_sha: str  # 承認時の対象コミット
    head_sha: str  # 公開時点の HEAD
    publish_approved: bool


@dataclass(frozen=True)
class PublishDecision:
    allowed: bool
    reasons: tuple[PublishReason, ...]


def _valid_ref_name(branch: str) -> bool:
    return (
        _BRANCH_RE.fullmatch(branch) is not None
        and ".." not in branch
        and not branch.endswith((".", ".lock"))
    )


def evaluate_publish(req: PublishRequest) -> PublishDecision:
    reasons: list[PublishReason] = []
    branch = req.target_branch.strip()
    low = branch.lower()

    if not req.repair_verified:
        reasons.append(PublishReason.NOT_VERIFIED)
    if low in PROTECTED_BRANCHES or not low.startswith(PUBLISH_PREFIX):
        reasons.append(PublishReason.PROTECTED_BRANCH)
    elif branch != req.target_branch or not _valid_ref_name(branch):
        # 前後の空白付き（記録値と実際の ref が食い違う）や、git の ref として不正な名前
        # （"..", ".lock" 終わり, "." 終わり）を拒否する（レッドチーム）
        reasons.append(PublishReason.INVALID_BRANCH_NAME)
    if not _SHA.fullmatch(req.base_sha) or not _SHA.fullmatch(req.head_sha):
        reasons.append(PublishReason.INVALID_SHA)
    elif req.base_sha != req.head_sha:
        reasons.append(PublishReason.SHA_MISMATCH)
    if not req.publish_approved:
        reasons.append(PublishReason.NO_PUBLISH_APPROVAL)

    if reasons:
        return PublishDecision(False, tuple(dict.fromkeys(reasons)))
    return PublishDecision(True, (PublishReason.OK,))
