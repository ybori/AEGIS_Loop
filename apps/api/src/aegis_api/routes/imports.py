"""外部の検出結果（SARIF 2.1.0）の取り込み API（AL-044 / ADR-020 §2）。

`POST /api/v1/projects/{id}/imports/sarif`。認証・CSRF・オリジン検査（共通）を通ったあとで
だけ本文を読む。本文は 10 MB・JSON の入れ子 64 段までで、上限は復号前に確認する。
可否は取り込みの操作（``import_findings``、ADR-028）の既定拒否の判定に、プロジェクトが有効である
こと・登録したパスがすり替えられていないこと（TOCTOU）を加えて行う（``imports.import_gate``）。
隔離境界は要求しない。ポリシーが ``import_findings`` を明示的に許可していなければ 403
（``operation_not_permitted``）。

この経路は常に外部の取り込み（AL-065 / 脅威モデル §8 G5）。製品内部の経路の名前
（``active-test``・``ai-audit``）・製品を名乗る名前（``aegis``）とその似た表記は、
本文の形式検査より先に 403 で拒否し、他の拒否と同じ形（``run.import`` / denied）で
監査に残す。内部の取り込みを選ぶ項目は無く（未知の項目は 422）、指摘の確度は
medium 止まりになる。
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis_adapters.sarif import SarifError, parse_sarif, reserved_source_match
from aegis_core.states import AuditOutcome

from ..db.audit import record_audit
from ..db.models import Project
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..gitsafe import GitError, resolve_commit
from ..imports import (
    IMPORT_OPERATION,
    MAX_BODY_BYTES,
    AlreadyImported,
    ReservedSourceName,
    document_digest,
    import_gate,
    json_depth_exceeds,
    record_import,
    tree_paths,
)
from .runs import RunOut

router = APIRouter(prefix="/api/v1", tags=["imports"])


class SarifImportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    commit_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    source_name: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    sarif: dict[str, Any]


class ImportCountsOut(BaseModel):
    total_results: int
    imported: int
    dropped_unknown_path: int
    dropped_invalid: int
    skipped_non_failure: int
    merged_duplicates: int
    summarized_fixed: int


class SarifImportOut(BaseModel):
    run: RunOut
    counts: ImportCountsOut


async def _limited_body(request: Request, session: CurrentSession) -> bytes:
    """認証・CSRF の確認後に、上限付きで本文を読む。"""

    del session  # 依存関係として認証を先に済ませるためだけに受け取る
    ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if ctype != "application/json":
        raise ApiError(415, "unsupported_media_type", "content-type must be application/json")
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isdigit():
            raise ApiError(400, "bad_request", "invalid content-length")
        if int(declared) > MAX_BODY_BYTES:
            raise ApiError(413, "body_too_large", "request body too large")
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > MAX_BODY_BYTES:
            raise ApiError(413, "body_too_large", "request body too large")
    return bytes(buf)


LimitedBody = Annotated[bytes, Depends(_limited_body)]


def _parse_body(raw: bytes) -> SarifImportIn:
    if json_depth_exceeds(raw):
        raise ApiError(422, "json_too_deep", "JSON nesting too deep")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise ApiError(422, "invalid_json", "request body is not valid JSON") from e
    # 予約名は形式検査より先に判定する（前後の空白・全角などの似た表記も監査付きで拒否するため）
    name = data.get("source_name") if isinstance(data, dict) else None
    if isinstance(name, str):
        reserved = reserved_source_match(name)
        if reserved is not None:
            raise ReservedSourceName(reserved)
    try:
        return SarifImportIn.model_validate(data)
    except ValidationError as e:
        # 入力値そのものは返さない（項目名のみ）
        fields = sorted({".".join(str(p) for p in err.get("loc", ())) for err in e.errors()})
        raise ApiError(422, "validation_error", "invalid fields: " + ", ".join(fields)) from e


@router.post("/projects/{project_id}/imports/sarif", status_code=201, response_model=SarifImportOut)
def import_sarif(
    project_id: uuid.UUID,
    raw: LimitedBody,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> SarifImportOut:
    project = db.get(Project, project_id)
    if project is None:
        raise ApiError(404, "not_found", "project not found")

    def deny(reasons: list[str], metadata: dict[str, str]) -> ApiError:
        record_audit(
            db,
            actor=session.actor,
            action="run.import",
            entity_type="project",
            entity_id=str(project_id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"operation": IMPORT_OPERATION.value, "reasons": list(reasons), **metadata},
        )
        db.commit()
        return ApiError(403, "not_allowed", "import not permitted: " + ", ".join(reasons))

    try:
        body = _parse_body(raw)
    except ReservedSourceName as e:
        # 送られた名前そのものは残さず、該当した予約名だけを残す
        raise deny([e.code], {"reserved_name": e.reserved}) from e

    policy, reasons = import_gate(
        db, project, allowed_roots=request.app.state.settings.allowed_roots, now=now
    )
    if reasons or policy is None:
        raise deny(reasons, {"source_name": body.source_name})

    repo = project.root_ref
    try:
        if resolve_commit(Path(repo), body.commit_sha) != body.commit_sha:
            raise GitError("commit mismatch")
        known = tree_paths(Path(repo), body.commit_sha)
    except GitError as e:
        raise ApiError(
            422, "unknown_commit", "commit not found in the registered repository"
        ) from e

    try:
        parsed = parse_sarif(body.sarif, source_name=body.source_name)
    except SarifError as e:
        record_audit(
            db,
            actor=session.actor,
            action="run.import",
            entity_type="project",
            entity_id=str(project_id),
            outcome=AuditOutcome.ERROR,
            at=now,
            metadata={"reason": "invalid_sarif", "source_name": body.source_name},
        )
        db.commit()
        raise ApiError(422, "invalid_sarif", str(e)) from e

    try:
        run, counts = record_import(
            db,
            project_id=project_id,
            policy_id=policy.id,
            commit_sha=body.commit_sha,
            source_name=body.source_name,
            parsed=parsed,
            known_paths=known,
            digest=document_digest(body.sarif),
            actor=session.actor,
            now=now,
        )
    except AlreadyImported as e:
        db.rollback()
        raise ApiError(409, "already_imported", f"already imported as run {e.run_id}") from e
    except ReservedSourceName as e:  # 多重防御（上で拒否済みのため通常は到達しない）
        db.rollback()
        raise deny([e.code], {"reserved_name": e.reserved}) from e
    db.commit()
    return SarifImportOut(run=RunOut.of(run), counts=ImportCountsOut(**counts.as_metadata()))
