"""外部の検出結果（SARIF）の取り込み（AL-044 / ADR-020 §2, FR04, FR05, NFR01）。

SARIF は信頼しないデータ。API 層で本文の大きさ・JSON の入れ子の深さを先に制限し、
解析は aegis_adapters.sarif（純粋関数）で行う。ここでは次を担う:

- 対象コミットの木（gitsafe の ls-tree のみ）に存在するパスの集合を得て、存在しない
  パスの指摘を捨てて数える（スナップショット外を指す指摘を取り込まない）。
- 取り込みを run（trigger=import）として記録する。run は作成から終端化までを 1 つの
  トランザクションで行い、queued のまま確定しない（検査ワーカーに拾わせない）。
- 同じ (プロジェクト, コミット, 取り込み元, SARIF の sha256) の再送は重複として拒否する。
- 取り込み元の名前と確度（AL-065 / 脅威モデル §8 G5）: 外部の取り込みは予約名（内部の経路の名前・
  製品を名乗る名前とその似た表記）を使えず、指摘の確度は medium 止まり。内部の経路（能動検査・
  AI 監査の書き出し）は ``import_internal_sarif`` だけを使う。この関数は HTTP の経路からは呼ばれず、
  取り込み要求の本文（``SarifImportIn``、未知の項目は拒否）にも内部を指定する項目は無い。
  取り込みの判定（登録・所有確認・ポリシー・パスのすり替え）は ``import_gate`` で両経路共通。
- 取り込みの判定は独自の操作 ``import_findings``（ADR-028 / AL-075）。対象コードを実行せず
  コンテナを使わないため隔離境界は要求しない。ポリシーがこの操作を明示的に許可していなければ
  ``operation_not_permitted`` で拒否する（``start_static_scan`` だけを許可した既存のポリシーでは
  取り込めない。既存の行は書き換えず、新しい版で許可するまで拒否のまま）。
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_adapters.sarif import (
    FIXED_SUMMARY,
    INTERNAL_SOURCE_NAMES,
    SarifError,
    SarifParse,
    build_result,
    cap_external_confidence,
    parse_sarif,
    reserved_source_match,
)
from aegis_core.safety import Operation, SafetyContext, evaluate
from aegis_core.scanning import normalize_path
from aegis_core.states import AuditOutcome, ProjectStatus, RunStatus, RunTrigger

from .db.audit import record_audit
from .db.models import Policy, Project, Run
from .gitsafe import GitError, resolve_commit, run_git
from .ingest import ingest_result
from .policy import latest_policy, to_snapshot
from .registration import registered_root_intact
from .runs import create_run, transition

MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_TREE_ENTRIES = 500_000

# JSON の構造文字だけを数える（文字列は丸ごと読み飛ばす。正規表現エンジン内で処理）
_JSON_TOKEN = re.compile(rb'"(?:[^"\\]|\\.)*"|[\[\]{}]', re.DOTALL)


class ImportRejected(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ReservedSourceName(ImportRejected):
    """外部の取り込みが予約名（またはその似た表記）を名乗った。``reserved`` は該当する予約名。"""

    def __init__(self, reserved: str) -> None:
        super().__init__("reserved_source_name", "source name is reserved for internal use")
        self.reserved = reserved


class AlreadyImported(Exception):
    def __init__(self, run_id: uuid.UUID) -> None:
        super().__init__(str(run_id))
        self.run_id = run_id


def json_depth_exceeds(raw: bytes, limit: int = MAX_JSON_DEPTH) -> bool:
    """復号前に入れ子の深さを数える（深い入れ子で復号器の再帰を使い切らせない）。"""

    depth = 0
    for m in _JSON_TOKEN.finditer(raw):
        tok = m.group(0)
        if tok in (b"[", b"{"):
            depth += 1
            if depth > limit:
                return True
        elif tok in (b"]", b"}"):
            depth -= 1
    return False


def document_digest(sarif: object) -> str:
    """SARIF の正規形（キー順固定の JSON）の sha256。"""

    canonical = json.dumps(sarif, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8", "surrogatepass")).hexdigest()


def import_key(project_id: uuid.UUID, commit_sha: str, source_name: str, digest: str) -> str:
    material = "\x1f".join([str(project_id), commit_sha, source_name, digest])
    return "sarif-import:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def tree_paths(repo: Path, commit_sha: str) -> frozenset[str]:
    """コミットの木にある通常ファイルの正規化パス（gitsafe の ls-tree のみ）。"""

    raw = run_git(repo, "ls-tree", "-r", "-z", "--full-tree", commit_sha)
    paths: set[str] = set()
    for n, rec in enumerate(raw.split(b"\0")):
        if n >= MAX_TREE_ENTRIES:
            raise GitError("tree too large")
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        parts = meta.decode("ascii", "replace").split(" ")
        if len(parts) != 3 or not path:
            raise GitError("unexpected ls-tree output")
        mode, typ, _oid = parts
        if typ != "blob" or mode not in ("100644", "100755"):
            continue  # シンボリックリンク・submodule は指摘の対象にしない
        try:
            paths.add(normalize_path(path.decode("utf-8")))
        except (UnicodeDecodeError, ValueError):
            continue
    return frozenset(paths)


@dataclass(frozen=True)
class ImportCounts:
    total_results: int
    imported: int
    dropped_unknown_path: int
    dropped_invalid: int
    skipped_non_failure: int
    merged_duplicates: int
    summarized_fixed: int

    def as_metadata(self) -> dict[str, int]:
        return {
            "total_results": self.total_results,
            "imported": self.imported,
            "dropped_unknown_path": self.dropped_unknown_path,
            "dropped_invalid": self.dropped_invalid,
            "skipped_non_failure": self.skipped_non_failure,
            "merged_duplicates": self.merged_duplicates,
            "summarized_fixed": self.summarized_fixed,
        }


def record_import(
    db: Session,
    *,
    project_id: uuid.UUID,
    policy_id: uuid.UUID,
    commit_sha: str,
    source_name: str,
    parsed: SarifParse,
    known_paths: frozenset[str],
    digest: str,
    actor: str,
    now: datetime,
    internal: bool = False,
) -> tuple[Run, ImportCounts]:
    """取り込みを run として記録し、指摘を既存の取り込み処理に乗せる（commit は呼び出し側）。

    ``internal=False``（外部の取り込み）: 予約名は拒否し（多重防御。API は先に拒否する）、
    指摘の確度を medium までに抑える。``internal=True`` は ``import_internal_sarif`` だけが渡し、
    名前は内部の経路の名前（完全一致）に限る。
    """

    if internal:
        if source_name not in INTERNAL_SOURCE_NAMES:
            raise ImportRejected("not_internal_source", "not an internal source name")
    else:
        reserved = reserved_source_match(source_name)
        if reserved is not None:
            raise ReservedSourceName(reserved)

    key = import_key(project_id, commit_sha, source_name, digest)
    existing = db.scalar(select(Run).where(Run.idempotency_key == key))
    if existing is not None:
        raise AlreadyImported(existing.id)

    kept = tuple(o for o in parsed.observations if o.relative_path in known_paths)
    capped = 0
    if not internal:
        limited = tuple(cap_external_confidence(o) for o in kept)
        capped = sum(1 for a, b in zip(kept, limited, strict=True) if a is not b)
        kept = limited
    unknown = len(parsed.observations) - len(kept)
    counts = ImportCounts(
        total_results=parsed.total_results,
        imported=len(kept),
        dropped_unknown_path=unknown,
        dropped_invalid=parsed.dropped_invalid,
        skipped_non_failure=parsed.skipped_non_failure,
        merged_duplicates=parsed.merged_duplicates,
        summarized_fixed=sum(1 for o in kept if o.safe_summary == FIXED_SUMMARY),
    )
    partial = bool(unknown or parsed.dropped_invalid)

    run, created = create_run(
        db,
        project_id=project_id,
        policy_id=policy_id,
        commit_sha=commit_sha,
        trigger=RunTrigger.IMPORT,
        idempotency_key=key,
        actor=actor,
        now=now,
    )
    if not created:  # 同時に同じ取り込みが確定した
        raise AlreadyImported(run.id)
    for dst in (RunStatus.POLICY_CHECK, RunStatus.RUNNING, RunStatus.NORMALIZING):
        transition(db, run, dst, actor=actor, now=now)
    result = build_result(source_name, kept, partial=partial, document_digest=digest)
    ingest_result(db, run_id=run.id, project_id=project_id, result=result, now=now)
    if partial:
        transition(db, run, RunStatus.PARTIAL, actor=actor, now=now, error_code="import_partial")
    else:
        transition(db, run, RunStatus.COMPLETED, actor=actor, now=now)
    record_audit(
        db,
        actor=actor,
        action="run.import",
        entity_type="run",
        entity_id=str(run.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={
            "operation": IMPORT_OPERATION.value,
            "source_name": source_name,
            "commit_sha": commit_sha,
            "sarif_sha256": digest,
            "internal": internal,
            "confidence_capped": capped,
            **counts.as_metadata(),
        },
    )
    return run, counts


IMPORT_OPERATION = Operation.IMPORT_FINDINGS


def import_gate(
    db: Session,
    project: Project,
    *,
    allowed_roots: tuple[Path, ...],
    now: datetime,
) -> tuple[Policy | None, list[str]]:
    """取り込みの可否（API と内部経路で共通）。理由が空でポリシーがあるときだけ取り込める。

    ``import_findings`` の既定拒否の判定（登録・所有確認・ポリシーの有効・期限・この操作の明示の
    許可、ADR-028）に、プロジェクトが有効であること・登録したパスがすり替えられていないこと
    （TOCTOU）を加える。隔離境界は要求しない（取り込みは対象コードを実行せず、コンテナを使わない）。
    判定に境界の状態は渡さない（空の対応表。``REQUIRED_BOUNDARY`` に載っていないため参照されない）。
    """

    policy = latest_policy(db, project.id)
    decision = evaluate(
        IMPORT_OPERATION,
        SafetyContext(
            target_registered=project.registered_commit_sha is not None,
            owner_attested=project.owner_attested_at is not None,
            policy=to_snapshot(policy),
            requested_profile=policy.allowed_profile if policy is not None else None,
            boundaries={},
            human_approved=False,
            now=now,
        ),
    )
    reasons = [r.value for r in decision.reasons]
    if policy is None:
        reasons.append("policy_missing")
    if project.status != ProjectStatus.ACTIVE.value:
        reasons.append("project_not_active")
    if not registered_root_intact(project.root_ref, allowed_roots):
        reasons.append("target_path_changed")
    return policy, list(dict.fromkeys(reasons))


def import_internal_sarif(
    db: Session,
    *,
    project_id: uuid.UUID,
    commit_sha: str,
    source_name: str,
    sarif: object,
    allowed_roots: tuple[Path, ...],
    actor: str,
    now: datetime,
) -> tuple[Run, ImportCounts]:
    """内部の経路（能動検査・AI 監査の書き出し）の SARIF を取り込む（AL-065）。HTTP からは呼ばない。

    名前は ``INTERNAL_SOURCE_NAMES`` の完全一致に限り、文書の確度をそのまま使う。判定・監査・
    重複の扱いは API と同じ。拒否は監査に残して確定し、成功も確定する（API の処理と同じ）。
    文書の大きさ・入れ子の深さの上限は、内部で生成した辞書を受け取るため適用しない。
    """

    if source_name not in INTERNAL_SOURCE_NAMES:
        raise ImportRejected("not_internal_source", "not an internal source name")
    project = db.get(Project, project_id)
    if project is None:
        raise ImportRejected("not_found", "project not found")
    policy, reasons = import_gate(db, project, allowed_roots=allowed_roots, now=now)
    if reasons or policy is None:
        record_audit(
            db,
            actor=actor,
            action="run.import",
            entity_type="project",
            entity_id=str(project_id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={
                "operation": IMPORT_OPERATION.value,
                "reasons": list(reasons),
                "source_name": source_name,
                "internal": True,
            },
        )
        db.commit()
        raise ImportRejected("not_allowed", "import not permitted: " + ", ".join(reasons))
    repo = Path(project.root_ref)
    try:
        if resolve_commit(repo, commit_sha) != commit_sha:
            raise GitError("commit mismatch")
        known = tree_paths(repo, commit_sha)
    except GitError as e:
        raise ImportRejected(
            "unknown_commit", "commit not found in the registered repository"
        ) from e
    try:
        parsed = parse_sarif(sarif, source_name=source_name)
    except SarifError as e:
        raise ImportRejected("invalid_sarif", str(e)) from e
    try:
        run, counts = record_import(
            db,
            project_id=project_id,
            policy_id=policy.id,
            commit_sha=commit_sha,
            source_name=source_name,
            parsed=parsed,
            known_paths=known,
            digest=document_digest(sarif),
            actor=actor,
            now=now,
            internal=True,
        )
    except AlreadyImported:
        db.rollback()
        raise
    db.commit()
    return run, counts
