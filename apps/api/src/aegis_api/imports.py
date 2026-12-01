"""外部の検出結果（SARIF）の取り込み（AL-044 / ADR-020 §2, FR04, FR05, NFR01）。

SARIF は信頼しないデータ。API 層で本文の大きさ・JSON の入れ子の深さを先に制限し、
解析は aegis_adapters.sarif（純粋関数）で行う。ここでは次を担う:

- 対象コミットの木（gitsafe の ls-tree のみ）に存在するパスの集合を得て、存在しない
  パスの指摘を捨てて数える（スナップショット外を指す指摘を取り込まない）。
- 取り込みを run（trigger=import）として記録する。run は作成から終端化までを 1 つの
  トランザクションで行い、queued のまま確定しない（検査ワーカーに拾わせない）。
- 同じ (プロジェクト, コミット, 取り込み元, SARIF の sha256) の再送は重複として拒否する。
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

from aegis_adapters.sarif import FIXED_SUMMARY, SarifParse, build_result
from aegis_core.scanning import normalize_path
from aegis_core.states import AuditOutcome, RunStatus, RunTrigger

from .db.audit import record_audit
from .db.models import Run
from .gitsafe import GitError, run_git
from .ingest import ingest_result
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
) -> tuple[Run, ImportCounts]:
    """取り込みを run として記録し、指摘を既存の取り込み処理に乗せる（commit は呼び出し側）。"""

    key = import_key(project_id, commit_sha, source_name, digest)
    existing = db.scalar(select(Run).where(Run.idempotency_key == key))
    if existing is not None:
        raise AlreadyImported(existing.id)

    kept = tuple(o for o in parsed.observations if o.relative_path in known_paths)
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
            "source_name": source_name,
            "commit_sha": commit_sha,
            "sarif_sha256": digest,
            **counts.as_metadata(),
        },
    )
    return run, counts
