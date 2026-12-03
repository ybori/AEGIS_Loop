"""検査ジョブの実行器（AL-039 / FR04, FR05, T04）。

API で作成された run（queued）を取り出し、承認済みコミットを書き出して固定プロファイルの
検査器を実行し、結果を取り込む。

流れ:
1. 取り出し: `UPDATE runs SET status='policy_check' WHERE id=? AND status='queued'` で原子的に
   取得する（複数ワーカーが同じ run を実行しない）。
2. 実行時の再判定: 作成時に許可されていても、ポリシー失効・取消・境界喪失がありうるので
   START_STATIC_SCAN を既定拒否で再評価する。拒否は run=blocked と監査 denied。
3. 承認コミット（run.commit_sha）を gitsafe だけで作業ディレクトリへ書き出す
   （対象リポジトリは checkout しない・変更しない）。失敗は run=failed。
4. 検査器を順に実行。例外は「検査不能」（ScannerResult status=error）として記録し、合格にしない。
5. 取り込み: 全検査器 success（かつ検査器が黙って飛ばしたファイル＝coverage_gaps が無い。
   AL-085）のときだけ completed。一部でも success 以外なら partial。
   使える結果が 1 つも無い（検査器 0 件・全て error）なら failed。
6. 状態遷移はすべて比較交換（現在の状態が想定どおりのときだけ更新）。途中で停止（canceled）
   された run は上書きしない。作業ディレクトリは成否にかかわらず削除する。
"""

from __future__ import annotations

import logging
import re
import shutil
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from aegis_adapters.base import (
    ScannerAdapter,
    ScanRequest,
    UnsafeObservation,
    assert_observation_safe,
)
from aegis_core.runmachine import check_transition, is_terminal
from aegis_core.safety import BoundaryKind, BoundaryStatus, Operation, SafetyContext, evaluate
from aegis_core.scanning import ScannerKind, ScannerResult
from aegis_core.states import AuditOutcome, ProjectStatus, RunStatus, ScannerRunStatus

from .db.audit import Scalar, record_audit
from .db.models import Policy, Project, Run
from .gitsafe import GitError
from .ingest import ingest_result
from .policy import latest_policy, to_snapshot
from .registration import registered_root_intact
from .snapshot import SnapshotError, export_snapshot

log = logging.getLogger("aegis.scan_worker")

PYTHON_STATIC_V1 = "python-static-v1"

ScannerFactory = Callable[[str], Sequence[ScannerAdapter]]


class ScanWorkerError(RuntimeError):
    pass


def scanners_for_profile(
    profile: str,
    *,
    trivy_db_dir: Path,
    enable_bandit: bool = False,
    enable_opengrep: bool = False,
) -> list[ScannerAdapter]:
    """固定プロファイル → 検査器。未知のプロファイルは空（＝run は completed にならない）。

    任意コマンドや利用者指定のルールは受け付けない。Trivy の脆弱性 DB は管理工程（fetch_db）で
    取得済みのものを読み取り専用で使う。未取得・期限切れなら Trivy 側で partial になる。
    enable_bandit（運用者設定、既定無効。ADR-017）のときだけ Bandit を加える。固定イメージが
    無ければ Bandit は error を返し、run は partial になる（検査不能を合格にしない）。
    enable_opengrep（ADR-019）のときは関数・ファイル間 taint の Opengrep を加える。
    イメージが無ければ同様に error → partial。
    """

    if profile != PYTHON_STATIC_V1:
        return []
    from aegis_adapters.gitleaks import GitleaksScanner
    from aegis_adapters.semgrep import SemgrepScanner
    from aegis_adapters.trivy import TRIVY_DB_MIN_BYTES, TrivyScanner

    scanners: list[ScannerAdapter] = [
        SemgrepScanner(),
        GitleaksScanner(),
        # AL-121（G6-F9）: DB の本体が空・ほぼ空なら partial（metadata の鮮度だけで合格にしない）
        TrivyScanner(db_cache_dir=trivy_db_dir, min_db_bytes=TRIVY_DB_MIN_BYTES),
    ]
    if enable_bandit:
        from aegis_adapters.bandit import BanditScanner

        scanners.append(BanditScanner())
    if enable_opengrep:
        from aegis_adapters.opengrep import OpengrepScanner

        scanners.append(OpengrepScanner())
    return scanners


# --- 状態遷移（比較交換） -------------------------------------------------------------


def _advance(
    db: Session,
    run: Run,
    dst: RunStatus,
    *,
    actor: str,
    now: datetime,
    error_code: str | None = None,
    coverage_gaps: dict[str, int] | None = None,
    scanner_coverage_gaps: list[str] | None = None,
) -> bool:
    """run を src→dst に進める。DB 上の状態が src のままのときだけ更新し、監査と同時に確定する。

    coverage_gaps（書き出せなかったファイルの理由ごとの件数）があれば監査に残す（AL-081）。
    scanner_coverage_gaps（検査器が黙って飛ばしたファイルの "検査器:理由:件数"）も同様（AL-085）。

    他者（停止 API・別ワーカー）が先に状態を変えていたら何もせず False を返す。
    この関数の前に未確定の変更があれば、成功時は一緒に確定し、失敗時は破棄する。
    """

    src = RunStatus(run.status)
    if is_terminal(src):
        return False
    check_transition(src, dst)
    values: dict[str, object] = {"status": dst.value}
    if src is RunStatus.QUEUED and dst is RunStatus.POLICY_CHECK:
        values["started_at"] = now
    if dst is RunStatus.RUNNING and run.started_at is None:
        values["started_at"] = now
    if is_terminal(dst):
        values["ended_at"] = now
        if error_code is not None:
            values["error_code"] = error_code
    res = db.execute(
        update(Run)
        .where(Run.id == run.id, Run.status == src.value)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    if getattr(res, "rowcount", 0) != 1:
        db.rollback()
        db.refresh(run)
        return False
    outcome = AuditOutcome.ERROR if dst is RunStatus.FAILED else AuditOutcome.SUCCESS
    metadata: dict[str, Scalar | list[Scalar]] = {
        "from": src.value,
        "to": dst.value,
        "error_code": error_code,
    }
    if coverage_gaps:
        # 監査のメタデータはスカラーとその列だけ。理由（固定の語）と件数を "理由:件数" で残す
        metadata["coverage_gaps"] = [f"{r}:{n}" for r, n in sorted(coverage_gaps.items())]
    if scanner_coverage_gaps:
        metadata["scanner_coverage_gaps"] = list(scanner_coverage_gaps)
    record_audit(
        db,
        actor=actor,
        action="run.transition",
        entity_type="run",
        entity_id=str(run.id),
        outcome=outcome,
        at=now,
        metadata=metadata,
    )
    db.commit()
    db.refresh(run)
    return True


def claim_run(db: Session, run_id: uuid.UUID, *, actor: str, now: datetime) -> Run | None:
    """queued の run を原子的に取り出す（policy_check へ）。取れなければ None。"""

    run = db.get(Run, run_id)
    if run is None:
        return None
    db.refresh(run)  # 古い読み取りで判断しない
    if run.status != RunStatus.QUEUED.value:
        return None
    return run if _advance(db, run, RunStatus.POLICY_CHECK, actor=actor, now=now) else None


# --- 実行 -----------------------------------------------------------------------------


def _error_result(scanner: ScannerAdapter, code: str) -> ScannerResult:
    return ScannerResult(
        scanner=getattr(scanner, "name", "unknown"),
        kind=ScannerKind.STATIC,
        version="unknown",
        rule_namespace="aegis",
        status=ScannerRunStatus.ERROR,
        error_code=code,
    )


def _deny(db: Session, run: Run, reasons: list[str], *, actor: str, now: datetime) -> None:
    _advance(db, run, RunStatus.BLOCKED, actor=actor, now=now, error_code="not_allowed")
    # 停止済みで遷移しなかった場合も、拒否の判定は監査に残す
    record_audit(
        db,
        actor=actor,
        action="run.execute",
        entity_type="run",
        entity_id=str(run.id),
        outcome=AuditOutcome.DENIED,
        at=now,
        metadata={"reasons": list(reasons)},
    )
    db.commit()


def _authorize(
    db: Session,
    run: Run,
    *,
    static_boundary: BoundaryStatus,
    allowed_roots: tuple[Path, ...],
    now: datetime,
) -> tuple[Project | None, list[str]]:
    """実行時点での既定拒否の再判定。戻り値の reasons が空なら許可。"""

    project = db.get(Project, run.project_id)
    bound = db.get(Policy, run.policy_id)
    if project is None:
        return None, ["project_missing"]
    policy = latest_policy(db, project.id)
    decision = evaluate(
        Operation.START_STATIC_SCAN,
        SafetyContext(
            target_registered=project.registered_commit_sha is not None,
            owner_attested=project.owner_attested_at is not None,
            policy=to_snapshot(policy),
            # run 作成時に許可されたプロファイルが、今も最新ポリシーで許可されているか
            requested_profile=bound.allowed_profile if bound is not None else None,
            boundaries={
                BoundaryKind.STATIC_CONTAINER: static_boundary,
                BoundaryKind.DYNAMIC_VM: BoundaryStatus.UNVERIFIED,
            },
            human_approved=False,
            now=now,
        ),
    )
    reasons = [r.value for r in decision.reasons]
    if policy is None or bound is None:
        reasons.append("policy_missing")
    elif bound.revoked_at is not None:
        reasons.append("policy_revoked")  # run に紐付いた版が取り消された
    if project.status != ProjectStatus.ACTIVE.value:
        reasons.append("project_not_active")
    if not registered_root_intact(project.root_ref, allowed_roots):
        # 登録後に対象パスがシンボリックリンク等へすり替えられた（TOCTOU）
        reasons.append("target_path_changed")
    return project, list(dict.fromkeys(reasons))


def _scan_all(
    scanners: Sequence[ScannerAdapter],
    root: Path,
    *,
    profile: str,
    project_id: str,
    withheld_control_files: tuple[str, ...] = (),
) -> list[ScannerResult]:
    results: list[ScannerResult] = []
    for scanner in scanners:
        try:
            res = scanner.scan(
                ScanRequest(
                    snapshot_dir=root,
                    profile=profile,
                    project_id=project_id,
                    # AL-121: 書き出さなかった制御ファイル（秘密情報の検査器が欠けに数える）
                    withheld_control_files=withheld_control_files,
                )
            )
        except Exception as exc:  # 検査器の異常は「検査不能」（合格にしない）
            log.warning("scanner %s raised %s", getattr(scanner, "name", "?"), type(exc).__name__)
            res = _error_result(scanner, "scanner_exception")
        results.append(res)
    # ADR-019: Semgrep と同じ行の同じ種類の Opengrep 指摘は二重に出さない
    from aegis_adapters.opengrep import dedupe_results

    return dedupe_results(results)


def _ingest_all(
    db: Session, run: Run, results: list[ScannerResult], *, now: datetime
) -> list[ScannerResult]:
    """結果を取り込む。安全検証に通らない結果は観測を捨てて error として記録する。"""

    ingested: list[ScannerResult] = []
    for res in results:
        try:
            for obs in res.observations:
                assert_observation_safe(obs)
        except UnsafeObservation:
            log.warning("scanner %s returned unsafe observation; discarded", res.scanner)
            res = ScannerResult(
                scanner=res.scanner,
                kind=res.kind,
                version=res.version,
                rule_namespace=res.rule_namespace,
                status=ScannerRunStatus.ERROR,
                error_code="unsafe_observation",
            )
        ingest_result(db, run_id=run.id, project_id=run.project_id, result=res, now=now)
        ingested.append(res)
    return ingested


_GAP_TOKEN = re.compile(r"[a-z][a-z0-9_-]{0,63}")


def scanner_gap_items(results: Sequence[ScannerResult]) -> list[str]:
    """検査器が黙って飛ばしたファイルを "検査器:理由:件数" の列にする（AL-085。監査用）。

    検査器名・理由は固定の語の形のものだけをそのまま残す（それ以外は "other" に寄せる）。
    パスは含めない。
    """

    counts: dict[tuple[str, str], int] = {}
    for r in results:
        if not r.is_usable():
            continue
        name = r.scanner if _GAP_TOKEN.fullmatch(r.scanner) else "other"
        for reason, n in r.coverage_gaps:
            if isinstance(n, bool) or not isinstance(n, int) or n <= 0:
                continue
            key = (name, reason if _GAP_TOKEN.fullmatch(reason) else "other")
            counts[key] = counts.get(key, 0) + n
    return [f"{s}:{reason}:{n}" for (s, reason), n in sorted(counts.items())]


def _final_status(results: list[ScannerResult]) -> tuple[RunStatus, str | None]:
    usable = [r for r in results if r.is_usable()]
    if not results:
        return RunStatus.FAILED, "no_scanners"
    if not usable:
        return RunStatus.FAILED, "all_scanners_failed"
    # 検査器が success と言っても、黙って飛ばしたファイル（coverage_gaps）があれば完了にしない
    if all(r.status is ScannerRunStatus.SUCCESS and not r.coverage_gaps for r in results):
        return RunStatus.COMPLETED, None
    return RunStatus.PARTIAL, "scan_incomplete"


def _run_claimed(
    db: Session,
    run: Run,
    *,
    scanners: Sequence[ScannerAdapter],
    work_dir: Path,
    static_boundary: BoundaryStatus,
    allowed_roots: tuple[Path, ...],
    actor: str,
    now: datetime,
) -> None:
    # 2. 実行時の再判定
    project, reasons = _authorize(
        db, run, static_boundary=static_boundary, allowed_roots=allowed_roots, now=now
    )
    if reasons or project is None:
        _deny(db, run, reasons, actor=actor, now=now)
        return
    bound = db.get(Policy, run.policy_id)
    profile = bound.allowed_profile if bound is not None else ""
    if not scanners:
        # 未知のプロファイル: 何も検査できないので completed にしない
        _advance(db, run, RunStatus.FAILED, actor=actor, now=now, error_code="no_scanners")
        return
    if not _advance(db, run, RunStatus.RUNNING, actor=actor, now=now):
        return

    token = uuid.uuid4().hex[:12]
    workspace = work_dir / f"scan-{run.id}-{token}"  # 同時実行でも衝突しない
    try:
        # 3. 承認コミットの書き出し（対象リポジトリは変更しない）
        snap = workspace / "snapshot"
        try:
            snap_info = export_snapshot(Path(project.root_ref), run.commit_sha, snap)
        except (SnapshotError, GitError, OSError):
            _advance(db, run, RunStatus.FAILED, actor=actor, now=now, error_code="snapshot_failed")
            return
        # 4. 検査
        results = _scan_all(
            scanners,
            snap,
            profile=profile,
            project_id=str(project.id),
            withheld_control_files=snap_info.withheld_control_files,
        )
        if not _advance(db, run, RunStatus.NORMALIZING, actor=actor, now=now):
            return  # 実行中に停止された
        # 5. 取り込みと終端化（同一トランザクション。停止されていたら取り込みも破棄）
        ingested = _ingest_all(db, run, results, now=now)
        final, code = _final_status(ingested)
        if snap_info.coverage_gaps and final is RunStatus.COMPLETED:
            # 書き出せなかったファイル（上限超過・名前が UTF-8 でない等）がある＝未検査の範囲が
            # ある。完了扱いにしない
            final, code = RunStatus.PARTIAL, "snapshot_incomplete"
        _advance(
            db,
            run,
            final,
            actor=actor,
            now=now,
            error_code=code,
            coverage_gaps=snap_info.coverage_gap_counts(),
            scanner_coverage_gaps=scanner_gap_items(ingested),
        )
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


def execute_run(
    db: Session,
    *,
    run_id: uuid.UUID,
    scanners: Sequence[ScannerAdapter],
    work_dir: Path,
    static_boundary: BoundaryStatus,
    allowed_roots: tuple[Path, ...],
    actor: str,
    now: datetime,
) -> Run:
    """queued の run を 1 件実行する。queued でなければ（停止済み・他ワーカー実行中）何もしない。"""

    run, _ = _execute(
        db,
        run_id=run_id,
        scanners=scanners,
        work_dir=work_dir,
        static_boundary=static_boundary,
        allowed_roots=allowed_roots,
        actor=actor,
        now=now,
    )
    return run


def _execute(
    db: Session,
    *,
    run_id: uuid.UUID,
    scanners: Sequence[ScannerAdapter],
    work_dir: Path,
    static_boundary: BoundaryStatus,
    allowed_roots: tuple[Path, ...],
    actor: str,
    now: datetime,
) -> tuple[Run, bool]:
    run = claim_run(db, run_id, actor=actor, now=now)
    if run is None:
        current = db.get(Run, run_id)
        if current is None:
            raise ScanWorkerError("run not found")
        return current, False
    try:
        _run_claimed(
            db,
            run,
            scanners=scanners,
            work_dir=work_dir,
            static_boundary=static_boundary,
            allowed_roots=allowed_roots,
            actor=actor,
            now=now,
        )
    except Exception:
        # 想定外の失敗でも run を実行中のまま放置しない（合格にもしない）
        db.rollback()
        db.refresh(run)
        _advance(db, run, RunStatus.FAILED, actor=actor, now=now, error_code="worker_error")
        raise
    db.refresh(run)
    return run, True


@dataclass(frozen=True)
class Processed:
    run_id: uuid.UUID
    status: str
    error_code: str | None


def process_queued(
    db: Session,
    *,
    scanner_factory: ScannerFactory,
    work_dir: Path,
    static_boundary: BoundaryStatus,
    allowed_roots: tuple[Path, ...],
    actor: str,
    clock: Callable[[], datetime],
    limit: int = 10,
) -> list[Processed]:
    """queued の run を古い順に最大 limit 件実行する。実際に取り出せたものだけを返す。"""

    ids = list(
        db.scalars(
            select(Run.id)
            .where(Run.status == RunStatus.QUEUED.value)
            .order_by(Run.created_at, Run.id)
            .limit(limit)
        )
    )
    db.rollback()  # 読み取りトランザクションを閉じる（他プロセスの書き込みを妨げない）
    done: list[Processed] = []
    for run_id in ids:
        run = db.get(Run, run_id)
        policy = db.get(Policy, run.policy_id) if run is not None else None
        profile = policy.allowed_profile if policy is not None else ""
        try:
            run, executed = _execute(
                db,
                run_id=run_id,
                scanners=scanner_factory(profile),
                work_dir=work_dir,
                static_boundary=static_boundary,
                allowed_roots=allowed_roots,
                actor=actor,
                now=clock(),
            )
        except Exception as exc:  # 1 件の失敗で他の run を止めない（run 自体は failed 化済み）
            log.error("run %s failed in worker: %s", run_id, type(exc).__name__)
            db.rollback()
            failed = db.get(Run, run_id)
            if failed is not None:
                db.refresh(failed)
                done.append(Processed(run_id, failed.status, failed.error_code))
            continue
        if executed:
            done.append(Processed(run.id, run.status, run.error_code))
    return done
