"""差分の隔離適用と独立再検証ワーカー（AL-038 / ADR-013, FR11, T11）。

流れ:
1. 既定拒否の安全判定（VERIFY_REPAIR: ポリシー許可・静的コンテナ境界 VERIFIED・承認済み）。
2. 承認済み差分本文を読み、承認時の patch_digest と照合（改ざん検出）。
3. 承認時のコミットを「元」「候補」の 2 つの作業ディレクトリへ書き出す（対象は不変）。
4. 候補にだけ差分を厳密適用（validate_patch → 文脈完全一致）。失敗なら repair=failed。
5. 元・候補を別 run として同じ検査で検査。候補の結果は実リポジトリの指摘一覧に取り込まない。
6. 固定テストは境界実測 VERIFIED かつ利用者受け入れ時だけ実行（それ以外 unknown）。
   依存導入を受け入れたランナー（AL-042）は、元スナップショットの requirements.txt から 1 回だけ
   導入し、同じ依存を元・候補の両方に使う（requirements.txt は差分の禁止パス）。
7. AL-021 の verify() で判定し Verification を記録。作業ディレクトリは必ず削除。

AL-045 / ADR-020 §3: 元スナップショットに security_tests/（再現テスト）があれば、固定テストと
同じランナー（同じ受け入れ条件・隔離・合言葉・依存）で元・候補の両方に実行し、判定に渡す。
ランナーが無効なら結果は unknown（verified にならない）。監査には結果の種類と件数だけを残す。

AL-073 / ADR-026 案 G: 元または候補に security_tests/*.repro.json（ホスト側で判定する
再現テストの仕様）があれば、同じランナー（同じ受け入れ条件: `accept_static_container_boundary` と
`accept_target_test_execution` の両方かつ静的境界 VERIFIED（ADR-028）・隔離・依存）で固定の
実行器を元・候補の両方に動かし、ホストが観測を期待と比べた結果を判定に渡す。監査には結果の種類・件数・
判断不能の理由（固定語）だけを残す（引数・戻り値・出力は残さない）。
"""

from __future__ import annotations

import shutil
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sqlalchemy.orm import Session

from aegis_adapters.base import ScannerAdapter, ScanRequest
from aegis_core.applier import ApplyError, LineMap, apply_patch, line_maps
from aegis_core.patching import PatchRejected
from aegis_core.safety import BoundaryKind, BoundaryStatus, Operation, SafetyContext, evaluate
from aegis_core.scanning import Observation, ScannerKind, ScannerResult, fingerprint
from aegis_core.states import (
    AuditOutcome,
    RepairStatus,
    RunStatus,
    RunTrigger,
    ScannerRunStatus,
    Severity,
)
from aegis_core.verification import SideResult, TestOutcome, Verdict, VerificationInput

from .db.audit import record_audit
from .db.models import Finding, Project, Repair, Run, ScannerRun
from .gitsafe import GitError
from .host_repro import HostReproRun, has_host_repro_specs, host_repro_digest, unknown_run
from .policy import latest_policy, to_snapshot
from .registration import registered_root_intact
from .repairs import RepairError, load_patch_text, record_verification, require_patch_approval
from .runs import create_run, transition
from .snapshot import SnapshotError, export_snapshot
from .test_runner import (
    TestRunner,
    compare_repro_runs,
    compare_test_runs,
    dependency_audit,
    has_repro_tests,
    prepare_test_runner,
    repro_manifest_digest,
    repro_run_stats,
    run_host_repro_tests,
    run_repro_tests,
    run_stats,
    test_manifest_digest,
)

SEVERE = frozenset({Severity.HIGH, Severity.CRITICAL})


@dataclass(frozen=True)
class SideScan:
    scan_succeeded: bool
    severe_fingerprints: frozenset[str]
    all_fingerprints: frozenset[str]


def _side_fingerprint(
    project_id: uuid.UUID, namespace: str, o: Observation, maps: Mapping[str, LineMap]
) -> str:
    """候補側は差分の行対応で元の行番号へ戻してから指紋を作る。

    行が増減しただけで既存の指摘が「新規」に見える誤判定を防ぐ。差分で追加された行の
    指摘は元に存在し得ないため、元の指紋と一致しない専用の名前空間で指紋を作る。
    """

    lm = maps.get(o.relative_path)
    if lm is None or o.line is None:
        return o.fingerprint(str(project_id), namespace)
    old = lm.to_old(o.line)
    if old is None:
        return fingerprint(
            str(project_id), namespace + "#added", o.rule_id, o.relative_path, o.line
        )
    return fingerprint(str(project_id), namespace, o.rule_id, o.relative_path, old)


def _scan_side(
    db: Session,
    *,
    run: Run,
    project_id: uuid.UUID,
    root: Path,
    scanners: Sequence[ScannerAdapter],
    actor: str,
    now: datetime,
    line_map: Mapping[str, LineMap] | None = None,
    snapshot_complete: bool = True,
    withheld_control_files: tuple[str, ...] = (),
) -> SideScan:
    """片側を検査する。結果は ScannerRun に記録するが、指摘一覧には取り込まない。

    snapshot_complete=False（書き出せなかったファイルがある）なら、検査器が全て success でも
    その run を completed にしない（AL-081。判定側は coverage_gaps で別に不合格にする）。
    """

    for dst in (RunStatus.POLICY_CHECK, RunStatus.RUNNING):
        transition(db, run, dst, actor=actor, now=now)
    results: list[ScannerResult] = []
    for scanner in scanners:
        try:
            res = scanner.scan(
                ScanRequest(
                    snapshot_dir=root,
                    profile="verify",
                    project_id=str(project_id),
                    # AL-121: 書き出さなかった制御ファイル（秘密情報の検査器が欠けに数える）
                    withheld_control_files=withheld_control_files,
                )
            )
        except Exception:  # 検査器の異常は「検査不能」として扱う（合格にしない）
            res = ScannerResult(
                scanner=getattr(scanner, "name", "unknown"),
                kind=ScannerKind.STATIC,
                version="unknown",
                rule_namespace="aegis",
                status=ScannerRunStatus.ERROR,
                error_code="scanner_exception",
            )
        results.append(res)
        db.add(
            ScannerRun(
                run_id=run.id,
                scanner=res.scanner,
                version=res.version,
                rules_digest=res.rules_digest,
                status=res.status.value,
                duration_ms=res.duration_ms,
            )
        )
    transition(db, run, RunStatus.NORMALIZING, actor=actor, now=now)
    # AL-085: 検査器が黙って飛ばしたファイル（coverage_gaps）がある側は完全な検査とみなさない
    ok = bool(results) and all(
        r.status is ScannerRunStatus.SUCCESS and not r.coverage_gaps for r in results
    )
    if ok and not snapshot_complete:
        transition(
            db, run, RunStatus.PARTIAL, actor=actor, now=now, error_code="snapshot_incomplete"
        )
    else:
        transition(db, run, RunStatus.COMPLETED if ok else RunStatus.PARTIAL, actor=actor, now=now)
    maps = line_map or {}
    pairs = [
        (_side_fingerprint(project_id, r.rule_namespace, o, maps), o.severity)
        for r in results
        for o in r.observations
    ]
    return SideScan(
        scan_succeeded=ok,
        severe_fingerprints=frozenset(fp for fp, sev in pairs if sev in SEVERE),
        all_fingerprints=frozenset(fp for fp, _ in pairs),
    )


def _fail_repair(db: Session, repair: Repair, *, code: str, actor: str, now: datetime) -> None:
    repair.status = RepairStatus.FAILED.value
    record_audit(
        db,
        actor=actor,
        action="repair.apply",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.ERROR,
        at=now,
        metadata={"reason": code},
    )
    db.commit()


def _audit_repro(
    db: Session,
    repair: Repair,
    base: TestOutcome,
    cand: TestOutcome,
    runner: TestRunner,
    base_dir: Path,
    actor: str,
    now: datetime,
) -> None:
    """再現テストの結果を監査に残す（結果の種類と件数だけ。テストの内容・出力は残さない）。"""

    stats = repro_run_stats(runner, base_dir)
    record_audit(
        db,
        actor=actor,
        action="repair.repro_tests",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=(
            AuditOutcome.SUCCESS
            if base is TestOutcome.FAILED and cand is TestOutcome.PASSED
            else AuditOutcome.ERROR
        ),
        at=now,
        metadata={
            "baseline": base.value,
            "candidate": cand.value,
            "ran": stats.ran if stats is not None else None,
        },
    )


def _audit_host_repro(
    db: Session,
    repair: Repair,
    base: HostReproRun,
    cand: HostReproRun,
    actor: str,
    now: datetime,
) -> None:
    """ホスト判定の再現テストの結果を監査に残す（AL-073）。種類・件数・理由の固定語だけ。"""

    record_audit(
        db,
        actor=actor,
        action="repair.host_repro_tests",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=(
            AuditOutcome.SUCCESS
            if base.outcome is TestOutcome.FAILED and cand.outcome is TestOutcome.PASSED
            else AuditOutcome.ERROR
        ),
        at=now,
        metadata={
            "baseline": base.outcome.value,
            "candidate": cand.outcome.value,
            "cases": base.cases,
            "baseline_matched": base.matched,
            "candidate_matched": cand.matched,
            "baseline_error": base.error,
            "candidate_error": cand.error,
        },
    )


def run_repair_verification(
    db: Session,
    *,
    repair_id: uuid.UUID,
    artifacts_dir: Path,
    work_dir: Path,
    static_boundary: BoundaryStatus,
    scanners: Sequence[ScannerAdapter],
    test_runner: TestRunner,
    allowed_roots: tuple[Path, ...],
    actor: str,
    now: datetime,
    host_judged_repro: bool = False,
) -> tuple[Repair, Verdict]:
    """承認済み差分を隔離コピーへ適用し、元と候補を独立に再検査して判定する（AL-038）。

    host_judged_repro（AL-122 / AL-101 G6-F5）: ホスト側で判定する再現テスト（AL-073）を使うか。
    既定は使わない（設定 `accept_host_judged_repro`）。使わないときは仕様があっても実行せず、
    監査に denied を残し、判定は仕様が無いときと同じ（外部の指摘は unknown のまま）。
    """

    repair = db.get(Repair, repair_id)
    if repair is None:
        raise RepairError("not_found", "repair not found")
    if repair.status != RepairStatus.APPROVED.value:
        raise RepairError("not_approved", "repair must be approved before verification")
    finding = db.get(Finding, repair.finding_id)
    project = db.get(Project, finding.project_id) if finding else None
    if finding is None or project is None:
        raise RepairError("not_found", "finding or project not found")
    policy = latest_policy(db, project.id)

    # 1. 既定拒否の安全判定
    decision = evaluate(
        Operation.VERIFY_REPAIR,
        SafetyContext(
            target_registered=project.registered_commit_sha is not None,
            owner_attested=project.owner_attested_at is not None,
            policy=to_snapshot(policy),
            requested_profile=policy.allowed_profile if policy else None,
            boundaries={BoundaryKind.STATIC_CONTAINER: static_boundary},
            human_approved=True,
            now=now,
        ),
    )
    path_ok = registered_root_intact(project.root_ref, allowed_roots)
    if not decision.allowed or policy is None or not path_ok:
        reasons = [r.value for r in decision.reasons]
        if policy is None:
            reasons.append("policy_missing")
        if not path_ok:
            reasons.append("target_path_changed")  # 登録後のすり替え（TOCTOU）
        record_audit(
            db,
            actor=actor,
            action="repair.verify",
            entity_type="repair",
            entity_id=str(repair.id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"reasons": list(reasons)},
        )
        db.commit()
        raise RepairError("verify_not_allowed", ", ".join(reasons))

    # 1b. 差分の承認がまだ有効か（AL-120: ポリシーが変わった・期限が過ぎた承認では適用しない）
    require_patch_approval(
        db, repair, policy_digest=policy.digest, action="repair.verify", actor=actor, now=now
    )

    # 2. 承認済み差分（改ざん検出つき）
    patch_text = load_patch_text(db, artifacts_dir, repair)

    token = uuid.uuid4().hex[:12]
    workspace = work_dir / f"verify-{repair.id}-{token}"  # 同時実行でも衝突しない
    base_dir, cand_dir = workspace / "base", workspace / "candidate"
    try:
        # 3. 承認時のコミットを 2 つ書き出す（対象リポジトリは変更しない）
        try:
            base_info = export_snapshot(Path(project.root_ref), repair.base_sha, base_dir)
            cand_info = export_snapshot(Path(project.root_ref), repair.base_sha, cand_dir)
        except (SnapshotError, GitError) as e:
            _fail_repair(db, repair, code="snapshot_failed", actor=actor, now=now)
            raise RepairError("snapshot_failed", "cannot export approved commit") from e
        # 4. 候補にだけ差分を厳密適用
        try:
            apply_patch(cand_dir, patch_text)
        except (ApplyError, PatchRejected) as e:
            _fail_repair(db, repair, code=f"apply_failed:{e.code}", actor=actor, now=now)
            raise RepairError("apply_failed", e.message) from e

        # 5. 元・候補を別 run として検査
        runs: dict[str, Run] = {}
        for side in ("base", "cand"):
            run, _ = create_run(
                db,
                project_id=project.id,
                policy_id=policy.id,
                commit_sha=repair.base_sha,
                trigger=RunTrigger.MANUAL,
                idempotency_key=f"verify-{repair.id}-{side}-{token}",
                actor=actor,
                now=now,
            )
            runs[side] = run
        base_scan = _scan_side(
            db,
            run=runs["base"],
            project_id=project.id,
            root=base_dir,
            scanners=scanners,
            actor=actor,
            now=now,
            snapshot_complete=not base_info.coverage_gaps,
            withheld_control_files=base_info.withheld_control_files,
        )
        cand_scan = _scan_side(
            db,
            run=runs["cand"],
            project_id=project.id,
            root=cand_dir,
            scanners=scanners,
            actor=actor,
            now=now,
            line_map=line_maps(patch_text),
            snapshot_complete=not cand_info.coverage_gaps,
            withheld_control_files=cand_info.withheld_control_files,
        )

        # 6. 固定テスト（受け入れ時のみ実行。既定 unknown）。依存は元から 1 回だけ導入
        active_runner = prepare_test_runner(test_runner, base_dir, workspace / "deps")
        deps_meta = dependency_audit(active_runner)
        if deps_meta is not None:
            record_audit(
                db,
                actor=actor,
                action="repair.test_dependencies",
                entity_type="repair",
                entity_id=str(repair.id),
                outcome=(
                    AuditOutcome.ERROR if "dependency_error" in deps_meta else AuditOutcome.SUCCESS
                ),
                at=now,
                metadata=deps_meta,
            )
        base_tests: TestOutcome = active_runner.run(base_dir)
        cand_tests: TestOutcome = active_runner.run(cand_dir)
        # 実行件数が減る・スキップが増えるなら候補は不合格（テスト偽装の対策）
        cand_tests = compare_test_runs(
            base_tests,
            cand_tests,
            run_stats(active_runner, base_dir),
            run_stats(active_runner, cand_dir),
        )

        # 6b. 再現テスト（AL-045）。元に security_tests/ があるときだけ、同じランナーで実行
        repro_present = has_repro_tests(base_dir)
        base_repro = cand_repro = TestOutcome.UNKNOWN
        if repro_present:
            base_repro = run_repro_tests(active_runner, base_dir)
            cand_repro = run_repro_tests(active_runner, cand_dir)
            # 候補は元と同じ件数の再現テストを実行していなければ判定材料にしない
            cand_repro = compare_repro_runs(
                base_repro,
                cand_repro,
                repro_run_stats(active_runner, base_dir),
                repro_run_stats(active_runner, cand_dir),
            )
            _audit_repro(db, repair, base_repro, cand_repro, active_runner, base_dir, actor, now)

        # 6c. ホスト側で判定する再現テスト（AL-073）。仕様が片側にでもあれば両側で実行する。
        # AL-122: 設定で受け入れていなければ実行せず、判定の材料にもしない（既定は無効）
        host_specs = has_host_repro_specs(base_dir) or has_host_repro_specs(cand_dir)
        host_present = host_specs and host_judged_repro
        base_host = cand_host = unknown_run("not_present")
        if host_specs and not host_judged_repro:
            record_audit(
                db,
                actor=actor,
                action="repair.host_repro_tests",
                entity_type="repair",
                entity_id=str(repair.id),
                outcome=AuditOutcome.DENIED,
                at=now,
                metadata={"skipped": "not_accepted"},
            )
        if host_present:
            base_host = run_host_repro_tests(active_runner, base_dir)
            cand_host = run_host_repro_tests(active_runner, cand_dir)
            if cand_host.cases != base_host.cases:
                # 件数が元と違えば候補の結果を判定材料にしない（仕様のダイジェストでも比べる）
                cand_host = unknown_run("count_mismatch", cand_host.cases)
            _audit_host_repro(db, repair, base_host, cand_host, actor, now)

        vin = VerificationInput(
            baseline=SideResult(
                base_scan.scan_succeeded and not base_info.coverage_gaps,
                base_tests,
                test_manifest_digest(base_dir),
                base_scan.severe_fingerprints,
                base_scan.all_fingerprints,
                repro=base_repro,
                repro_manifest_digest=repro_manifest_digest(base_dir),
                host_repro=base_host.outcome,
                host_repro_digest=host_repro_digest(base_dir),
            ),
            candidate=SideResult(
                cand_scan.scan_succeeded and not cand_info.coverage_gaps,
                cand_tests,
                test_manifest_digest(cand_dir),
                cand_scan.severe_fingerprints,
                cand_scan.all_fingerprints,
                repro=cand_repro,
                repro_manifest_digest=repro_manifest_digest(cand_dir),
                host_repro=cand_host.outcome,
                host_repro_digest=host_repro_digest(cand_dir),
            ),
            target_fingerprint=finding.fingerprint,
            patch_approved=True,
            repro_present=repro_present,
            host_repro_present=host_present,
            host_repro_accepted=host_judged_repro,
        )
        # 7. 判定と記録
        repair, verdict = record_verification(
            db,
            repair,
            baseline_run_id=runs["base"].id,
            candidate_run_id=runs["cand"].id,
            vin=vin,
            actor=actor,
            now=now,
        )
        db.commit()
        return repair, verdict
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
