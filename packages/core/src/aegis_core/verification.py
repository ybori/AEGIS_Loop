"""独立再検証の判定（AL-021 / FR11, T11）。

元コミットと候補コミットを、同じ固定テストマニフェストと同じ検査プロファイルで、
別々の環境で検査した結果を比較する。verified にするのは次を全て満たすときだけ:
- 対象の指摘が候補で解消している
- 元・候補とも固定回帰テストが成功している（test manifest 一致）
- 候補に重大な新規指摘がない
- 差分が承認済み
いずれかが失敗・不明なら verified にしない（02-design §8、FR11）。

AL-045 / ADR-020 §3（再現テスト）: 対象リポジトリに security_tests/ があれば（repro_present）、
- 再現テストのマニフェストは元・候補で一致し、空でないこと（不一致は fail）
- 元で失敗し（FAILED）、候補で合格する（PASSED）こと
を追加で求める。元で合格（穴を再現できていない）・実行不能は unknown、候補で失敗は fail。
対象の指摘が元の検査に無い（外部の指摘など）場合、上の条件を満たしても verified にしない
（AL-072 / ADR-026 Q2）。再現テストは対象コードと同じプロセスで動き、作り込んだコードで合格を
装える（AL-071 の実験 E1）。同じプロセスの再現テストだけが根拠の判定は REPRO_ONLY_IN_PROCESS
（unknown）とする（判定をテストの外に置く形式は下の AL-073）。対象が元の検査にあり候補で
消えた場合は、検査の結果も根拠になるため従来どおり。

AL-073 / ADR-026 案 G（ホスト側で判定する再現テスト）: 対象リポジトリに
`security_tests/*.repro.json` があれば（host_repro_present）、
- 仕様のダイジェストが元・候補の両方にあり（片側だけ・空は unknown）、一致すること（不一致は fail）
- 元で期待と不一致（FAILED）、候補で全件一致（PASSED）であること
を追加で求める。判定はコンテナの中の申告ではなく、ホストの固定コードが観測した戻り値・例外の型を
期待と比べた結果なので、対象が元の検査に無い場合も「直った」の根拠にできる
（REPRO_ONLY_IN_PROCESS を付けない）。同じプロセスの unittest の再現テストがあれば、
その条件（AL-045・AL-072）も従来どおり求める。

判定の根拠（ADR-026 推奨 3）: 固定テスト・unittest の再現テストは対象コードと同じプロセスで動き、
その報告を使う（in_process）。ホスト側で判定する再現テストの結果を使ったら host_judged。
テストの結果（合格・不合格）を判定に使ったかを `result_basis` で返し、判定・監査・画面に残す。

ここは純粋な判定。実際の適用・検査実行は隔離環境（worker）が行い、その結果を渡す。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from .states import VerificationResult


class VerificationReason(StrEnum):
    OK = "ok"
    TARGET_FINDING_STILL_PRESENT = "target_finding_still_present"
    BASELINE_TESTS_NOT_PASSED = "baseline_tests_not_passed"
    CANDIDATE_TESTS_NOT_PASSED = "candidate_tests_not_passed"
    MANIFEST_MISMATCH = "manifest_mismatch"
    NEW_SEVERE_FINDINGS = "new_severe_findings"
    # 元の検査で修正対象が見つからない（再検証で動かさない検査器の指摘など）。直ったか判断できない
    TARGET_NOT_IN_BASELINE = "target_not_in_baseline"
    NEW_FINDINGS = "new_findings"  # 重大度を問わず、差分で増えた指摘（赤チーム検証）
    PATCH_NOT_APPROVED = "patch_not_approved"
    SCAN_INCOMPLETE = "scan_incomplete"
    # 再現テスト（AL-045 / ADR-020 §3）
    REPRO_MANIFEST_MISMATCH = "repro_manifest_mismatch"  # 再現テストが元・候補で異なる
    REPRO_DOES_NOT_REPRODUCE = "repro_does_not_reproduce"  # 元で合格（穴を再現できていない）
    REPRO_STILL_FAILS = "repro_still_fails"  # 候補で失敗（直っていない）
    REPRO_UNKNOWN = "repro_unknown"  # 実行できない・結果が読めない
    # 能動検査の再検証（AL-056）: 対象に届かなかった送信がある・1 本も送っていない。どれも判断不能
    BASELINE_UNREACHABLE = "baseline_unreachable"  # 修正前の対象に応答の無い送信があった
    CANDIDATE_UNREACHABLE = "candidate_unreachable"  # 修正後の対象に応答の無い送信があった
    NO_PROBES_REPLAYED = "no_probes_replayed"  # どちらかの側でプローブを 1 本も送っていない
    # AL-072 / ADR-026 Q2: 対象が元の検査に無く、同じプロセスで動く再現テストの失敗→合格だけが
    # 「直った」の根拠。テストの報告は偽装できるため判断不能（unknown）とする
    REPRO_ONLY_IN_PROCESS = "repro_only_in_process"


class TestOutcome(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    UNKNOWN = "unknown"


class ResultBasis(StrEnum):
    """判定に使ったテストの結果が、どこで得られたか（ADR-026 推奨 3）。

    - IN_PROCESS: 固定テスト・再現テストの結果（合格・不合格）を 1 つ以上使った。
      テストは対象コードと同じプロセスで動き、その報告（件数）を使っている。
      正しさの証明ではなく「テストが合格と報告した」こと。
    - HOST_JUDGED: ホスト側で判定する再現テスト（ADR-026 案 G、AL-073）の結果を使った。コンテナの
      中では関数の戻り値・例外の型を観測するだけで、合否はホストの固定コードが期待と比べて決める。
      固定テスト（あれば）は同じプロセスで動く報告のまま。
    - NONE: テストの結果を使っていない（実行しなかった・結果が分からない）。
    """

    IN_PROCESS = "in_process"
    HOST_JUDGED = "host_judged"
    NONE = "none"


@dataclass(frozen=True)
class SideResult:
    """片側（元 or 候補）の検査・テスト結果。"""

    scan_succeeded: bool  # 対象検査が success/partial ではなく完全 success か
    tests: TestOutcome
    test_manifest_digest: str
    severe_fingerprints: frozenset[str] = field(default_factory=frozenset)
    # 重大度を問わない全指紋。対象の残存確認に使う（対象が medium 以下でも見逃さない）
    all_fingerprints: frozenset[str] = field(default_factory=frozenset)
    # 再現テスト（security_tests/）の結果とマニフェスト（AL-045）。無いときは既定値
    repro: TestOutcome = TestOutcome.UNKNOWN
    repro_manifest_digest: str = ""
    # ホスト側で判定する再現テスト（security_tests/*.repro.json、AL-073）の結果と仕様のダイジェスト
    host_repro: TestOutcome = TestOutcome.UNKNOWN
    host_repro_digest: str = ""


@dataclass(frozen=True)
class VerificationInput:
    baseline: SideResult
    candidate: SideResult
    target_fingerprint: str
    patch_approved: bool
    # 元のスナップショットに再現テストがあるか（AL-045）
    repro_present: bool = False
    # 元または候補のスナップショットにホスト判定の再現テストの仕様があるか（AL-073）
    host_repro_present: bool = False


def _repro_reasons(vin: VerificationInput) -> tuple[list[VerificationReason], bool]:
    """再現テストの理由と「再現テストで対象が直ったと示せたか」を返す。"""

    base, cand = vin.baseline, vin.candidate
    if not base.repro_manifest_digest or base.repro_manifest_digest != cand.repro_manifest_digest:
        return [VerificationReason.REPRO_MANIFEST_MISMATCH], False
    reasons: list[VerificationReason] = []
    if base.repro is TestOutcome.UNKNOWN or cand.repro is TestOutcome.UNKNOWN:
        reasons.append(VerificationReason.REPRO_UNKNOWN)
    if base.repro is TestOutcome.PASSED:
        reasons.append(VerificationReason.REPRO_DOES_NOT_REPRODUCE)
    if cand.repro is TestOutcome.FAILED:
        reasons.append(VerificationReason.REPRO_STILL_FAILS)
    fixed = base.repro is TestOutcome.FAILED and cand.repro is TestOutcome.PASSED
    return reasons, fixed


def _host_repro_reasons(vin: VerificationInput) -> tuple[list[VerificationReason], bool]:
    """ホスト判定の再現テストの理由と「直ったと示せたか」を返す（AL-073）。

    仕様が片側に無い（ダイジェストが空）なら判断不能、両側にあって異なれば不合格（AL-045 と同じ）。
    """

    base, cand = vin.baseline, vin.candidate
    if not base.host_repro_digest or not cand.host_repro_digest:
        return [VerificationReason.REPRO_UNKNOWN], False
    if base.host_repro_digest != cand.host_repro_digest:
        return [VerificationReason.REPRO_MANIFEST_MISMATCH], False
    reasons: list[VerificationReason] = []
    if base.host_repro is TestOutcome.UNKNOWN or cand.host_repro is TestOutcome.UNKNOWN:
        reasons.append(VerificationReason.REPRO_UNKNOWN)
    if base.host_repro is TestOutcome.PASSED:
        reasons.append(VerificationReason.REPRO_DOES_NOT_REPRODUCE)
    if cand.host_repro is TestOutcome.FAILED:
        reasons.append(VerificationReason.REPRO_STILL_FAILS)
    fixed = base.host_repro is TestOutcome.FAILED and cand.host_repro is TestOutcome.PASSED
    return reasons, fixed


@dataclass(frozen=True)
class ActiveFixInput:
    """能動検査（動的）での修正の再検証入力（AL-037 / ADR-020, ADR-024）。

    固定検査器が同じ ProbeSpec を、修正前（baseline）と修正後（candidate）の隔離対象に対して
    再生した結果。確認済み所見のキー集合（path/param/class）で比較する。
    """

    target_key: tuple[str, str, str]
    baseline_confirmed: frozenset[tuple[str, str, str]]
    candidate_confirmed: frozenset[tuple[str, str, str]]
    # 各側で実際に再生したプローブから計算したダイジェスト（AL-056。共通の値を両方に渡さない）
    probe_manifest_digest_baseline: str
    probe_manifest_digest_candidate: str
    patch_approved: bool
    # 各側で送ったプローブ数と、そのうち対象から応答を受け取れた数（AL-056）。
    # 既定の 0 は「送っていない」で、PASS にはならない（到達の根拠が無ければ直ったと言わない）。
    baseline_probes_sent: int = 0
    baseline_probes_reached: int = 0
    candidate_probes_sent: int = 0
    candidate_probes_reached: int = 0


def verify_active_fix(vin: ActiveFixInput) -> Verdict:
    """能動検査で「悪用が成立しなくなった」ことの判定。PASS は全条件を満たすときだけ。

    再現テスト（ADR-020 §3）と同じ意味づけ: 修正前に悪用が再現し修正後は再現せず、同じ
    プローブを再生し、新たな悪用成立が無く、差分が承認済み。能動検査の確認は固定オラクルが
    「実際に成立した」ものだけなので、ここも固定ツールの再生結果だけで判断する（AI 出力は不使用）。

    AL-056: 確認済み所見が無いことは、対象に届いて初めて「悪用が成立しない」の根拠になる。
    どちらかの側でプローブを 1 本も送っていない・応答を受け取れなかった送信があるなら UNKNOWN
    （検査不能を合格にしない）。確定的な不合格理由（まだ悪用可・新たな悪用・未承認）は従来どおり優先。
    """

    reasons: list[VerificationReason] = []
    if not vin.patch_approved:
        reasons.append(VerificationReason.PATCH_NOT_APPROVED)
    # 同じプローブを再生していなければ比較にならない（検査を弱めていないことの担保）。
    if (
        not vin.probe_manifest_digest_baseline
        or vin.probe_manifest_digest_baseline != vin.probe_manifest_digest_candidate
    ):
        reasons.append(VerificationReason.REPRO_MANIFEST_MISMATCH)
    # 対象に届いたことが示せなければ、所見が無いことは「直った」の根拠にならない（AL-056）。
    if vin.baseline_probes_sent <= 0 or vin.candidate_probes_sent <= 0:
        reasons.append(VerificationReason.NO_PROBES_REPLAYED)
    if vin.baseline_probes_sent > 0 and vin.baseline_probes_reached != vin.baseline_probes_sent:
        reasons.append(VerificationReason.BASELINE_UNREACHABLE)
    if vin.candidate_probes_sent > 0 and vin.candidate_probes_reached != vin.candidate_probes_sent:
        reasons.append(VerificationReason.CANDIDATE_UNREACHABLE)
    # 修正前に対象の悪用が成立していなければ「直った」とは言えない（不明扱い）。
    if vin.target_key not in vin.baseline_confirmed:
        reasons.append(VerificationReason.REPRO_DOES_NOT_REPRODUCE)
    # 修正後も対象の悪用が成立するなら直っていない（確定的な不合格）。
    if vin.target_key in vin.candidate_confirmed:
        reasons.append(VerificationReason.REPRO_STILL_FAILS)
    # 修正後に、修正前に無かった新たな悪用成立があれば不可（穴のすり替え防止）。
    new_confirmed = vin.candidate_confirmed - vin.baseline_confirmed - {vin.target_key}
    if new_confirmed:
        reasons.append(VerificationReason.NEW_FINDINGS)

    if reasons:
        indeterminate = {
            VerificationReason.REPRO_MANIFEST_MISMATCH,
            VerificationReason.REPRO_DOES_NOT_REPRODUCE,
            VerificationReason.NO_PROBES_REPLAYED,
            VerificationReason.BASELINE_UNREACHABLE,
            VerificationReason.CANDIDATE_UNREACHABLE,
        }
        definite = [r for r in reasons if r not in indeterminate]
        result = VerificationResult.FAIL if definite else VerificationResult.UNKNOWN
        return Verdict(result=result, reasons=tuple(dict.fromkeys(reasons)))
    return Verdict(result=VerificationResult.PASS, reasons=(VerificationReason.OK,))


@dataclass(frozen=True)
class Verdict:
    result: VerificationResult
    reasons: tuple[VerificationReason, ...]
    # 判定に使ったテストの結果の根拠（AL-072 / ADR-026 推奨 3）。能動検査の再検証はテストを使わない
    basis: ResultBasis = ResultBasis.NONE


def verify(vin: VerificationInput) -> Verdict:
    """再検証の判定。verified は全条件を満たすときのみ。"""

    reasons: list[VerificationReason] = []

    if not vin.patch_approved:
        reasons.append(VerificationReason.PATCH_NOT_APPROVED)

    # 固定テストマニフェストは元・候補で一致していなければならない（テストを弱めていない）
    if vin.baseline.test_manifest_digest != vin.candidate.test_manifest_digest:
        reasons.append(VerificationReason.MANIFEST_MISMATCH)

    if not vin.baseline.scan_succeeded or not vin.candidate.scan_succeeded:
        reasons.append(VerificationReason.SCAN_INCOMPLETE)

    if vin.baseline.tests is not TestOutcome.PASSED:
        reasons.append(VerificationReason.BASELINE_TESTS_NOT_PASSED)
    if vin.candidate.tests is not TestOutcome.PASSED:
        reasons.append(VerificationReason.CANDIDATE_TESTS_NOT_PASSED)

    # 再現テスト（AL-045）: 元で失敗し候補で合格したときだけ「直った」根拠になる
    repro_fixed = False
    if vin.repro_present:
        repro_reasons, repro_fixed = _repro_reasons(vin)
        reasons.extend(repro_reasons)
    # ホスト判定の再現テスト（AL-073）: 元で不一致・候補で全件一致なら「直った」根拠になる
    host_fixed = False
    if vin.host_repro_present:
        host_reasons, host_fixed = _host_repro_reasons(vin)
        reasons.extend(host_reasons)

    # 元の検査で対象が見つからなければ、候補で消えたことは「直った」証拠にならない
    # （チーム B の検証で判明: 再検証で動かさない検査器の指摘が verified になり得た）。
    # 再現テストが元で失敗し候補で合格した場合だけ、それを直った根拠とする（ADR-020 §3）。
    # AL-072 / ADR-026 Q2: ただし再現テストは同じプロセスで動き偽装できるため、それだけを根拠に
    # verified にはしない（REPRO_ONLY_IN_PROCESS、判断不能）。
    # AL-073: ホスト側で判定する再現テストが元で不一致・候補で全件一致なら、それを根拠にできる
    # （判定はコンテナの外。仕様の入力を見分ける修正は通る、という黒箱試験の限界は残る）。
    baseline_all_fps = vin.baseline.all_fingerprints | vin.baseline.severe_fingerprints
    if vin.target_fingerprint not in baseline_all_fps and not host_fixed:
        reasons.append(
            VerificationReason.REPRO_ONLY_IN_PROCESS
            if repro_fixed
            else VerificationReason.TARGET_NOT_IN_BASELINE
        )

    # 対象の指摘が候補にまだあるなら未解消（重大度を問わず確認する）
    candidate_all = vin.candidate.all_fingerprints | vin.candidate.severe_fingerprints
    if vin.target_fingerprint in candidate_all:
        reasons.append(VerificationReason.TARGET_FINDING_STILL_PRESENT)

    # 候補に、元に無い重大な新規指摘があれば不可
    new_severe = vin.candidate.severe_fingerprints - vin.baseline.severe_fingerprints
    new_severe -= {vin.target_fingerprint}
    if new_severe:
        reasons.append(VerificationReason.NEW_SEVERE_FINDINGS)

    # 重大度を問わず、差分で増えた指摘があれば不可。修正対象の行を少し書き換えて
    # 「別の指摘」に見せかける・偽装用の書き方を足す、といった手口を防ぐ（赤チーム検証）。
    baseline_all = vin.baseline.all_fingerprints | vin.baseline.severe_fingerprints
    new_any = candidate_all - baseline_all - {vin.target_fingerprint}
    if new_any and not new_severe:
        reasons.append(VerificationReason.NEW_FINDINGS)

    if reasons:
        # 確定的な不合格理由が 1 つでもあれば fail。「分からない」理由だけなら unknown。
        # どちらも verified にはしない（区別は利用者への説明のため）。
        # 検査未完了は従来どおり fail（AL-021 の固定テスト）。テスト不明だけが unknown。
        indeterminate = {
            VerificationReason.TARGET_NOT_IN_BASELINE,
            VerificationReason.REPRO_ONLY_IN_PROCESS,
            VerificationReason.REPRO_DOES_NOT_REPRODUCE,
            VerificationReason.REPRO_UNKNOWN,
            *(
                [VerificationReason.BASELINE_TESTS_NOT_PASSED]
                if vin.baseline.tests is TestOutcome.UNKNOWN
                else []
            ),
            *(
                [VerificationReason.CANDIDATE_TESTS_NOT_PASSED]
                if vin.candidate.tests is TestOutcome.UNKNOWN
                else []
            ),
        }
        definite = [r for r in reasons if r not in indeterminate]
        result = VerificationResult.FAIL if definite else VerificationResult.UNKNOWN
        return Verdict(
            result=result, reasons=tuple(dict.fromkeys(reasons)), basis=result_basis(vin)
        )
    return Verdict(
        result=VerificationResult.PASS, reasons=(VerificationReason.OK,), basis=result_basis(vin)
    )


def result_basis(vin: VerificationInput) -> ResultBasis:
    """判定に使ったテストの結果の根拠（ADR-026 推奨 3）。

    ホスト判定の再現テスト（仕様があるとき）の結果が 1 つでも合格・不合格なら host_judged
    （AL-073）。そうでなく、固定テスト、または（再現テストがあるときの）再現テストの結果が
    1 つでも合格・不合格なら、同じプロセスで動くテストの報告を使っている。すべて「分からない」なら
    使っていない。
    """

    if vin.host_repro_present and any(
        o is not TestOutcome.UNKNOWN for o in (vin.baseline.host_repro, vin.candidate.host_repro)
    ):
        return ResultBasis.HOST_JUDGED
    outcomes = [vin.baseline.tests, vin.candidate.tests]
    if vin.repro_present:
        outcomes += [vin.baseline.repro, vin.candidate.repro]
    if any(o is not TestOutcome.UNKNOWN for o in outcomes):
        return ResultBasis.IN_PROCESS
    return ResultBasis.NONE
