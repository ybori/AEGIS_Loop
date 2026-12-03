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
`security_tests/*.repro.json` があり（host_repro_present）、設定で受け入れていれば
（host_repro_accepted。AL-122 / AL-101 G6-F5 で追加、既定は偽で使わない）、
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
    # 能動検査の再検証（AL-122 / AL-054 H-1 の残り）: 修正後が修正前と同じ到達の振る舞いを示せない。
    # どれも判断不能（応答が来ても、検査器が対象のコードを通ったと言えない）
    CONTROL_NOT_COMPARABLE = "control_not_comparable"  # 無害な対照の要求が両側で揃っていない
    CANDIDATE_CONTROL_MISMATCH = "candidate_control_mismatch"  # 対照の応答が修正前と違う
    CANDIDATE_TARGET_ERROR = (
        "candidate_target_error"  # 対象の入口への確認が 5xx・新たな 404・410 等
    )
    # AL-122 再レビュー（N1）: 対象の入口の対照の応答に、入口が動いている手がかりが無い
    # （空の本文・404・410・5xx で、対照の値も返さない。消えた入口と区別できない）
    CONTROL_NOT_INFORMATIVE = "control_not_informative"
    # AL-122 再々レビュー（M1）・3 回目の再レビュー（N-A・N-B）: 判定が応答に出る表示に頼り、
    # 悪用がその表示より前に成立するクラス（ERROR_OBSERVED_CLASSES）で、修正後の確認の応答が
    # 対照と完全に同じ（2xx、要約まで一致）でない。悪用の表示を隠しただけの修正後と区別できない
    # （検査できない）
    CANDIDATE_TARGET_UNOBSERVABLE = "candidate_target_unobservable"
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
    # ホスト判定の再現テストを根拠に使うことを設定で受け入れたか（AL-122 / AL-101 G6-F5）。
    # 既定は偽で、偽ならホスト判定の結果は判定にも根拠にも使わない（仕様が無いときと同じ）
    host_repro_accepted: bool = False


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


def _host_repro_used(vin: VerificationInput) -> bool:
    """ホスト判定の再現テストを判定に使うか（仕様があり、かつ設定で受け入れた。AL-122）。"""

    return vin.host_repro_present and vin.host_repro_accepted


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


# 入口ごとに要る、互いに異なる対照の値の数（AL-122 再レビュー N1）
MIN_CONTROLS_PER_ENTRY = 2


@dataclass(frozen=True)
class ControlObservation:
    """無害な対照の要求 1 本の応答の要約（AL-122 再レビュー N1）。

    value は再検証ごとに乱数で作った無害な値（両側で同じ値を送る）。status は応答の状態コード
    （届かなければ None）。他は応答の要約（`aegis_adapters.active_tester.ControlResponse`）:
    本文・Location は対照の値を固定の印に置き換えたうえでダイジェストにする。body_digest が空なら
    要約が無い（比べられない）。
    """

    entry: tuple[str, str]
    value: str
    status: int | None
    content_type: str = ""
    body_digest: str = ""
    body_empty: bool = True
    body_reflected: bool = False
    location_digest: str = ""
    location_reflected: bool = False


@dataclass(frozen=True)
class TargetObservation:
    """修正後の、対象の入口への確認（攻撃の spec）1 本の応答の要約。

    AL-122 3 回目の再レビュー（N-A）。status は応答の状態コード（届かなければ None）。他は
    ControlObservation と同じ形の要約（`aegis_adapters.active_tester.ControlResponse`）で、
    本文・Location は送った固定のペイロードを固定の印に置き換えたうえでダイジェストにする。
    body_digest が空なら要約が無い（比べられない）。
    """

    status: int | None
    content_type: str = ""
    body_digest: str = ""
    body_empty: bool = True
    body_reflected: bool = False
    location_digest: str = ""
    location_reflected: bool = False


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
    # AL-122（AL-054 H-1 の残り）・再レビュー（N1）: 各側の、無害な対照の要求（入口 (path, param)
    # ごとに MIN_CONTROLS_PER_ENTRY 本以上、値は両側で同じ）の応答の要約と、対象の入口への確認
    # （target_key の spec）の応答の状態コード。既定の空は「対照を送っていない」で、PASS には
    # ならない。
    baseline_controls: tuple[ControlObservation, ...] = ()
    candidate_controls: tuple[ControlObservation, ...] = ()
    baseline_target_statuses: tuple[int | None, ...] = ()
    candidate_target_statuses: tuple[int | None, ...] = ()
    # AL-122 3 回目の再レビュー（N-A）: 修正後の、対象の入口への確認の応答の要約（送った順、
    # candidate_target_statuses と同じ数）。ERROR_OBSERVED_CLASSES では、これが対照と完全に同じで
    # なければ PASS にしない。既定の空は「要約が無い」で、そのクラスでは PASS にならない。
    candidate_target_responses: tuple[TargetObservation, ...] = ()
    # open-redirect を確かめる入口。正しい修正でも無害な値への Location が変わりうる（例: 値 → "/"）
    # ので、対照の Location の違いだけは許す（状態コード・本文などは同じでなければならない）。
    redirect_entries: frozenset[tuple[str, str]] = frozenset()


def _same_control_response(b: ControlObservation, c: ControlObservation, redirect: bool) -> bool:
    """同じ値の対照への応答が、修正前と修正後で同じか（状態コードは完全一致）。"""

    if (
        b.status != c.status
        or b.content_type != c.content_type
        or b.body_digest != c.body_digest
        or b.body_empty != c.body_empty
        or b.body_reflected != c.body_reflected
    ):
        return False
    if redirect:
        # open-redirect の入口: Location の有無だけを比べる（本文は上で一致を求めた）
        return bool(b.location_digest) == bool(c.location_digest)
    return b.location_digest == c.location_digest and b.location_reflected == c.location_reflected


def _control_informative(o: ControlObservation, redirect: bool) -> bool:
    """対照の応答に、入口が動いている手がかりがあるか。

    対照の値を本文（open-redirect の入口でなければ Location も）に返していれば手がかりあり。
    返さず、本文が空・404・410・5xx なら、入口が消えた・壊れた応答と区別できない。
    """

    if o.body_reflected or (o.location_reflected and not redirect):
        return True
    return not (o.body_empty or o.status in (404, 410) or (o.status or 0) >= 500)


# AL-122 再々レビュー（L2）: 修正後の確認の 4xx のうち、入力そのものを拒んだと読めるもの
# （いつでも認める）。
INPUT_REJECTION_4XX = frozenset({400, 422})
# 入力の値と関係なく、時間・回数・ロックの制限で返る 4xx（修正前の確認にあっても認めない）。
# 回数の制限（429）を足しただけの修正していないアプリは、対照は修正前と同じに答え、
# 確認だけを断れる。
NON_INPUT_4XX = frozenset({408, 423, 425, 429})

# AL-122 再々レビュー（M1）・3 回目の再レビュー（N-B）: 判定（オラクル）が応答に出る表示（エラー・
# 実行の結果・評価の結果・展開した実体）に頼り、しかも悪用（注入・コマンドの実行・テンプレートの
# 評価・外部実体の解決）がその表示を作るより**前に**サーバ側で成立するクラス。悪用が成立した後に
# アプリのエラー処理・入力の検査（4xx・200 のエラー本文・空の本文）で表示を隠すだけの修正後でも、
# 所見は消える。
# - sql-injection: 判定は「5xx かつ SQL のエラー文字列」だけ。
#   SQL のエラーを捕まえて隠せば消える（M1・N-A）。
# - command-injection: 固定のペイロード `x; echo …` の先頭 `x` で前のコマンドが失敗しうる。
#   その stderr を見て 400 を返すだけでも、注入したコマンドは実行済み（N-B）。
# - xxe: 外部実体を解決した後の検査（根の要素・大きさ）で 400 を返すだけでも、
#   実体は解決済み（N-B）。
# - ssti: テンプレートを評価した後の検査で断るだけでも、式は評価済み
#   （N-B と同じ形。3 回目の修正で足した）。
# 以前の「固定のペイロードはエラーを起こさない」は誤りだった（3 回目の再レビュー N-B）。
# 入れないクラス: reflected-xss・open-redirect は応答（本文・Location）そのものが悪用の場で、
# 隠せば悪用も成立しない。path-traversal は読み取った中身を返すこと（漏えい）が悪用で、
# 返さなければ漏えいは起きない。ssrf はおとりへの被弾で判定し、応答に頼らない。
ERROR_OBSERVED_CLASSES = frozenset({"sql-injection", "command-injection", "ssti", "xxe"})


def _target_error(vin: ActiveFixInput, status: int | None) -> bool:
    """修正後の対象の入口への確認の応答が、対象のコードを通ったと言えない形か。"""

    base = vin.baseline_target_statuses
    if status is None or status >= 500 or status < 200:
        return True
    if 400 <= status < 500:
        # 入力を拒んだと読める 400・422 だけを認める。時間・回数・ロックの制限は認めない。
        # 他の 4xx（401・403・404・405・410 など、入口の設定・認証が変わった形）は、
        # 修正前の確認にも同じ状態コードがあったときだけ認める（AL-122 再々レビュー L2）。
        if status in INPUT_REJECTION_4XX:
            return False
        return status in NON_INPUT_4XX or status not in base
    # 修正前に無かった転送（3xx）。open-redirect の修正は転送先を変えるのが本来なので除く
    return (
        300 <= status < 400
        and vin.target_key[2] != "open-redirect"
        and not any(s is not None and 300 <= s < 400 for s in base)
    )


def _response_key(
    o: ControlObservation | TargetObservation,
) -> tuple[int | None, str, str, bool, bool, str, bool]:
    """応答の要約の全項目（状態コードを含む）。対照と確認の応答を比べる単位。"""

    return (
        o.status,
        o.content_type,
        o.body_digest,
        o.body_empty,
        o.body_reflected,
        o.location_digest,
        o.location_reflected,
    )


def _target_unobservable(vin: ActiveFixInput) -> bool:
    """表示に頼る判定のクラスで、修正後の確認の応答から悪用の有無を判断できないか（M1・N-A・N-B）。

    確認の値を、対照（普通の入力）と**完全に同じ応答**で返したときだけ「値をデータとして扱った」
    形とみなす（AL-122 3 回目の再レビュー N-A）。比べるのは要約の全項目: 状態コード（2xx）・
    Content-Type・本文のダイジェスト・空か・値を返したか・Location のダイジェスト・Location に
    値を返したか（本文・Location は送った値を固定の印に置き換えたもの）。
    次のどれかなら判断しない（検査不能を合格にしない）:
    - 対象の入口の修正後の対照が無い・要約が無い・2xx でない
    - 対照どうしの要約が違う。値を置き換えても応答が値によって変わる入口では、「普通の入力への
      応答」が 1 つに決まらない。どちらか一方との一致は、確認がたまたま一方と同じ形になった
      だけかもしれないので根拠にしない（全部の対照と一致することを求める）
    - 確認の要約が無い・確認の送信の数と合わない・状態コードが記録と違う
    - 確認の要約が対照の要約と 1 項目でも違う（4xx・別の 2xx・200 のエラー本文・空の本文・
      別の型など）
    パラメータ化した問い合わせなど、確認の値も普通の値として処理する正しい修正は、対照と同じ応答に
    なるので PASS のまま。入力を検査して断る正しい修正は、エラーを隠しただけの修正後と応答が同じに
    なりうるので unknown（安全側）。
    """

    if vin.target_key[2] not in ERROR_OBSERVED_CLASSES:
        return False
    entry = (vin.target_key[0], vin.target_key[1])
    controls = [o for o in vin.candidate_controls if o.entry == entry]
    if not controls or any(
        o.status is None or not 200 <= o.status < 300 or not o.body_digest for o in controls
    ):
        return True
    normal = {_response_key(o) for o in controls}
    if len(normal) != 1:
        return True
    statuses = vin.candidate_target_statuses
    responses = vin.candidate_target_responses
    if not responses or len(responses) != len(statuses):
        return True
    return any(
        not r.body_digest or r.status != s or _response_key(r) not in normal
        for r, s in zip(responses, statuses, strict=True)
    )


def _liveness_reasons(vin: ActiveFixInput) -> list[VerificationReason]:
    """修正後が修正前と同じ到達の振る舞いを示したか（AL-122 / AL-054 H-1 の残り、再レビュー N1）。

    PASS の追加条件（満たさなければ判断不能）:
    1. 無害な対照の要求を、両側で同じ（入口・値）の組に送り、全て応答と要約があった。入口ごとに
       互いに異なる値が MIN_CONTROLS_PER_ENTRY 個以上、重複なし、入口の集合は対象の入口を含む。
       満たさなければ CONTROL_NOT_COMPARABLE。
    2. （入口・値）ごとに、修正後の応答が修正前と同じ: 状態コードが完全に一致し、Content-Type・
       本文のダイジェスト（対照の値を置き換えたもの）・空か・値を返したか・Location
       （open-redirect の入口は有無だけ）が同じ。空の 200・204・受け皿の 200・別の転送先・
       410・定数の応答などは CANDIDATE_CONTROL_MISMATCH。
    3. 対象の入口の対照の応答に、入口が動いている手がかりがある（`_control_informative`）。
       無ければ CONTROL_NOT_INFORMATIVE（404 のページの反射などで、消えた入口と区別できない）。
    4. 修正後の、対象の入口への確認の応答が全てあり、1xx・5xx でなく、修正前に無かった 4xx
       （400・422 を除く）・転送（open-redirect を除く）でもなく、時間・回数・ロックの制限の
       4xx（408・423・425・429）でもない。満たさなければ CANDIDATE_TARGET_ERROR。
       2xx・400・422 は「入力を拒んだ・無害に扱った」修正として認める（対照が修正前と同じに
       処理されていることを 2. で確かめたうえで）。AL-122 再々レビュー（L2）で、認める 4xx を
       「404・410 以外」から「400・422 と、修正前にもあったもの」に狭めた。
    5. 判定が応答に出る表示に頼るクラス（ERROR_OBSERVED_CLASSES: sql-injection・command-injection・
       ssti・xxe）では、修正後の確認の応答の要約が、対象の入口の修正後の対照（2xx、互いに同じ要約）と
       全項目で一致しなければ CANDIDATE_TARGET_UNOBSERVABLE（AL-122 再々レビュー M1、3 回目の
       再レビュー N-A・N-B。悪用の表示を隠しただけの修正後と区別できない）。
    """

    reasons: list[VerificationReason] = []
    entry = (vin.target_key[0], vin.target_key[1])
    base = {(o.entry, o.value): o for o in vin.baseline_controls}
    cand = {(o.entry, o.value): o for o in vin.candidate_controls}
    per_entry: dict[tuple[str, str], int] = {}
    for e, _v in base:
        per_entry[e] = per_entry.get(e, 0) + 1
    observations = (*vin.baseline_controls, *vin.candidate_controls)
    if (
        len(base) != len(vin.baseline_controls)
        or len(cand) != len(vin.candidate_controls)
        or not base
        or set(base) != set(cand)
        or entry not in per_entry
        or any(n < MIN_CONTROLS_PER_ENTRY for n in per_entry.values())
        or any(o.status is None or not o.body_digest for o in observations)
    ):
        reasons.append(VerificationReason.CONTROL_NOT_COMPARABLE)
    else:
        if any(
            not _same_control_response(b, cand[k], b.entry in vin.redirect_entries)
            for k, b in base.items()
        ):
            reasons.append(VerificationReason.CANDIDATE_CONTROL_MISMATCH)
        redirect = entry in vin.redirect_entries
        if not all(_control_informative(o, redirect) for o in observations if o.entry == entry):
            reasons.append(VerificationReason.CONTROL_NOT_INFORMATIVE)
    target = vin.candidate_target_statuses
    if not target or any(_target_error(vin, s) for s in target):
        reasons.append(VerificationReason.CANDIDATE_TARGET_ERROR)
    if _target_unobservable(vin):
        reasons.append(VerificationReason.CANDIDATE_TARGET_UNOBSERVABLE)
    return reasons


def verify_active_fix(vin: ActiveFixInput) -> Verdict:
    """能動検査で「悪用が成立しなくなった」ことの判定。PASS は全条件を満たすときだけ。

    再現テスト（ADR-020 §3）と同じ意味づけ: 修正前に悪用が再現し修正後は再現せず、同じ
    プローブを再生し、新たな悪用成立が無く、差分が承認済み。能動検査の確認は固定オラクルが
    「実際に成立した」ものだけなので、ここも固定ツールの再生結果だけで判断する（AI 出力は不使用）。

    AL-056: 確認済み所見が無いことは、対象に届いて初めて「悪用が成立しない」の根拠になる。
    どちらかの側でプローブを 1 本も送っていない・応答を受け取れなかった送信があるなら UNKNOWN
    （検査不能を合格にしない）。確定的な不合格理由（まだ悪用可・新たな悪用・未承認）は従来どおり優先。

    AL-122: 応答があっただけでは足りない。修正後が修正前と同じ到達の振る舞い（実行ごとの乱数の
    無害な対照の要求に同じ応答、対象の入口への確認が 5xx・新たな 404 などでない）を示さなければ
    UNKNOWN（`_liveness_reasons`）。全要求に 5xx・404・空の 200 を返す修正後、入口を消して受け皿が
    答える修正後は PASS にならない。送った対照の値は判定の `control_values` に残す。
    """

    controls = tuple(sorted({o.value for o in (*vin.baseline_controls, *vin.candidate_controls)}))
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
    # 修正後が修正前と同じ到達の振る舞いを示したか（AL-122）。
    reasons.extend(_liveness_reasons(vin))

    if reasons:
        indeterminate = {
            VerificationReason.REPRO_MANIFEST_MISMATCH,
            VerificationReason.REPRO_DOES_NOT_REPRODUCE,
            VerificationReason.NO_PROBES_REPLAYED,
            VerificationReason.BASELINE_UNREACHABLE,
            VerificationReason.CANDIDATE_UNREACHABLE,
            VerificationReason.CONTROL_NOT_COMPARABLE,
            VerificationReason.CANDIDATE_CONTROL_MISMATCH,
            VerificationReason.CANDIDATE_TARGET_ERROR,
            VerificationReason.CONTROL_NOT_INFORMATIVE,
            VerificationReason.CANDIDATE_TARGET_UNOBSERVABLE,
        }
        definite = [r for r in reasons if r not in indeterminate]
        result = VerificationResult.FAIL if definite else VerificationResult.UNKNOWN
        return Verdict(
            result=result, reasons=tuple(dict.fromkeys(reasons)), control_values=controls
        )
    return Verdict(
        result=VerificationResult.PASS, reasons=(VerificationReason.OK,), control_values=controls
    )


@dataclass(frozen=True)
class Verdict:
    result: VerificationResult
    reasons: tuple[VerificationReason, ...]
    # 判定に使ったテストの結果の根拠（AL-072 / ADR-026 推奨 3）。能動検査の再検証はテストを使わない
    basis: ResultBasis = ResultBasis.NONE
    # 能動検査の再検証で送った無害な対照の値（実行ごとの乱数、記録用。AL-122 再レビュー N1）
    control_values: tuple[str, ...] = ()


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
    if _host_repro_used(vin):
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

    if _host_repro_used(vin) and any(
        o is not TestOutcome.UNKNOWN for o in (vin.baseline.host_repro, vin.candidate.host_repro)
    ):
        return ResultBasis.HOST_JUDGED
    outcomes = [vin.baseline.tests, vin.candidate.tests]
    if vin.repro_present:
        outcomes += [vin.baseline.repro, vin.candidate.repro]
    if any(o is not TestOutcome.UNKNOWN for o in outcomes):
        return ResultBasis.IN_PROCESS
    return ResultBasis.NONE
