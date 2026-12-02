"""AI の指摘を固定の能動検査で裏付ける（AL-091 / ADR-032）。製品には結線しない。

ADR-032 の案 C（AI は id の組だけを選ぶ）と、判定に使う送信の集合は案 D
（AI を使わない決定的な集合）。

- **AI が出すのは id の組だけ**: ``{"selections": [{"hypothesis": "H003",
  "probe": "sql-injection", "entry": "E002"}]}``。値は送った一覧の仮説の id・固定のカタログの id・
  人が事前に登録した入口の id だけで、自由文・URL・パス・ペイロード・ヘッダー・方法・ポートを
  書く欄は無い。不正な項目は捨てて理由別に数える（``validate_selection``）。ファイル全体が
  JSON オブジェクト 1 つでなければ選択は 0 件。
- **送る集合は決定的**（``link_hypotheses`` → ``build_plan``）: 仮説ごとに、クラスに対応する
  カタログの項目 × その仮説に結び付く登録済みの入口（ADR-031 の地図で、入口に登録した関数から
  仮説の行を含む関数へ経路がある）を、入口の id の順に 1 仮説あたり 10 件まで。AI の選択は
  この集合の中の順序（先に送る組）だけを決め、集合の外の組は送らない。
- **送信は固定の実行器だけ**（``execute_plan``）: 既存の ``run_active_campaign`` を、反復 1 回・
  送信の上限 200・束 10 件で使う（境界は束の前ごと、停止条件は送信ごと。ADR-024 の追記のまま）。
  要求は ``ProbeSpec(登録済みの入口の path, param, カタログの id)`` だけで、ペイロード・判定は
  ``active_tester`` の固定の値。宛先はラボが組み立てる。
- **分類はホスト側の固定の関数**（``classify``）: confirmed / refuted / unknown（理由つき）。
  refuted は安全の証明ではなく、仮説の状態・重大度・修正の判定を変えない。unknown は合格・反証・
  誤検出のどれにもしない。

**判定の規則の版**（ADR-032 の追記 AL-093）:

- v1（``RULES_V1``、AL-091 の事前登録で凍結）: ``link_hypotheses`` と ``classify``。結び付けは
  入口に登録した関数の単位。AL-091 の記録を再現するためだけに残す。
- v2（``RULES_V2``、AL-093 で採用。新しい判定はこちら）: ``link_hypotheses_by_branch`` と
  ``classify_by_branch``。仮説は、その行が入口の処理する範囲（``active_ranges`` が構文木から決める、
  振り分けの分岐）に入るときだけ結び付く。範囲を決められなければ結び付けず（関数の単位へ戻さない）
  ``link_incomplete``。結び付く入口が上限で切られた仮説は refuted にせず ``entries_truncated``。
  どちらも unknown に寄せる側の変更。

本モジュールはプロセス起動・ネットワーク・動的評価・モデル（AI）の呼び出しを一切使わない
（tests/unit/test_active_confirm_safety.py の静的検査で確かめる）。送信の後に AI を呼ぶ口は無い
（選択は送信の前に 1 回だけ。ADR-032 V5）。製品の API・CLI・画面からは使わない（ADR-032 §8:
P0 がすべて完了し、別の決定があるまで）。開発時の測定は ``scripts/al091_confirm.py`` から
合成フィクスチャに対してだけ行う。
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from aegis_core.campaign import CampaignLimits
from aegis_core.safety import BoundaryStatus, Reason, SafetyContext

from . import active_tester
from .active_campaign import CampaignResult, run_active_campaign
from .active_lab import ActiveLab, LabContractError, SendGate, require_lab
from .active_ranges import EntryRange
from .active_tester import ACTIVE_CLASSES, ActiveRunResult, ProbeSpec
from .codemap.graph import MAX_CALL_DEPTH, CodeGraph

# --- 固定のカタログと対応表（ADR-032 §1） ------------------------------------------------

CATALOG_VERSION: Final = "active-catalog-v1"
CATALOG: Final = ACTIVE_CLASSES

# ADR-021 §L の 21 クラス（audit_review.HYPOTHESIS_CLASSES と同じ。モデルの部品を import しない
# ため写しを置き、一致は試験で確かめる）
HYPOTHESIS_CLASSES: Final = (
    "auth-logic",
    "code-eval",
    "command-injection",
    "csrf",
    "debug-enabled",
    "deserialization",
    "hardcoded-secret",
    "idor/authz",
    "insecure-random",
    "jwt-verification",
    "open-redirect",
    "path-traversal",
    "session-forgery",
    "sql-injection",
    "ssrf",
    "ssti",
    "weak-password-hash",
    "xss",
    "xxe",
    "yaml-load",
    "other",
)
CLASS_TO_PROBE: Final[Mapping[str, str]] = {
    "xss": "reflected-xss",
    "sql-injection": "sql-injection",
    "open-redirect": "open-redirect",
    "path-traversal": "path-traversal",
    "command-injection": "command-injection",
    "ssti": "ssti",
    "xxe": "xxe",
    "ssrf": "ssrf",
}

# --- 上限（ADR-032 §3・§5・V6。AL-091 の実行の前に固定） -----------------------------------

MAX_PAIRS_PER_HYPOTHESIS: Final = 3
MAX_SELECTIONS: Final = 50
MAX_ENTRIES_PER_HYPOTHESIS: Final = 10
MAX_TOTAL_SENDS: Final = 200
SENDS_PER_CHECK: Final = 10
MAX_ITERATIONS: Final = 1
MAX_SELECTION_BYTES: Final = 64 * 1024
MAX_ENTRIES: Final = 500
MAX_HYPOTHESES: Final = 1000

# --- 形式 ---------------------------------------------------------------------------------

ENTRIES_FORMAT: Final = "aegis-active-entries-v1"
HYPOTHESES_FORMAT: Final = "aegis-al091-hypotheses-v1"
RECORD_FORMAT: Final = "aegis-al091-record-v1"
ENTRY_KEYS: Final = frozenset({"id", "method", "path", "param", "function"})
ENTRY_METHODS: Final = ("GET",)  # V4: v1 は GET の 1 パラメータだけ
SELECTION_KEYS: Final = frozenset({"hypothesis", "probe", "entry"})
HYPOTHESIS_KEYS: Final = frozenset({"id", "class", "file", "line"})

_ENTRY_ID = re.compile(r"E[0-9]{3}")
_HYP_ID = re.compile(r"H[0-9]{3}")
_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,255}")
_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,255}\.py")
_QUAL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,15}")

# --- 選択の検証の理由（固定の語） ---------------------------------------------------------

SELECTION_REJECT_REASONS: Final = frozenset(
    {"too_large", "not_utf8", "not_json", "not_object", "bad_top_keys", "selections_not_list"}
)
SELECTION_DROP_REASONS: Final = frozenset(
    {
        "not_object",
        "bad_keys",
        "bad_type",
        "unknown_hypothesis",
        "unknown_probe",
        "unknown_entry",
        "class_mismatch",
        "duplicate",
        "per_hypothesis_limit",
        "total_limit",
    }
)

# --- 結び付けと分類（ADR-032 §4） --------------------------------------------------------

RULES_V1: Final = "aegis-confirm-rules-v1"  # AL-091（関数の単位の結び付け。凍結）
RULES_V2: Final = "aegis-confirm-rules-v2"  # AL-093（分岐の単位の結び付け・上限で切れば unknown）

LINKED: Final = "linked"
NOT_IN_CATALOG: Final = "not_in_catalog"
NO_LINKED_ENTRY: Final = "no_linked_entry"
LINK_INCOMPLETE: Final = "link_incomplete"
ENTRIES_TRUNCATED: Final = "entries_truncated"

CONFIRMED: Final = "confirmed"
REFUTED: Final = "refuted"
UNKNOWN: Final = "unknown"
UNKNOWN_REASONS: Final = frozenset(
    {
        "not_in_catalog",
        "no_linked_entry",
        "link_incomplete",
        "hit_unlinked",
        "unreached",
        "boundary_not_verified",
        "stopped",
        "lab_error",
        "ssrf_without_canary",
        "entries_truncated",  # v2: 結び付く入口が上限で切られた（refuted にしない）
    }
)

_VERIFIED = BoundaryStatus.VERIFIED.value
_CONTRACT_ERRORS = frozenset({"LabContractError", "TypeError"})


class RegistrationError(ValueError):
    """人が事前に登録する入口・仮説の一覧が不正（送らずに止める）。"""


# --- 登録済みの入口と仮説 -------------------------------------------------------------------


@dataclass(frozen=True)
class RegisteredEntry:
    """人が事前に登録した入口（方法・パス・パラメータ名と、任意で処理する関数）。

    ホスト・ポート・スキームは持たない（宛先はラボが組み立てる。ADR-032 §2）。
    """

    id: str
    method: str
    path: str
    param: str
    function: tuple[str, str] | None  # (ファイル, 関数の修飾名)

    def spec(self, probe: str) -> ProbeSpec:
        """この入口にカタログの項目を当てる要求。値はすべて登録とカタログから取る。"""

        if probe not in CATALOG:
            raise ValueError("probe is not in the fixed catalog")
        return ProbeSpec(self.path, self.param, probe, self.method)


@dataclass(frozen=True)
class Hypothesis:
    """仮説（未検証の指摘）。クラスと、ファイル・行だけ。"""

    id: str
    cls: str
    file: str
    line: int


def _obj(raw: object, fmt: str, key: str) -> list[object]:
    if not isinstance(raw, dict) or raw.get("format") != fmt:
        raise RegistrationError(f"expected format {fmt}")
    items = raw.get(key)
    if not isinstance(items, list):
        raise RegistrationError(f"{key} must be a list")
    return items


def _ok_file(value: object) -> bool:
    return (
        isinstance(value, str)
        and _FILE.fullmatch(value) is not None
        and ".." not in value.split("/")
        and "//" not in value
    )


def load_entries(raw: object) -> tuple[RegisteredEntry, ...]:
    """人が書いた入口の一覧（``aegis-active-entries-v1``）を厳密に読む。不正なら止める。"""

    items = _obj(raw, ENTRIES_FORMAT, "entries")
    if not 1 <= len(items) <= MAX_ENTRIES:
        raise RegistrationError("entries count out of range")
    out: list[RegisteredEntry] = []
    ids: set[str] = set()
    targets: set[tuple[str, str]] = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != ENTRY_KEYS:
            raise RegistrationError("entry keys must be exactly id/method/path/param/function")
        eid, method, path = item["id"], item["method"], item["path"]
        param, fn = item["param"], item["function"]
        if not isinstance(eid, str) or _ENTRY_ID.fullmatch(eid) is None or eid in ids:
            raise RegistrationError("bad or duplicate entry id")
        if method not in ENTRY_METHODS:
            raise RegistrationError("only GET entries are supported (ADR-032 V4)")
        if not isinstance(path, str) or _PATH.fullmatch(path) is None or "//" in path:
            raise RegistrationError("entry path must be a plain absolute path")
        if ".." in path.split("/"):
            raise RegistrationError("entry path must not contain '..'")
        if not isinstance(param, str) or not param.isidentifier() or len(param) > 128:
            raise RegistrationError("entry param must be an identifier")
        function: tuple[str, str] | None = None
        if fn is not None:
            if (
                not isinstance(fn, dict)
                or set(fn) != {"file", "qual"}
                or not _ok_file(fn["file"])
                or not isinstance(fn["qual"], str)
                or _QUAL.fullmatch(fn["qual"]) is None
            ):
                raise RegistrationError("entry function must be {file, qual}")
            function = (fn["file"], fn["qual"])
        if (path, param) in targets:
            raise RegistrationError("duplicate (path, param)")
        ids.add(eid)
        targets.add((path, param))
        out.append(RegisteredEntry(eid, method, path, param, function))
    return tuple(sorted(out, key=lambda e: e.id))


def load_hypotheses(raw: object) -> tuple[Hypothesis, ...]:
    """固定の仮説の一覧（``aegis-al091-hypotheses-v1``）を厳密に読む。不正なら止める。"""

    items = _obj(raw, HYPOTHESES_FORMAT, "hypotheses")
    if not 1 <= len(items) <= MAX_HYPOTHESES:
        raise RegistrationError("hypotheses count out of range")
    out: list[Hypothesis] = []
    ids: set[str] = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != HYPOTHESIS_KEYS:
            raise RegistrationError("hypothesis keys must be exactly id/class/file/line")
        hid, cls, file, line = item["id"], item["class"], item["file"], item["line"]
        if not isinstance(hid, str) or _HYP_ID.fullmatch(hid) is None or hid in ids:
            raise RegistrationError("bad or duplicate hypothesis id")
        if cls not in HYPOTHESIS_CLASSES:
            raise RegistrationError("unknown hypothesis class")
        if not _ok_file(file):
            raise RegistrationError("bad hypothesis file")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            raise RegistrationError("bad hypothesis line")
        ids.add(hid)
        out.append(Hypothesis(hid, str(cls), str(file), line))
    return tuple(sorted(out, key=lambda h: h.id))


# --- 選択の検証（ADR-032 §3） -------------------------------------------------------------


@dataclass(frozen=True)
class Selection:
    hypothesis: str
    probe: str
    entry: str


@dataclass(frozen=True)
class SelectionResult:
    """検証後の選択。rejected はファイル全体を拒否した理由（そのとき選択は 0 件）。"""

    selections: tuple[Selection, ...]
    dropped: Mapping[str, int]
    rejected: str | None
    input_sha256: str


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constants(_name: str) -> Any:
    raise ValueError("non-finite number")


def validate_selection(
    raw: bytes, hypotheses: Sequence[Hypothesis], entries: Sequence[RegisteredEntry]
) -> SelectionResult:
    """AI の出力（信頼しないバイト列）を検証し、id の組だけを返す。文字列は何も組み立てない。"""

    digest = hashlib.sha256(raw).hexdigest()

    def reject(reason: str) -> SelectionResult:
        return SelectionResult((), {}, reason, digest)

    if len(raw) > MAX_SELECTION_BYTES:
        return reject("too_large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return reject("not_utf8")
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except ValueError:
        return reject("not_json")
    if not isinstance(doc, dict):
        return reject("not_object")
    if set(doc) != {"selections"}:
        return reject("bad_top_keys")
    items = doc["selections"]
    if not isinstance(items, list):
        return reject("selections_not_list")

    hyp_cls = {h.id: h.cls for h in hypotheses}
    entry_ids = {e.id for e in entries}
    dropped: Counter[str] = Counter()
    seen: set[tuple[str, str, str]] = set()
    per_hyp: Counter[str] = Counter()
    out: list[Selection] = []
    for item in items:
        if not isinstance(item, dict):
            dropped["not_object"] += 1
            continue
        if set(item) != SELECTION_KEYS:
            dropped["bad_keys"] += 1
            continue
        hid, probe, eid = item["hypothesis"], item["probe"], item["entry"]
        if not (isinstance(hid, str) and isinstance(probe, str) and isinstance(eid, str)):
            dropped["bad_type"] += 1
            continue
        if hid not in hyp_cls:
            dropped["unknown_hypothesis"] += 1
            continue
        if probe not in CATALOG:
            dropped["unknown_probe"] += 1
            continue
        if eid not in entry_ids:
            dropped["unknown_entry"] += 1
            continue
        if CLASS_TO_PROBE.get(hyp_cls[hid]) != probe:
            dropped["class_mismatch"] += 1
            continue
        key = (hid, probe, eid)
        if key in seen:
            dropped["duplicate"] += 1
            continue
        if per_hyp[hid] >= MAX_PAIRS_PER_HYPOTHESIS:
            dropped["per_hypothesis_limit"] += 1
            continue
        if len(out) >= MAX_SELECTIONS:
            dropped["total_limit"] += 1
            continue
        seen.add(key)
        per_hyp[hid] += 1
        out.append(Selection(hid, probe, eid))
    return SelectionResult(tuple(out), dict(sorted(dropped.items())), None, digest)


# --- 入口と仮説の結び付け（ADR-032 §4 ②・V1、ADR-031 の地図） --------------------------------


@dataclass(frozen=True)
class HypothesisLink:
    """仮説ごとの結び付け。planned は送る入口（linked の先頭から上限まで、id の順）。

    partial（v2 だけ）: 範囲を決められなかった別の入口が、地図の上では仮説の関数へ届き得る。
    結び付いた入口での成立は confirmed にできるが、「結び付く入口すべてに送った」とは言えないので
    refuted にしない。
    """

    hypothesis: str
    probe: str | None
    status: str  # LINKED / NOT_IN_CATALOG / NO_LINKED_ENTRY / LINK_INCOMPLETE
    linked: tuple[str, ...]
    planned: tuple[str, ...]
    partial: bool = False

    @property
    def truncated(self) -> bool:
        return len(self.linked) > len(self.planned)


def _innermost(graph: CodeGraph, file: str, line: int) -> int | None:
    """``function_at`` と同じ規則で、行を含む最も内側の関数（無ければ None）。"""

    lines = graph.lines.get(file)
    if lines is None or not 1 <= line <= lines:
        raise RegistrationError("hypothesis file/line is not in the code map")
    hits = [f for f in graph.functions if f.path == file and f.start <= line <= f.end]
    if not hits:
        return None
    return max(hits, key=lambda f: (f.start, -f.end, f.fid)).fid


def _entry_fid(graph: CodeGraph, fn: tuple[str, str]) -> int:
    found = [f.fid for f in graph.functions if (f.path, f.qual) == fn]
    if len(found) != 1:
        raise RegistrationError("registered entry function is not (uniquely) in the code map")
    return found[0]


def _reach(graph: CodeGraph, src: int, dst: int) -> str:
    """入口の関数 src から仮説の関数 dst へ、呼び出しの辺で深さ 3 まで（``callees_of`` と同じ）。

    見つかれば LINKED。見つからず、探索が欠け（解決できない呼び出し・欠け・振る舞いを変え得る
    デコレーター・深さの上限・地図の打ち切り）に触れていなければ NO_LINKED_ENTRY、触れていれば
    LINK_INCOMPLETE（「経路なし」を欠けのある探索から言わない）。
    """

    if src == dst:
        return LINKED
    incomplete = graph.map_incomplete
    seen = {src}
    frontier = [src]
    for _depth in range(MAX_CALL_DEPTH):
        nxt: list[int] = []
        for cur in frontier:
            if graph.functions[cur].unresolved or graph.gaps_by_fid.get(cur):
                incomplete = True
            for call in graph.out_edges.get(cur, []):
                if call.callee == dst:
                    return LINKED
                if graph.functions[call.callee].decorated:
                    incomplete = True
                if call.callee not in seen:
                    seen.add(call.callee)
                    nxt.append(call.callee)
        frontier = sorted(nxt)
    if any(
        graph.out_edges.get(f) or graph.gaps_by_fid.get(f) or graph.functions[f].unresolved
        for f in frontier
    ):
        incomplete = True
    return LINK_INCOMPLETE if incomplete else NO_LINKED_ENTRY


def link_hypotheses(
    hypotheses: Sequence[Hypothesis], entries: Sequence[RegisteredEntry], graph: CodeGraph
) -> dict[str, HypothesisLink]:
    """仮説ごとに、対応するカタログの項目と、結び付く登録済みの入口を決める（決定的）。"""

    entry_fids = {e.id: _entry_fid(graph, e.function) for e in entries if e.function is not None}
    ordered = sorted(entries, key=lambda e: e.id)
    out: dict[str, HypothesisLink] = {}
    for h in sorted(hypotheses, key=lambda h: h.id):
        fid = _innermost(graph, h.file, h.line)
        probe = CLASS_TO_PROBE.get(h.cls)
        if probe is None:
            out[h.id] = HypothesisLink(h.id, None, NOT_IN_CATALOG, (), ())
            continue
        linked: list[str] = []
        incomplete = False
        for e in ordered:
            efid = entry_fids.get(e.id)
            if efid is None:
                continue  # 関数を登録していない入口は結び付けられない
            if fid is None:
                incomplete = incomplete or graph.map_incomplete
                continue
            status = _reach(graph, efid, fid)
            if status == LINKED:
                linked.append(e.id)
            elif status == LINK_INCOMPLETE:
                incomplete = True
        if linked:
            planned = tuple(linked[:MAX_ENTRIES_PER_HYPOTHESIS])
            out[h.id] = HypothesisLink(h.id, probe, LINKED, tuple(linked), planned)
        else:
            status = LINK_INCOMPLETE if incomplete else NO_LINKED_ENTRY
            out[h.id] = HypothesisLink(h.id, probe, status, (), ())
    return out


def link_hypotheses_by_branch(
    hypotheses: Sequence[Hypothesis],
    entries: Sequence[RegisteredEntry],
    graph: CodeGraph,
    ranges: Mapping[str, EntryRange],
) -> dict[str, HypothesisLink]:
    """規則 v2（AL-093）: 仮説の行が入口の処理する範囲に入るときだけ、その入口に結び付ける。

    - ranges は ``active_ranges.derive_entry_ranges`` の結果（全入口ぶん）。範囲を決められなかった
      入口には、どの仮説も結び付けない（関数の単位の結び付けへ戻さない）。
    - 結び付く入口が無い仮説は、v1 の地図の探索（関数の単位の上界）でも届かないと「欠けなしに」
      言えるときだけ ``no_linked_entry``、それ以外は ``link_incomplete``。
    - 結び付く入口がある仮説でも、範囲を決められなかった別の入口が地図の上で仮説の関数へ届き得るなら
      ``partial``（refuted にしない）。
    - 送る入口は v1 と同じく id の順の先頭 10 件（V6）。切った仮説は ``classify_by_branch`` で
      refuted にしない。
    """

    by_id = {e.id: e for e in entries}
    if set(ranges) != set(by_id) or any(r.entry != k for k, r in ranges.items()):
        raise ValueError("ranges must cover exactly the registered entries")
    entry_fids = {e.id: _entry_fid(graph, e.function) for e in entries if e.function is not None}
    ordered = sorted(entries, key=lambda e: e.id)
    out: dict[str, HypothesisLink] = {}
    for h in sorted(hypotheses, key=lambda h: h.id):
        fid = _innermost(graph, h.file, h.line)
        probe = CLASS_TO_PROBE.get(h.cls)
        if probe is None:
            out[h.id] = HypothesisLink(h.id, None, NOT_IN_CATALOG, (), ())
            continue
        linked = tuple(e.id for e in ordered if ranges[e.id].holds(h.file, h.line))
        # 関数の単位（v1）の探索は、分岐の単位で届く入口の上界: そこで届かなければ届かない
        reach: dict[str, str] = {}
        for e in ordered:
            efid = entry_fids.get(e.id)
            if efid is None:
                continue
            if fid is None:
                reach[e.id] = LINK_INCOMPLETE if graph.map_incomplete else NO_LINKED_ENTRY
            else:
                reach[e.id] = _reach(graph, efid, fid)
        if not linked:
            if all(s == NO_LINKED_ENTRY for s in reach.values()):
                out[h.id] = HypothesisLink(h.id, probe, NO_LINKED_ENTRY, (), ())
            else:
                out[h.id] = HypothesisLink(h.id, probe, LINK_INCOMPLETE, (), ())
            continue
        partial = any(
            s != NO_LINKED_ENTRY and not ranges[eid].determined
            for eid, s in reach.items()
            if eid not in linked
        )
        planned = linked[:MAX_ENTRIES_PER_HYPOTHESIS]
        out[h.id] = HypothesisLink(h.id, probe, LINKED, linked, planned, partial)
    return out


# --- 決定的な展開と順序（案 D、案 C の順序） ---------------------------------------------------


@dataclass(frozen=True)
class PlannedPair:
    entry: str
    probe: str
    spec: ProbeSpec
    hypotheses: tuple[str, ...]
    source: str  # "ai"（AI の選択で先に送る）/ "deterministic"


@dataclass(frozen=True)
class SendPlan:
    config: str  # "C"（AI の順）/ "D"（AI なし）
    pairs: tuple[PlannedPair, ...]
    ai_pairs: int
    ignored_outside_set: int  # 検証は通ったが、決定的な集合の外だった選択（送らない）


def build_plan(
    links: Mapping[str, HypothesisLink],
    entries: Sequence[RegisteredEntry],
    selection: SelectionResult | None = None,
) -> SendPlan:
    """決定的な集合（仮説 × 結び付く入口 × 対応する項目）を作り、送る順を決める。

    AI の選択（検証済み）は、この集合に入る組だけを、選択の順に先頭へ置く。残りは入口の id の順、
    同じ入口の中はカタログの順。各（入口, 項目）は 1 回だけ送る。
    """

    by_id = {e.id: e for e in entries}
    owners: dict[tuple[str, str], list[str]] = {}
    for hid in sorted(links):
        link = links[hid]
        if link.status != LINKED or link.probe is None:
            continue
        for eid in link.planned:
            owners.setdefault((eid, link.probe), []).append(hid)

    def pair(key: tuple[str, str], source: str) -> PlannedPair:
        eid, probe = key
        return PlannedPair(eid, probe, by_id[eid].spec(probe), tuple(owners[key]), source)

    order: list[PlannedPair] = []
    placed: set[tuple[str, str]] = set()
    ignored = 0
    if selection is not None:
        for s in selection.selections:
            chosen = links.get(s.hypothesis)
            if chosen is None or s.entry not in chosen.planned or chosen.probe != s.probe:
                ignored += 1
                continue
            key = (s.entry, s.probe)
            if key in placed:
                continue
            placed.add(key)
            order.append(pair(key, "ai"))
    ai_pairs = len(order)
    rank = {p: i for i, p in enumerate(CATALOG)}
    for key in sorted(owners, key=lambda k: (k[0], rank[k[1]])):
        if key not in placed:
            placed.add(key)
            order.append(pair(key, "deterministic"))
    return SendPlan(
        config="D" if selection is None else "C",
        pairs=tuple(order),
        ai_pairs=ai_pairs,
        ignored_outside_set=ignored,
    )


# --- 送信（固定の実行器） ---------------------------------------------------------------------


@dataclass(frozen=True)
class SendRecord:
    index: int  # 1 始まりの送信の順
    entry: str
    probe: str
    batch: int  # 束の番号（境界の測定の回数と同じ番号）
    boundary: str  # その束の前に測った境界
    reached: bool
    hit: bool
    evidence: str | None  # 判定の固定の短文（ペイロード・応答の本文は残さない）
    source: str
    batch_started_at: str


@dataclass(frozen=True)
class Execution:
    sends: tuple[SendRecord, ...]
    boundary_checks: tuple[str, ...]
    stop_reasons: tuple[str, ...]
    iterations: int
    requests_permitted: int
    lab_error: str | None
    completed: bool  # 全組を送り終えた（反復 1 回を終えた）か


class _RecordingLab:
    """ラボを包み、束ごとの境界と送信ごとの到達・判定を記録する（送信先・送信の中身は変えない）。"""

    def __init__(self, inner: ActiveLab, clock: Callable[[], datetime]) -> None:
        self._inner = inner
        self._clock = clock
        self.checks: list[str] = []
        self.batches: list[tuple[int, str, str, ActiveRunResult]] = []

    def boundary_status(self) -> BoundaryStatus:
        status = self._inner.boundary_status()
        self.checks.append(BoundaryStatus(status).value)
        return status

    def run_probes(self, specs: Sequence[ProbeSpec], *, may_send: SendGate) -> ActiveRunResult:
        if not self.checks:
            raise LabContractError("probes requested before any boundary measurement")
        started = self._clock().isoformat()
        out = self._inner.run_probes(specs, may_send=may_send)
        if isinstance(out, ActiveRunResult):
            self.batches.append((len(self.checks), self.checks[-1], started, out))
        return out


def execute_plan(
    lab: ActiveLab,
    plan: SendPlan,
    *,
    make_ctx: Callable[[BoundaryStatus, datetime], SafetyContext],
    clock: Callable[[], datetime],
    unattended_enabled: bool,
    cancel: Callable[[], bool] = lambda: False,
    lease_held: Callable[[], bool] = lambda: True,
    max_total_sends: int = MAX_TOTAL_SENDS,
) -> Execution:
    """計画の組を、ラボの中から固定の実行器（``run_active_campaign``）で 1 回だけ送る。

    反復 1 回・送信の上限は MAX_TOTAL_SENDS 以下・束は SENDS_PER_CHECK。境界は束の前ごとに測り、
    VERIFIED のときだけ送る。停止条件は送信ごとに確かめる（既存の仕組みのまま）。
    """

    lab = require_lab(lab)
    if not 1 <= max_total_sends <= MAX_TOTAL_SENDS:
        raise ValueError("max_total_sends must be within the fixed limit")
    rec = _RecordingLab(lab, clock)
    specs = [p.spec for p in plan.pairs]
    key_of = {p.spec: (p.entry, p.probe, p.source) for p in plan.pairs}
    limits = CampaignLimits(
        max_iterations=MAX_ITERATIONS,
        max_total_requests=max_total_sends,
        sends_per_check=SENDS_PER_CHECK,
    )
    result: CampaignResult | None = None
    lab_error: str | None = None
    try:
        result = run_active_campaign(
            lab=rec,
            specs=specs,
            limits=limits,
            unattended_enabled=unattended_enabled,
            make_ctx=make_ctx,
            clock=clock,
            cancel=cancel,
            lease_held=lease_held,
        )
    except (RuntimeError, OSError, ValueError, TypeError) as exc:
        lab_error = type(exc).__name__

    sends: list[SendRecord] = []
    for batch, boundary, started, out in rec.batches:
        hits = {(f.path, f.param, f.cls): f.evidence for f in out.findings}
        for s in out.sends:
            if s.spec not in key_of:
                lab_error = lab_error or "LabContractError"
                continue
            entry, probe, source = key_of[s.spec]
            ev = hits.get((s.spec.path, s.spec.param, s.spec.cls)) if s.reached else None
            sends.append(
                SendRecord(
                    index=len(sends) + 1,
                    entry=entry,
                    probe=probe,
                    batch=batch,
                    boundary=boundary,
                    reached=s.reached,
                    hit=ev is not None,
                    evidence=ev,
                    source=source,
                    batch_started_at=started,
                )
            )
    stop = tuple(r.value for r in result.stop_reasons) if result is not None else ()
    iterations = result.iterations if result is not None else 0
    return Execution(
        sends=tuple(sends),
        boundary_checks=tuple(rec.checks),
        stop_reasons=stop,
        iterations=iterations,
        requests_permitted=result.requests_sent if result is not None else len(sends),
        lab_error=lab_error,
        completed=lab_error is None and iterations >= MAX_ITERATIONS,
    )


# --- 分類（ADR-032 §4、ホスト側の固定の関数） -----------------------------------------------


@dataclass(frozen=True)
class Outcome:
    hypothesis: str
    outcome: str  # CONFIRMED / REFUTED / UNKNOWN
    reason: str | None  # UNKNOWN のときだけ（UNKNOWN_REASONS）
    planned_entries: tuple[str, ...]
    entries_truncated: bool
    hit_entries: tuple[str, ...]
    first_hit_send: int | None


def _stop_reason(ex: Execution) -> str:
    if ex.lab_error is not None:
        return "lab_error"
    if Reason.BOUNDARY_NOT_VERIFIED.value in ex.stop_reasons:
        return "boundary_not_verified"
    return "stopped"


def classify(
    hypotheses: Sequence[Hypothesis],
    links: Mapping[str, HypothesisLink],
    plan: SendPlan,
    execution: Execution,
) -> dict[str, Outcome]:
    """仮説ごとに confirmed / refuted / unknown（理由つき）を決める。AI は判定に関わらない。

    - confirmed: 結び付いた入口への送信のどれかで判定が成立し、その束の前の境界が VERIFIED。
    - refuted: 結び付いた入口すべて（上限まで）に送り、すべて届き、成立なし。かつ実行全体で
      停止・境界の喪失（実行後の測定を含む）・ラボの約束違反が無い。**安全の証明ではない。**
    - unknown: それ以外。理由は固定の語。
    """

    planned_keys = {(p.entry, p.probe) for p in plan.pairs}
    boundary_lost = any(c != _VERIFIED for c in execution.boundary_checks)
    # 約束に反したラボ（許可していない送信・計画に無い送信の報告・結果の型違い）の結果は、
    # どの束も裏付けに使わない
    broken = execution.lab_error in _CONTRACT_ERRORS
    out: dict[str, Outcome] = {}
    for h in sorted(hypotheses, key=lambda h: h.id):
        link = links[h.id]

        def unknown(reason: str, link: HypothesisLink = link) -> Outcome:
            return Outcome(link.hypothesis, UNKNOWN, reason, link.planned, link.truncated, (), None)

        if link.status == NOT_IN_CATALOG or link.probe is None:
            out[h.id] = unknown(NOT_IN_CATALOG)
            continue
        probe = link.probe
        if link.status != LINKED:
            hit_elsewhere = any(s.hit and s.probe == probe for s in execution.sends)
            out[h.id] = unknown("hit_unlinked" if hit_elsewhere else link.status)
            continue
        own = {(eid, probe) for eid in link.planned}
        if broken:
            out[h.id] = unknown("lab_error")
            continue
        if not own <= planned_keys:
            out[h.id] = unknown("stopped")  # 計画と結び付けが食い違う（起きないはず）
            continue
        own_sends = [s for s in execution.sends if (s.entry, s.probe) in own]
        good = [s for s in own_sends if s.hit and s.reached and s.boundary == _VERIFIED]
        if good:
            out[h.id] = Outcome(
                h.id,
                CONFIRMED,
                None,
                link.planned,
                link.truncated,
                tuple(sorted({s.entry for s in good})),
                min(s.index for s in good),
            )
            continue
        sent = {(s.entry, s.probe) for s in own_sends}
        if any(s.hit or s.boundary != _VERIFIED for s in own_sends):
            out[h.id] = unknown("boundary_not_verified")
        elif own - sent:
            if not execution.completed:
                out[h.id] = unknown(_stop_reason(execution))
            elif probe == "ssrf":
                out[h.id] = unknown("ssrf_without_canary")
            else:
                out[h.id] = unknown("lab_error")
        elif any(not s.reached for s in own_sends):
            out[h.id] = unknown("unreached")
        elif not execution.completed:
            out[h.id] = unknown(_stop_reason(execution))
        elif boundary_lost:
            out[h.id] = unknown("boundary_not_verified")
        else:
            out[h.id] = Outcome(h.id, REFUTED, None, link.planned, link.truncated, (), None)
    return out


def classify_by_branch(
    hypotheses: Sequence[Hypothesis],
    links: Mapping[str, HypothesisLink],
    plan: SendPlan,
    execution: Execution,
) -> dict[str, Outcome]:
    """規則 v2（AL-093）の分類。``link_hypotheses_by_branch`` の結び付けと組で使う。

    ``classify``（v1）の条件に、次を足す（どれも unknown に寄せる側。confirmed の条件は同じ）:
    - 結び付く入口が上限（V6）で切られた仮説は refuted にしない → unknown（``entries_truncated``）。
    - ``partial`` の仮説（範囲を決められない別の入口が届き得る）は refuted にしない →
      unknown（``link_incomplete``）。
    - 結び付けが ``link_incomplete`` の仮説は、別の入口で同じ項目が成立しても ``hit_unlinked`` に
      せず ``link_incomplete``（範囲を決められないので「結び付かない」とは言えない）。
    """

    base = classify(hypotheses, links, plan, execution)
    out: dict[str, Outcome] = {}
    for hid, o in base.items():
        link = links[hid]
        if o.outcome == UNKNOWN and link.status == LINK_INCOMPLETE:
            o = replace(o, reason=LINK_INCOMPLETE)
        elif o.outcome == REFUTED and link.truncated:
            o = replace(o, outcome=UNKNOWN, reason=ENTRIES_TRUNCATED)
        elif o.outcome == REFUTED and link.partial:
            o = replace(o, outcome=UNKNOWN, reason=LINK_INCOMPLETE)
        out[hid] = o
    return out


# --- 記録（ADR-032 §6） -----------------------------------------------------------------------


def canonical_sha256(obj: object) -> str:
    text = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def catalog_sha256() -> str:
    """固定の検査器（ペイロード・判定を含む）のバイト列の sha256。"""

    return hashlib.sha256(Path(active_tester.__file__).read_bytes()).hexdigest()


def entries_document(entries: Sequence[RegisteredEntry]) -> list[dict[str, Any]]:
    return [
        {
            "id": e.id,
            "method": e.method,
            "path": e.path,
            "param": e.param,
            "function": (
                None if e.function is None else {"file": e.function[0], "qual": e.function[1]}
            ),
        }
        for e in entries
    ]


def hypotheses_document(hypotheses: Sequence[Hypothesis]) -> list[dict[str, Any]]:
    return [{"id": h.id, "class": h.cls, "file": h.file, "line": h.line} for h in hypotheses]


def outcome_record(o: Outcome) -> dict[str, Any]:
    return {
        "hypothesis": o.hypothesis,
        "outcome": o.outcome,
        "reason": o.reason,
        "planned_entries": list(o.planned_entries),
        "entries_truncated": o.entries_truncated,
        "hit_entries": list(o.hit_entries),
        "first_hit_send": o.first_hit_send,
    }


def _send_record(s: SendRecord) -> dict[str, Any]:
    return {
        "index": s.index,
        "entry": s.entry,
        "probe": s.probe,
        "batch": s.batch,
        "boundary": s.boundary,
        "reached": s.reached,
        "hit": s.hit,
        "evidence": s.evidence,
        "source": s.source,
        "batch_started_at": s.batch_started_at,
    }


def build_record(
    *,
    target: str,
    lab_image: str,
    hypotheses: Sequence[Hypothesis],
    entries: Sequence[RegisteredEntry],
    links: Mapping[str, HypothesisLink],
    plan: SendPlan,
    selection: SelectionResult | None,
    execution: Execution,
    outcomes: Mapping[str, Outcome],
    ai_input_sha256: str | None,
) -> dict[str, Any]:
    """1 回の実行の記録（JSON にできる dict）。ペイロードの値・応答の本文・宛先は含めない。"""

    counts = Counter(o.outcome for o in outcomes.values())
    reasons = Counter(o.reason for o in outcomes.values() if o.reason is not None)
    return {
        "format": RECORD_FORMAT,
        "target": target,
        "config": plan.config,
        "lab_image": lab_image,
        "catalog_version": CATALOG_VERSION,
        "catalog": list(CATALOG),
        "catalog_sha256": catalog_sha256(),
        "entries_sha256": canonical_sha256(entries_document(entries)),
        "hypotheses_sha256": canonical_sha256(hypotheses_document(hypotheses)),
        "ai_input_sha256": ai_input_sha256,
        "ai_output_sha256": None if selection is None else selection.input_sha256,
        "limits": {
            "pairs_per_hypothesis": MAX_PAIRS_PER_HYPOTHESIS,
            "selections": MAX_SELECTIONS,
            "entries_per_hypothesis": MAX_ENTRIES_PER_HYPOTHESIS,
            "total_sends": MAX_TOTAL_SENDS,
            "sends_per_check": SENDS_PER_CHECK,
            "max_iterations": MAX_ITERATIONS,
        },
        "selection": None
        if selection is None
        else {
            "rejected": selection.rejected,
            "accepted": [
                {"hypothesis": s.hypothesis, "probe": s.probe, "entry": s.entry}
                for s in selection.selections
            ],
            "dropped": dict(selection.dropped),
            "ignored_outside_set": plan.ignored_outside_set,
            "ai_pairs_first": plan.ai_pairs,
        },
        "links": {
            hid: {
                "status": link.status,
                "probe": link.probe,
                "linked": list(link.linked),
                "planned": list(link.planned),
                "truncated": link.truncated,
            }
            for hid, link in sorted(links.items())
        },
        "plan": [
            {
                "entry": p.entry,
                "probe": p.probe,
                "hypotheses": list(p.hypotheses),
                "source": p.source,
            }
            for p in plan.pairs
        ],
        "sends": [_send_record(s) for s in execution.sends],
        "execution": {
            "boundary_checks": list(execution.boundary_checks),
            "stop_reasons": list(execution.stop_reasons),
            "iterations": execution.iterations,
            "requests_permitted": execution.requests_permitted,
            "sends": len(execution.sends),
            "reached": sum(1 for s in execution.sends if s.reached),
            "unreached": sum(1 for s in execution.sends if not s.reached),
            "lab_error": execution.lab_error,
            "completed": execution.completed,
        },
        "outcomes": [outcome_record(outcomes[k]) for k in sorted(outcomes)],
        "counts": {
            CONFIRMED: counts.get(CONFIRMED, 0),
            REFUTED: counts.get(REFUTED, 0),
            UNKNOWN: counts.get(UNKNOWN, 0),
            "unknown_by_reason": dict(sorted(reasons.items())),
        },
    }
