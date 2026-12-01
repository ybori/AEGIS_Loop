"""スライスの網羅率・レビューの記憶・差分による再レビュー対象（ホスト側、AL-048 / ADR-021 §K）。

- ``coverage_metrics``: 関数のうちどれかのスライスに入る割合、危険な呼び出しのうち入口から届く割合、
  解決できなかった呼び出しの数、スライスの行数の合計（AI が読む量）など。
- ``coverage_document``: スライスの一覧（本文なし・位置だけ）と、レビュー状況の枠（誰が・いつ・
  判定・読んだ内容の sha256。中身は §L の AI レビューや人が埋める）、モジュールごとの要約の枠を
  持つ JSON。
  DB に移すときの表は ADR-021 §K.6 を参照。
- ``changed_line_ranges`` / ``slices_touching``: 2 つのコミットの間で変わった行（新しい側の
  行番号）と重なるスライスだけを再レビュー対象にする。行の差分は ``difflib`` で取り、
  git diff は使わない
  （差分ドライバー・textconv を起動しない。ファイルの読み出しは呼び出し側が gitsafe の ls-tree /
  cat-file で行う: ``aegis_api.codemap_diff``）。
- ``carry_over``: 前回の記憶から、行番号に依らない経路の鍵（path_key）が同じで、変更と重ならない
  スライスのレビュー結果を引き継ぐ。読んだ内容の sha256 が両方にあれば一致も求める。
"""

from __future__ import annotations

import difflib
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .analyzer import CATALOG_VERSION, SINK_TIERS, split_lines
from .model import CodeMap
from .slicer import Slice, SliceConfig, SliceSet

DOCUMENT_FORMAT = 1
REVIEW_STATUSES = frozenset({"pending", "reviewed", "stale"})


def _ratio(num: int, den: int) -> float | None:
    return None if den == 0 else round(num / den, 4)


def coverage_metrics(cm: CodeMap, ss: SliceSet) -> dict[str, Any]:
    in_slice: set[int] = set()
    lines_by_file: dict[str, set[int]] = {}
    for s in ss.slices:
        for sp in s.spans:
            if sp.fid is not None:
                in_slice.add(sp.fid)
            lines_by_file.setdefault(sp.path, set()).update(range(sp.start, sp.end + 1))
    entry_lines: dict[str, set[int]] = {}
    for s in ss.slices:
        if s.kind != "entry":
            continue
        for sp in s.spans:
            entry_lines.setdefault(sp.path, set()).update(range(sp.start, sp.end + 1))
    reached = {s.sink.key for s in ss.slices if s.kind == "entry" and s.sink is not None}
    sink_keys = {s.key for s in cm.sinks}
    by_tier: dict[str, dict[str, int]] = {}
    for t in sorted(set(SINK_TIERS.values())):
        tier_sinks = {s.key for s in cm.sinks if s.tier == t}
        by_tier[str(t)] = {"sinks": len(tier_sinks), "reached": len(tier_sinks & reached)}
    calls_name = sum(1 for c in cm.calls if c.how == "name")
    unresolved = cm.unresolved_calls
    total_lines = sum(m.lines for m in cm.modules)
    entry_fids = {e.fid for e in cm.entries}
    return {
        "files_parsed": cm.files_parsed,
        "files_skipped": cm.files_skipped,
        "names_skipped": cm.names_skipped,
        "truncated": sorted(set(cm.truncated) | ss.truncated),
        "functions_total": len(cm.functions),
        "functions_in_slices": len(in_slice),
        "functions_in_slices_ratio": _ratio(len(in_slice), len(cm.functions)),
        "entry_functions": len(entry_fids),
        "entries_by_kind": _count(e.kind for e in cm.entries),
        "sinks_total": len(sink_keys),
        "sinks_by_kind": _count(s.kind for s in cm.sinks),
        "sinks_reached_from_entry": len(reached & sink_keys),
        "sinks_reached_ratio": _ratio(len(reached & sink_keys), len(sink_keys)),
        "sinks_by_tier": by_tier,
        "sinks_beyond_depth": ss.unreached_by_depth,
        "calls_resolved": len(cm.calls),
        "calls_resolved_by_name": calls_name,
        "calls_unresolved": unresolved,
        "calls_external": cm.external_calls,
        "slices_total": len(ss.slices),
        "slices_entry": sum(1 for s in ss.slices if s.kind == "entry"),
        "slices_sink_only": sum(1 for s in ss.slices if s.kind == "sink-only"),
        "slices_entry_only": sum(1 for s in ss.slices if s.kind == "entry-only"),
        "slices_over_budget": sum(1 for s in ss.slices if s.over_budget),
        "lines_total": total_lines,
        "lines_in_slices_unique": sum(len(v) for v in lines_by_file.values()),
        "lines_in_entry_slices_unique": sum(len(v) for v in entry_lines.values()),
        "lines_in_slices_sum": sum(s.lines for s in ss.slices),
        "chars_in_slices_sum": sum(s.chars_est for s in ss.slices),
    }


def _count(values: Iterable[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return dict(sorted(out.items()))


def slice_record(s: Slice) -> dict[str, Any]:
    """スライス 1 件の JSON 表現（コードの本文は含めない）。"""

    return {
        "id": s.id,
        "path_key": s.path_key,
        "kind": s.kind,
        "priority": s.priority,
        "depth": s.depth,
        "entry": None
        if s.entry is None
        else {"path": s.entry.path, "qual": s.entry.qual, "kinds": list(s.entry.kinds)},
        "sink": None
        if s.sink is None
        else {
            "path": s.sink.path,
            "line": s.sink.line,
            "kind": s.sink.kind,
            "callee": s.sink.callee,
            "tier": s.sink.tier,
        },
        "spans": [
            {
                "path": sp.path,
                "qual": sp.qual,
                "start": sp.start,
                "end": sp.end,
                "trimmed": sp.trimmed,
            }
            for sp in s.spans
        ],
        "lines": s.lines,
        "chars_est": s.chars_est,
        "via_name": s.via_name,
        "over_budget": s.over_budget,
    }


def _empty_review() -> dict[str, Any]:
    return {
        "status": "pending",
        "reviewer": None,  # 例: "ai:<provider>/<model>" / "human:<user id>"（§L で決める）
        "reviewed_at": None,  # ISO 8601（§L で埋める）
        "verdict": None,
        "content_sha256": None,  # レビューした時点のスパン本文の sha256（spans.content_digest）
    }


def coverage_document(
    cm: CodeMap,
    ss: SliceSet,
    *,
    commit: str | None = None,
    config: SliceConfig | None = None,
) -> dict[str, Any]:
    """網羅と記憶の JSON（決定的。時刻を含めない）。"""

    cfg = config or SliceConfig()
    fn_in: dict[str, set[int]] = {}
    for s in ss.slices:
        for sp in s.spans:
            if sp.fid is not None:
                fn_in.setdefault(sp.path, set()).add(sp.fid)
    fn_count: dict[str, int] = {}
    for f in cm.functions:
        fn_count[f.path] = fn_count.get(f.path, 0) + 1
    modules = [
        {
            "path": m.path,
            "lines": m.lines,
            "functions": fn_count.get(m.path, 0),
            "functions_in_slices": len(fn_in.get(m.path, set())),
            "summary": None,  # モジュールの要約の枠（§L / 人が埋める）
        }
        for m in cm.modules
    ]
    return {
        "format": DOCUMENT_FORMAT,
        "catalog": CATALOG_VERSION,
        "commit": commit,
        "config": {
            "max_depth": cfg.max_depth,
            "max_fanout": cfg.max_fanout,
            "max_lines": cfg.max_lines,
            "max_chars": cfg.max_chars,
        },
        "metrics": coverage_metrics(cm, ss),
        "modules": modules,
        "slices": [slice_record(s) | {"review": _empty_review()} for s in ss.slices],
    }


# --- 差分 -------------------------------------------------------------------------------


def changed_line_ranges(old_text: str | None, new_text: str | None) -> list[tuple[int, int]]:
    """古い本文 → 新しい本文で変わった行の範囲（新しい側の 1 始まりの行番号、両端を含む）。

    削除だけの変更は、削除位置の前後の行（新しい側）を範囲にする。新しい側が無い（削除された
    ファイル）なら空。古い側が無い（追加されたファイル）なら全体。
    """

    if new_text is None:
        return []
    new_lines = _lines(new_text)
    if old_text is None:
        return [(1, max(len(new_lines), 1))]
    old_lines = _lines(old_text)
    sm = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    out: list[tuple[int, int]] = []
    for tag, _i1, _i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        if j2 > j1:
            out.append((j1 + 1, j2))
        else:
            out.append((max(j1, 1), max(j1 + 1, 1)))
    return out


def _lines(text: str) -> list[str]:
    return [ln.rstrip("\r\n") for ln in split_lines(text)]


def slices_touching(
    slices: Sequence[Slice] | Sequence[Mapping[str, Any]],
    changes: Mapping[str, Sequence[tuple[int, int]]],
) -> list[str]:
    """変わった行と重なるスパンを持つスライスの id（再レビュー対象）。入力の順序を保つ。"""

    out: list[str] = []
    for s in slices:
        sid, spans = _id_and_spans(s)
        for path, start, end in spans:
            ranges = changes.get(path)
            if ranges and any(a <= end and start <= b for a, b in ranges):
                out.append(sid)
                break
    return out


def _id_and_spans(s: Slice | Mapping[str, Any]) -> tuple[str, list[tuple[str, int, int]]]:
    if isinstance(s, Slice):
        return s.id, [(sp.path, sp.start, sp.end) for sp in s.spans]
    return str(s["id"]), [(str(sp["path"]), int(sp["start"]), int(sp["end"])) for sp in s["spans"]]


def carry_over(
    previous: Mapping[str, Any],
    current: dict[str, Any],
    changed_ids: Iterable[str],
) -> dict[str, int]:
    """前回の記憶のレビュー結果を、変わっていないスライスへ引き継ぐ（current を書き換える）。

    条件: カタログの版が同じ、path_key が同じ、スライスが変更と重ならない（changed_ids に無い）、
    両方に content_sha256 があればそれも一致。引き継いだ件数と、再レビューが必要な件数を返す。
    """

    changed = set(changed_ids)
    if previous.get("catalog") != current.get("catalog"):
        for s in current["slices"]:
            s["review"]["status"] = "pending"
        return {"carried": 0, "needs_review": len(current["slices"])}
    prev_reviews: dict[str, dict[str, Any]] = {}
    for s in previous.get("slices", []):
        review = s.get("review") or {}
        if review.get("status") == "reviewed":
            prev_reviews.setdefault(str(s.get("path_key")), review)
    carried = 0
    for s in current["slices"]:
        old = prev_reviews.get(s["path_key"])
        if old is None or s["id"] in changed:
            continue
        new_digest = s["review"].get("content_sha256")
        old_digest = old.get("content_sha256")
        if new_digest is not None and old_digest is not None and new_digest != old_digest:
            continue
        s["review"] = dict(old)
        carried += 1
    needs = sum(1 for s in current["slices"] if s["review"].get("status") != "reviewed")
    return {"carried": carried, "needs_review": needs}
