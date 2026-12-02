#!/usr/bin/env python3
"""AL-090 / AL-097: 構成 A・B・C（A・B・B2・D）の査読結果を、事前に固定した定義で採点する。

事前登録: docs/evidence/AL-090-prereg.md・AL-097-prereg.md（定義・しきい値・失敗の扱い・判定の規則は
そこに書いたとおり。事前登録のコミットの後は変えない）。AI は呼ばない。
**凍結セット（cve4・cve5）では、全構成の査読が終わり runlog.json が揃うまで実行しない**
（--range-only は凍結セットでは拒否する。範囲に正解が入るかは、査読の後にだけ数える）。
構成の一覧はマニフェストの ``config_order``（無ければ A・B・C）。

入力（abc_packets.py の --out）:
- manifest.json、private/ranges.json（分担ごとに見せた行の範囲）、private/aliases.json
  （仮名の対応表）、
  private/codemap/Txx.json（ファイルをまたぐ正解の判定に使う地図）。分担ファイルの sha256 を
  マニフェストと照合し、一致しなければ採点しない。
- <cfg>/runlog.json（親が書く。分担ごとの試行と状態 ok|failed）と <cfg>/hyp-NNN-aA.json
  （査読者の出力）。
- C は private/querylog/shard-NNN-aA.json（問い合わせと答えの全文）。

照合は benchmark_oss.py の ``match``（同じ対象・パス・クラス、行差 3 以内、1 対 1）。指標:
勧告単位の再現率、CVSS 重み付き再現率（eval_report.weighted_recall と同じ式）、範囲に入ったのに
見逃した数、信頼度別の当たり率（下限）、ファイルをまたぐ正解の再現率、読ませた文字数（費用）。

    uv run python scripts/abc_score.py --set cve4 --root OUTDIR --out score.json
    uv run python scripts/abc_score.py --set cve3 --root OUTDIR --out ranges.json --range-only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "adapters" / "src"))
sys.path.insert(0, str(ROOT / "packages" / "core" / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_oss as bo  # noqa: E402
import eval_report as er  # noqa: E402

from aegis_adapters.audit_review import (  # noqa: E402
    CONFIDENCES,
    HYPOTHESIS_CLASSES,
    MAX_DESCRIPTION_CHARS,
    MAX_RATIONALE_CHARS,
)
from aegis_adapters.codemap.model import CodeMap, parse_codemap  # noqa: E402

CONFIGS = ("A", "B", "C")  # AL-090 のマニフェスト（config_order が無い）の構成
FROZEN_SETS = ("cve4", "cve5")  # 範囲だけの採点（--range-only）を拒否するセット
# AL-097 の判定の規則（事前登録 §8）: B と B2（同じパケットの独立な 2 回）の差を、実行ごとのぶれの
# 見積もりとする。2 つの構成の差は、|差| > max(ぶれ, NOISE_FLOOR) のときだけ「ぶれを超える」とする。
NOISE_FLOOR = 1
NOISE_PAIR = ("B", "B2")
CONTRASTS = (("D", "B"), ("B", "A"), ("D", "A"))
HEADLINE_MIN_CONFIDENCE = "med"  # 製品の既定（audit_sarif の min_confidence="med"）
THRESHOLDS: dict[str, tuple[str, ...]] = {
    "low": ("low", "med", "high"),  # 全件
    "med": ("med", "high"),
    "high": ("high",),
}
MAX_HYPOTHESES_PER_SHARD = 200
MAX_ATTEMPTS = 2
HYP_KEYS = frozenset(
    {
        "target",
        "path",
        "line",
        "class",
        "cwe",
        "confidence",
        "rationale",
        "source_description",
        "sink_description",
    }
)
_CWE = re.compile(r"CWE-[1-9][0-9]{0,4}")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SHARD = re.compile(r"[0-9]{3}")


class ScoreRefused(Exception):
    pass


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _frac(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "ratio": round(k / n, 3) if n else None}


# =====================================================================================
# 仮説の検証（項目ごと。不正な項目は理由別に数えて捨てる）
# =====================================================================================


@dataclass
class Hyp:
    target: str  # 実名
    path: str  # 実パス
    line: int
    cls: str
    cwe: str | None
    confidence: str


@dataclass
class ShardResult:
    status: str  # ok | missing
    attempts: int
    attempt_used: int | None = None
    hyps: list[Hyp] = field(default_factory=list)
    dropped: Counter[str] = field(default_factory=Counter)
    problem: str | None = None


def _text_ok(v: object, limit: int, *, allow_empty: bool) -> bool:
    if not isinstance(v, str) or len(v) > limit or _CTRL.search(v):
        return False
    return allow_empty or bool(v.strip())


def check_item(
    item: object,
    shard_target: str,
    shown: Mapping[str, Sequence[Sequence[int]]],
) -> tuple[str, str, int, str, str | None, str] | str:
    """1 項目を検証する。

    正しければ (対象の仮名, パスの仮名, 行, クラス, CWE, 信頼度)、不正なら理由（固定の語）。
    """

    if not isinstance(item, dict):
        return "item_not_object"
    keys = set(item)
    if keys - HYP_KEYS:
        return "unknown_field"
    if HYP_KEYS - keys:
        return "missing_field"
    if item["target"] != shard_target:
        return "unknown_target"
    path = item["path"]
    if not isinstance(path, str) or path not in shown:
        return "unknown_path"
    line = item["line"]
    if isinstance(line, bool) or not isinstance(line, int):
        return "bad_line"
    if not any(a <= line <= b for a, b in shown[path]):
        return "line_not_in_shard"
    cls = item["class"]
    if not isinstance(cls, str) or cls not in HYPOTHESIS_CLASSES:
        return "unknown_class"
    conf = item["confidence"]
    if not isinstance(conf, str) or conf not in CONFIDENCES:
        return "bad_confidence"
    cwe = item["cwe"]
    if cwe is not None and (not isinstance(cwe, str) or not _CWE.fullmatch(cwe)):
        return "bad_cwe"
    if not (
        _text_ok(item["rationale"], MAX_RATIONALE_CHARS, allow_empty=False)
        and _text_ok(item["source_description"], MAX_DESCRIPTION_CHARS, allow_empty=True)
        and _text_ok(item["sink_description"], MAX_DESCRIPTION_CHARS, allow_empty=True)
    ):
        return "field_invalid_or_oversized"
    return shard_target, path, line, cls, cwe, conf


def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _no_const(_name: str) -> Any:
    raise ValueError("non-finite number")


def parse_hyp_file(
    text: str,
    shard_target: str,
    shown: Mapping[str, Sequence[Sequence[int]]],
    target_real: str,
    path_real: Mapping[str, str],
) -> tuple[list[Hyp], Counter[str]] | str:
    """査読者の出力ファイル全体を検証する。全体が不正なら理由（文字列）を返す。"""

    try:
        data = json.loads(text, object_pairs_hook=_no_dup, parse_constant=_no_const)
    except (ValueError, RecursionError):
        return "output_not_json"
    if not isinstance(data, list):
        return "output_not_array"
    dropped: Counter[str] = Counter()
    hyps: list[Hyp] = []
    for i, item in enumerate(data):
        if i >= MAX_HYPOTHESES_PER_SHARD:
            dropped["too_many_hypotheses"] += 1
            continue
        r = check_item(item, shard_target, shown)
        if isinstance(r, str):
            dropped[r] += 1
            continue
        _ta, p, line, cls, cwe, conf = r
        hyps.append(Hyp(target_real, path_real[p], line, cls, cwe, conf))
    return hyps, dropped


# =====================================================================================
# 読み込み
# =====================================================================================


@dataclass
class Packets:
    root: Path
    manifest: dict[str, Any]
    ranges: dict[str, Any]
    aliases: dict[str, Any]

    def target_real(self, ta: str) -> str:
        return str(self.aliases["targets"][ta])

    def path_real(self, ta: str) -> dict[str, str]:
        return dict(self.aliases["files"][ta])

    def shown_real(self, cfg: str, shard: str) -> list[tuple[str, str, int, int]]:
        e = self.ranges[cfg][shard]
        ta = e["target"]
        pr = self.path_real(ta)
        return [
            (self.target_real(ta), pr[p], int(a), int(b))
            for p, rs in e["files"].items()
            for a, b in rs
        ]


def configs_of(manifest: Mapping[str, Any]) -> tuple[str, ...]:
    """マニフェストの構成の並び（AL-097 は config_order、AL-090 は A・B・C）。"""

    return tuple(str(c) for c in manifest.get("config_order", CONFIGS))


def load_packets(root: Path, set_name: str) -> Packets:
    manifest = _load(root / "manifest.json")
    if manifest.get("set") != set_name:
        raise ScoreRefused(f"packets were built for set {manifest.get('set')!r}, not {set_name!r}")
    private = root / "private"
    texts = {n: (private / n).read_text(encoding="utf-8") for n in manifest["private_sha256"]}
    for n, t in texts.items():
        if _sha(t) != manifest["private_sha256"][n]:
            raise ScoreRefused(f"private/{n} does not match the manifest")
    for cfg in configs_of(manifest):
        c = manifest["configs"][cfg]
        d = root / cfg
        for name, key in (
            ("SYSTEM.txt", "system_sha256"),
            ("INSTRUCTIONS.md", "instructions_sha256"),
        ):
            if _sha((d / name).read_text(encoding="utf-8")) != c[key]:
                raise ScoreRefused(f"{cfg}/{name} does not match the manifest")
        for e in c["shard_files"]:
            if _sha((d / e["file"]).read_text(encoding="utf-8")) != e["sha256"]:
                raise ScoreRefused(f"{cfg}/{e['file']} does not match the manifest")
    return Packets(
        root,
        manifest,
        json.loads(texts["ranges.json"]),
        json.loads(texts["aliases.json"]),
    )


def check_output(p: Packets, cfg: str, shard: str, attempt: int) -> str:
    """1 つの出力ファイルの形だけを検証する（正解は読まない。仮説の中身は返さない）。

    親が再実行（1 回まで）を決めるために使う。返すのは件数と、捨てた項目の理由別の数だけ。
    """

    if (
        cfg not in configs_of(p.manifest)
        or not _SHARD.fullmatch(shard)
        or shard not in p.ranges[cfg]
    ):
        raise ScoreRefused("unknown config or shard")
    if not 1 <= attempt <= MAX_ATTEMPTS:
        raise ScoreRefused(f"attempt must be 1..{MAX_ATTEMPTS}")
    e = p.ranges[cfg][shard]
    f = p.root / cfg / f"hyp-{shard}-a{attempt}.json"
    if not f.is_file() or f.is_symlink():
        return "invalid: output_missing"
    parsed = parse_hyp_file(
        f.read_text(encoding="utf-8"),
        e["target"],
        {k: [tuple(r) for r in v] for k, v in e["files"].items()},
        p.target_real(e["target"]),
        p.path_real(e["target"]),
    )
    if isinstance(parsed, str):
        return f"invalid: {parsed}"
    hyps, dropped = parsed
    return f"valid: {len(hyps)} hypotheses, dropped {dict(sorted(dropped.items()))}"


def load_shard_results(p: Packets, cfg: str) -> dict[str, ShardResult]:
    """runlog.json（必須）と出力ファイルから、分担ごとの最終状態と仮説を作る。"""

    d = p.root / cfg
    runlog_path = d / "runlog.json"
    if not runlog_path.exists():
        raise ScoreRefused(f"{cfg}/runlog.json is missing (reviews not finished)")
    runlog = _load(runlog_path)
    shards = runlog.get("shards", {})
    expected = sorted(p.ranges[cfg])
    if sorted(shards) != expected:
        raise ScoreRefused(f"{cfg}/runlog.json must list every shard exactly ({len(expected)})")
    out: dict[str, ShardResult] = {}
    for shard in expected:
        attempts = shards[shard].get("attempts", [])
        nums = [a.get("attempt") for a in attempts]
        if (
            not attempts
            or nums != list(range(1, len(attempts) + 1))
            or len(attempts) > MAX_ATTEMPTS
        ):
            raise ScoreRefused(f"{cfg} shard {shard}: attempts must be 1..{MAX_ATTEMPTS} in order")
        statuses = [a.get("status") for a in attempts]
        if any(s not in ("ok", "failed") for s in statuses) or "ok" in statuses[:-1]:
            raise ScoreRefused(f"{cfg} shard {shard}: bad status sequence {statuses}")
        res = ShardResult(status="missing", attempts=len(attempts))
        if statuses[-1] == "ok":
            e = p.ranges[cfg][shard]
            ta = e["target"]
            hyp_file = d / f"hyp-{shard}-a{len(attempts)}.json"
            parsed: tuple[list[Hyp], Counter[str]] | str
            if not hyp_file.is_file() or hyp_file.is_symlink():
                parsed = "output_missing"
            else:
                parsed = parse_hyp_file(
                    hyp_file.read_text(encoding="utf-8"),
                    ta,
                    {k: [tuple(r) for r in v] for k, v in e["files"].items()},
                    p.target_real(ta),
                    p.path_real(ta),
                )
            if isinstance(parsed, str):
                res.problem = f"runlog says ok but {parsed}"
            else:
                res.status = "ok"
                res.attempt_used = len(attempts)
                res.hyps, res.dropped = parsed
        else:
            res.problem = str(attempts[-1].get("reason", "failed"))
        out[shard] = res
    return out


# =====================================================================================
# 指標
# =====================================================================================


def _key(t: bo.Truth) -> tuple[str, str, int, str, str]:
    return (t.target, t.path, t.line, t.cls, t.advisory)


def in_ranges(t: bo.Truth, ranges: Iterable[tuple[str, str, int, int]]) -> bool:
    return any(tg == t.target and p == t.path and a <= t.line <= b for tg, p, a, b in ranges)


def innermost_function(cm: CodeMap, path: str, line: int) -> int | None:
    """graph.function_at と同じ選び方（開始行が最も後、同じなら終了行が最も前）。"""

    hits = [f for f in cm.functions if f.path == path and f.start <= line <= f.end]
    if not hits:
        return None
    return max(hits, key=lambda f: (f.start, -f.end, f.fid)).fid


def is_cross_file(cm: CodeMap | None, path: str, line: int) -> bool:
    """事前登録の定義: 正解の行を含む最も内側の関数に、別のファイルの関数との深さ 1 の呼び出しの辺
    （exact・name のどちらでも、呼ぶ側・呼ばれる側のどちらでも）があれば、ファイルをまたぐ正解。"""

    if cm is None:
        return False
    fid = innermost_function(cm, path, line)
    if fid is None:
        return False
    fn = cm.functions
    for c in cm.calls:
        if c.callee == fid and fn[c.caller].path != path:
            return True
        if c.caller == fid and fn[c.callee].path != path:
            return True
    return False


def _advisories(truths: Sequence[bo.Truth]) -> list[str]:
    return sorted({t.advisory for t in truths})


def range_coverage(
    truths: Sequence[bo.Truth], ranges: Sequence[tuple[str, str, int, int]]
) -> dict[str, Any]:
    cov = [t for t in truths if in_ranges(t, ranges)]
    advs = _advisories(truths)
    cadv = {t.advisory for t in cov}
    union: dict[tuple[str, str], set[int]] = {}
    for tg, p, a, b in ranges:
        union.setdefault((tg, p), set()).update(range(a, b + 1))
    return {
        "advisories": _frac(len(cadv), len(advs)),
        "locations": _frac(len(cov), len(truths)),
        "covered_advisories": sorted(cadv),
        "union_lines": sum(len(v) for v in union.values()),
    }


def precision_by_confidence(
    findings: Sequence[tuple[bo.Finding, str]], truths: Sequence[bo.Truth]
) -> dict[str, Any]:
    """信頼度ごと（別々）と、しきい値ごと（累積）の当たり率（下限）。

    当たり = 正解の箇所に照合された指摘（1 対 1 の TP と、既に使われた正解に当たった重複）。
    正解に無い指摘が誤りとは限らないので、比は下限。
    """

    def one(sel: list[bo.Finding]) -> dict[str, Any]:
        res = bo.match(sel, truths)
        matched = len(res.tp) + len(res.duplicates)
        return {
            "hypotheses": len(sel),
            "tp_one_to_one": len(res.tp),
            "matched": matched,
            "precision_lower_bound": round(matched / len(sel), 3) if sel else None,
        }

    out: dict[str, Any] = {"bucket": {}, "threshold": {}}
    for conf in ("high", "med", "low"):
        out["bucket"][conf] = one([f for f, c in findings if c == conf])
    for th, confs in THRESHOLDS.items():
        out["threshold"][th] = one([f for f, c in findings if c in confs])
    return out


def recall_block(
    findings: Sequence[bo.Finding],
    truths: Sequence[bo.Truth],
    scores: Mapping[str, float | None],
    covered: set[tuple[str, str, int, str, str]],
    cross: set[tuple[str, str, int, str, str]],
    subsets: Mapping[str, set[str]] | None = None,
) -> dict[str, Any]:
    res = bo.match(findings, truths)
    ar = bo.advisory_recall(res)
    hit_keys = {_key(t) for _f, t in res.tp}
    detected = {a for a, v in ar["per_advisory"].items() if v["detected"]}
    det_advs = {a for a, v in ar["per_advisory"].items() if v["detectable"]}
    advs = [{"advisory": a} for a in _advisories(truths)]
    cov_adv = {k[4] for k in covered}
    cross_truths = [t for t in truths if _key(t) in cross]
    cross_adv = sorted({t.advisory for t in cross_truths})
    out: dict[str, Any] = {
        "advisory": {
            **_frac(len(detected), len(advs)),
            "detectable": _frac(len(det_advs & detected), len(det_advs)),
            "detected": sorted(detected),
            "per_class": ar["per_class"],
        },
        "location": {
            **_frac(len(res.tp), len(truths)),
            "detectable": _frac(
                sum(1 for _f, t in res.tp if t.detectable), sum(1 for t in truths if t.detectable)
            ),
        },
        "cvss_weighted": er.weighted_recall(advs, scores, lambda a: a["advisory"] in detected),
        "in_range_but_missed": {
            "advisories": sorted(cov_adv - detected),
            "advisories_count": _frac(len(cov_adv - detected), len(cov_adv)),
            "locations_count": _frac(len(covered - hit_keys), len(covered)),
        },
        "cross_file": {
            "locations": _frac(
                sum(1 for t in cross_truths if _key(t) in hit_keys), len(cross_truths)
            ),
            "advisories": _frac(len(set(cross_adv) & detected), len(cross_adv)),
        },
        "findings": len(findings),
        "unmatched_findings": len(res.fp),
        "duplicates": len(res.duplicates),
    }
    if subsets is not None:
        # データセットのラベルによる勧告の部分集合（AL-097: cve5 の cross_file・X2 など）
        out["advisory_subsets"] = {
            name: {
                "advisories": _frac(len(advs & detected), len(advs)),
                "locations": _frac(
                    sum(1 for _f, t in res.tp if t.advisory in advs),
                    sum(1 for t in truths if t.advisory in advs),
                ),
                "detected": sorted(advs & detected),
            }
            for name, advs in sorted(subsets.items())
        }
    return out


def cost_block(p: Packets, cfg: str, results: Mapping[str, ShardResult]) -> dict[str, Any]:
    c = p.manifest["configs"][cfg]
    per_prompt = int(c["prompt_chars_per_reviewer"])
    shard_chars = {e["file"][6:9]: int(e["chars"]) for e in c["shard_files"]}
    invocations = sum(r.attempts for r in results.values())
    presented = sum(r.attempts * (per_prompt + shard_chars[s]) for s, r in results.items())
    out: dict[str, Any] = {
        "reviewer_invocations": invocations,
        "shards": len(results),
        "chars_presented_shards_and_prompts": presented,
        "distinct_lines_shown": c["distinct_lines_shown"],
    }
    if cfg == "C":
        qlog = p.root / "private" / "querylog"
        answers = requests = queries = 0
        by_fn: Counter[str] = Counter()
        unknown = incomplete = rejected = rounds = 0
        for s, r in results.items():
            for a in range(1, r.attempts + 1):
                f = qlog / f"shard-{s}-a{a}.json"
                if not f.exists():
                    continue
                doc = _load(f)
                for e in doc["log"]:
                    rounds += 1
                    answers += len(e["answer"])
                    requests += len(e["request"] or "")
                    ans = json.loads(e["answer"])
                    for item in ans.get("answers", []):
                        queries += 1
                        by_fn[str(item.get("fn"))] += 1
                        if not item.get("ok"):
                            rejected += 1
                            continue
                        if item.get("result", {}).get("status") == "unknown":
                            unknown += 1
                        if not item.get("complete", True):
                            incomplete += 1
        out["query"] = {
            "rounds": rounds,
            "queries": queries,
            "by_function": dict(sorted(by_fn.items())),
            "rejected": rejected,
            "status_unknown": unknown,
            "complete_false": incomplete,
            "answer_chars": answers,
            "request_chars": requests,
        }
        out["chars_presented_total"] = presented + answers
    else:
        out["chars_presented_total"] = presented
    return out


def cross_file_keys(p: Packets, truths: Sequence[bo.Truth]) -> set[tuple[str, str, int, str, str]]:
    real_to_alias = {v: k for k, v in p.aliases["targets"].items()}
    maps: dict[str, CodeMap] = {}
    for real, ta in real_to_alias.items():
        maps[real] = parse_codemap(
            (p.root / "private" / "codemap" / f"{ta}.json").read_text(encoding="utf-8")
        )
    return {_key(t) for t in truths if is_cross_file(maps.get(t.target), t.path, t.line)}


def dataset_subsets(targets_json: Mapping[str, Any]) -> dict[str, set[str]] | None:
    """対象の JSON の ``cross_file`` ラベル（cve5、benchmark-independent5.md 規則 8）から、
    勧告の部分集合を作る。

    ``dataset_cross_file``: X1 または X2（cve5 では 12）、``dataset_x2_flow``: X2（入口と正解が別の
    ファイル、7）、``dataset_not_cross_file``: どちらでもない（6）。ラベルの無いセットでは None。
    """

    entries = targets_json.get("targets", [])
    if not entries or not all(isinstance(e.get("cross_file"), dict) for e in entries):
        return None
    out: dict[str, set[str]] = {
        "dataset_cross_file": set(),
        "dataset_x2_flow": set(),
        "dataset_not_cross_file": set(),
    }
    for e in entries:
        cf = e["cross_file"]
        adv = str(e["advisory"])
        if cf["flag"]:
            out["dataset_cross_file"].add(adv)
        else:
            out["dataset_not_cross_file"].add(adv)
        if cf["x2_flow"]:
            out["dataset_x2_flow"].add(adv)
    return out


def _detected(block: Mapping[str, Any], subset: str | None) -> set[str]:
    if subset is None:
        return set(block["advisory"]["detected"])
    return set(block["advisory_subsets"][subset]["detected"])


def decision(result: Mapping[str, Any]) -> dict[str, Any] | None:
    """AL-097 の事前登録の判定の規則（§8）を、見出しのしきい値（med）の勧告単位の検出数に当てる。

    ぶれ = |B − B2|（同じ集合の中の検出数の差）。対比（D−B・B−A・D−A）の差が
    max(ぶれ, NOISE_FLOOR) を超えるときだけ ``beyond_noise``。部分集合ごとに、その部分集合の中の
    ぶれで判定する。B2 が無ければ None（AL-090 の結果には当てない）。
    """

    cfgs = result["configs"]
    if not all(c in cfgs for c in NOISE_PAIR):
        return None
    first = next(iter(cfgs.values()))["headline"]
    scopes: list[str | None] = [None, *sorted(first.get("advisory_subsets", {}))]
    out: dict[str, Any] = {
        "rule": "beyond_noise iff |diff| > max(|B - B2|, 1) (detected advisories at med)",
        "scopes": {},
    }
    for scope in scopes:
        name = scope or "all"
        det = {c: _detected(v["headline"], scope) for c, v in cfgs.items()}
        b, b2 = NOISE_PAIR
        noise = abs(len(det[b]) - len(det[b2]))
        threshold = max(noise, NOISE_FLOOR)
        entry: dict[str, Any] = {
            "detected": {c: len(v) for c, v in det.items()},
            "noise_B_vs_B2": noise,
            "discordant_B_vs_B2": len(det[b] ^ det[b2]),
            "threshold": threshold,
            "contrasts": {},
        }
        for x, y in CONTRASTS:
            if x not in det or y not in det:
                continue
            diff = len(det[x]) - len(det[y])
            entry["contrasts"][f"{x}-{y}"] = {
                "diff": diff,
                "only_" + x: sorted(det[x] - det[y]),
                "only_" + y: sorted(det[y] - det[x]),
                "beyond_noise": abs(diff) > threshold,
            }
        out["scopes"][name] = entry
    return out


def score(
    p: Packets,
    truths: Sequence[bo.Truth],
    targets: Mapping[str, bo.Target],
    scores: Mapping[str, float | None],
    configs: Sequence[str] | None = None,
    subsets: Mapping[str, set[str]] | None = None,
) -> dict[str, Any]:
    configs = configs_of(p.manifest) if configs is None else configs
    cross = cross_file_keys(p, truths)
    out: dict[str, Any] = {
        "headline_min_confidence": HEADLINE_MIN_CONFIDENCE,
        "line_tolerance": bo.LINE_TOLERANCE,
        "truths": len(truths),
        "advisories": len(_advisories(truths)),
        "cross_file_truths": len(cross),
        "cross_file_advisories": len({k[4] for k in cross}),
        "configs": {},
    }
    if subsets is not None:
        out["advisory_subsets"] = {
            name: {
                "advisories": len(advs),
                "truths": sum(1 for t in truths if t.advisory in advs),
            }
            for name, advs in sorted(subsets.items())
        }
    for cfg in configs:
        results = load_shard_results(p, cfg)
        all_ranges = [r for s in sorted(p.ranges[cfg]) for r in p.shown_real(cfg, s)]
        ok_ranges = [
            r
            for s in sorted(p.ranges[cfg])
            if results[s].status == "ok"
            for r in p.shown_real(cfg, s)
        ]
        cov_all = range_coverage(truths, all_ranges)
        cov_ok = range_coverage(truths, ok_ranges)
        covered = {_key(t) for t in truths if in_ranges(t, ok_ranges)}
        findings: list[tuple[bo.Finding, str]] = []
        out_of_scope = 0
        dropped: Counter[str] = Counter()
        for s in sorted(results):
            r = results[s]
            dropped.update(r.dropped)
            for h in r.hyps:
                t = targets.get(h.target)
                if t is None or not bo.target_in_scope(t, h.path):
                    out_of_scope += 1
                    continue
                f = bo.Finding(h.target, h.path, h.line, h.cls, f"ai:{cfg}/{h.cls}", "ai")
                findings.append((f, h.confidence))
        by_threshold = {
            th: recall_block(
                [f for f, c in findings if c in confs], truths, scores, covered, cross, subsets
            )
            for th, confs in THRESHOLDS.items()
        }
        out["configs"][cfg] = {
            "shards": len(results),
            "shards_missing": sorted(s for s, r in results.items() if r.status != "ok"),
            "shard_problems": {s: r.problem for s, r in sorted(results.items()) if r.problem},
            "reruns": sum(1 for r in results.values() if r.attempts > 1),
            "hypotheses_valid": sum(len(r.hyps) for r in results.values()),
            "hypotheses_dropped": dict(sorted(dropped.items())),
            "hypotheses_out_of_scope": out_of_scope,
            "range_all_shards": {k: v for k, v in cov_all.items() if k != "covered_advisories"},
            "range_reviewed_shards": {k: v for k, v in cov_ok.items() if k != "covered_advisories"},
            "headline": by_threshold[HEADLINE_MIN_CONFIDENCE],
            "by_threshold": by_threshold,
            "precision": precision_by_confidence(findings, truths),
            "cost": cost_block(p, cfg, results),
        }
    rule = decision(out)
    if rule is not None:
        out["decision"] = rule
    return out


def range_only(p: Packets, truths: Sequence[bo.Truth]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "truths": len(truths),
        "advisories": len(_advisories(truths)),
        "configs": {},
    }
    for cfg in configs_of(p.manifest):
        ranges = [r for s in sorted(p.ranges[cfg]) for r in p.shown_real(cfg, s)]
        cov = range_coverage(truths, ranges)
        c = p.manifest["configs"][cfg]
        out["configs"][cfg] = {
            "advisories": cov["advisories"],
            "locations": cov["locations"],
            "union_lines": cov["union_lines"],
            "shards": c["shards"],
            "shard_chars_total": c["shard_chars_total"],
        }
    return out


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0], allow_abbrev=False)
    ap.add_argument("--set", choices=bo.ADVISORY_SETS, required=True)
    ap.add_argument("--root", type=Path, required=True, help="abc_packets.py の --out")
    ap.add_argument("--out", type=Path)
    ap.add_argument(
        "--range-only",
        action="store_true",
        help="査読なしで範囲の網羅だけを数える（凍結セットでは拒否。cve3 の健全性確認用）",
    )
    ap.add_argument(
        "--check-output",
        nargs=3,
        metavar=("CFG", "SHARD", "ATTEMPT"),
        help="1 つの出力ファイルの形だけを検証する（正解を読まず中身を表示しない。再実行の判断用）",
    )
    args = ap.parse_args(argv)
    if args.check_output is not None:
        cfg, shard, attempt = args.check_output
        try:
            p = load_packets(args.root.resolve(), args.set)
            msg = check_output(p, cfg, shard, int(attempt))
        except (ScoreRefused, ValueError) as e:
            print(f"REFUSED: {e}", file=sys.stderr)
            return 2
        print(msg)
        return 0 if msg.startswith("valid") else 1
    if args.out is None:
        ap.error("--out is required")
    if args.range_only and args.set in FROZEN_SETS:
        print(
            f"REFUSED: --range-only on frozen set {args.set}: range coverage is computed only "
            "after the reviews, by the full scorer",
            file=sys.stderr,
        )
        return 2
    try:
        p = load_packets(args.root.resolve(), args.set)
        targets, truth_path = bo._select(args.set)
        if truth_path is None:
            raise ScoreRefused("set has no ground truth")
        truths = bo.load_truth(truth_path)
        if args.range_only:
            result = range_only(p, truths)
        else:
            tj = _load(
                {
                    "cve": bo.CVE_TARGETS,
                    "cve2": bo.CVE2_TARGETS,
                    "cve3": bo.CVE3_TARGETS,
                    "cve4": bo.CVE4_TARGETS,
                    "cve5": bo.CVE5_TARGETS,
                }[args.set]
            )
            meta = er.advisory_meta(tj)
            scores = {a: m["v3_score"] for a, m in meta.items()}
            result = score(
                p, truths, {t.name: t for t in targets}, scores, subsets=dataset_subsets(tj)
            )
    except ScoreRefused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    result["set"] = args.set
    args.out.write_text(
        json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8"
    )
    for cfg, v in result["configs"].items():
        if args.range_only:
            print(
                f"{cfg}: range advisories {v['advisories']['k']}/{v['advisories']['n']}, "
                f"locations {v['locations']['k']}/{v['locations']['n']}, "
                f"union lines {v['union_lines']}"
            )
        else:
            h = v["headline"]
            print(
                f"{cfg}: advisories {h['advisory']['k']}/{h['advisory']['n']} (min_confidence=med)"
            )
    if "decision" in result:
        for scope, ent in result["decision"]["scopes"].items():
            verdicts = ", ".join(
                f"{k} {c['diff']:+d} ({'beyond noise' if c['beyond_noise'] else 'within noise'})"
                for k, c in ent["contrasts"].items()
            )
            print(f"{scope}: noise |B-B2| = {ent['noise_B_vs_B2']}; {verdicts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
