#!/usr/bin/env python3
"""AL-090 構成 C: 査読者の問い合わせのファイルに、決まった分配器（``QuerySession``）で答える。

事前登録: docs/evidence/AL-090-prereg.md。親（開発セッション）だけが実行する。査読者（AI）は
問い合わせのファイルを書くだけで、何も実行しない（ADR-031 §4）。

- 読むファイルは引数から組み立てる固定の場所だけ: ``<root>/C/queries/shard-NNN-aA-rR.json``
  （NNN は 3 桁、A は試行 1〜2、R は往復の番号）。任意のパスは受け付けない。要求のファイルは
  ``QuerySession`` がリンクをたどらずに 16 KiB まで読み、厳格な JSON の固定の形だけを受け付ける。
- 地図は ``<root>/private/codemap/Txx.json``（パケット作成時に保存した、本文を含まない
  検証済みの地図）。
  sha256 がマニフェストと一致しなければ答えない。対象のリポジトリ・スナップショットは読まない。
- 往復は分担（= 1 回の査読者の文脈）あたり 2 回、問い合わせは 20 問まで（``graph.MAX_ROUNDS``・
  ``graph.MAX_QUERIES_PER_UNIT``）。試行（再実行）ごとに数え直す。状態と、要求・答えの全文と
  sha256 を ``<root>/private/querylog/shard-NNN-aA.json`` に残し、次の往復の前に記録の
  改ざんを確かめる。
- 答えは ``<root>/C/answers/shard-NNN-aA-rR.json`` に書く（仮名・行・関数名・固定の語・番号だけ）。

    uv run python scripts/abc_query_answer.py --root OUTDIR --shard 007 --round 1 [--attempt 1]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "adapters" / "src"))
sys.path.insert(0, str(ROOT / "packages" / "core" / "src"))

from aegis_adapters.codemap import graph as G  # noqa: E402
from aegis_adapters.codemap.model import InvalidCodeMap, parse_codemap  # noqa: E402

_SHARD = re.compile(r"[0-9]{3}")
MAX_ATTEMPTS = 2
LOG_FORMAT = "aegis-al090-querylog-v1"


class Refused(Exception):
    """答えない（往復を消費しない）。"""


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def request_path(root: Path, shard: str, attempt: int, rnd: int) -> Path:
    return root / "C" / "queries" / f"shard-{shard}-a{attempt}-r{rnd}.json"


def answer_path(root: Path, shard: str, attempt: int, rnd: int) -> Path:
    return root / "C" / "answers" / f"shard-{shard}-a{attempt}-r{rnd}.json"


def log_path(root: Path, shard: str, attempt: int) -> Path:
    return root / "private" / "querylog" / f"shard-{shard}-a{attempt}.json"


def load_graph(root: Path, shard: str) -> tuple[str, G.CodeGraph]:
    """分担 → 対象の仮名 → 検証済みの地図（sha256 をマニフェストと照合）→ CodeGraph。"""

    manifest = _load_json(root / "manifest.json")
    ranges = _load_json(root / "private" / "ranges.json")
    entry = ranges.get("C", {}).get(shard)
    if entry is None:
        raise Refused(f"shard {shard} is not a config C shard")
    ta = entry["target"]
    text = (root / "private" / "codemap" / f"{ta}.json").read_text(encoding="utf-8")
    if _sha(text) != manifest["per_target"][ta]["codemap_sha256"]:
        raise Refused("code map digest does not match the manifest")
    try:
        cm = parse_codemap(text)
    except InvalidCodeMap as e:
        raise Refused("code map rejected") from e
    aliases = _load_json(root / "private" / "aliases.json")["files"][ta]
    modules = {m.path for m in cm.modules}
    given = {real: al for al, real in aliases.items() if real in modules}
    return ta, G.CodeGraph(cm, given)


def load_log(path: Path, shard: str, attempt: int, target: str) -> dict[str, Any]:
    if not path.exists():
        return {
            "format": LOG_FORMAT,
            "shard": shard,
            "attempt": attempt,
            "target": target,
            "rounds_used": 0,
            "queries_used": 0,
            "log": [],
        }
    doc = _load_json(path)
    if doc.get("format") != LOG_FORMAT or (doc["shard"], doc["attempt"]) != (shard, attempt):
        raise Refused("query log does not belong to this shard/attempt")
    for e in doc["log"]:
        req = e["request"]
        if (None if req is None else _sha(req)) != e["request_sha256"] or _sha(e["answer"]) != e[
            "answer_sha256"
        ]:
            raise Refused("query log digest mismatch (log was modified)")
    return dict(doc)


def answer(root: Path, shard: str, rnd: int, attempt: int = 1) -> dict[str, Any]:
    """1 往復に答える。答えの dict を返す（答えのファイルと記録も書く）。"""

    root = root.resolve()
    if not _SHARD.fullmatch(shard):
        raise Refused("shard must be 3 digits")
    if not 1 <= attempt <= MAX_ATTEMPTS:
        raise Refused(f"attempt must be 1..{MAX_ATTEMPTS}")
    if rnd < 1:
        raise Refused("round must be >= 1")
    ta, graph = load_graph(root, shard)
    lp = log_path(root, shard, attempt)
    state = load_log(lp, shard, attempt, ta)
    used = int(state["rounds_used"])
    if used < G.MAX_ROUNDS and rnd != used + 1:
        raise Refused(f"expected round {used + 1}")
    req = request_path(root, shard, attempt, rnd)
    if not req.exists() and not req.is_symlink():
        raise Refused(f"no request file {req.name}")
    session = G.QuerySession(
        graph,
        rounds_used=used,
        queries_used=int(state["queries_used"]),
        log=list(state["log"]),
    )
    ans = session.answer_file(req)
    state.update(
        rounds_used=session.rounds_used, queries_used=session.queries_used, log=session.log
    )
    out = answer_path(root, shard, attempt, rnd)
    out.write_text(json.dumps(ans, ensure_ascii=False, sort_keys=True, indent=1), encoding="utf-8")
    lp.write_text(json.dumps(state, ensure_ascii=False, sort_keys=True, indent=1), encoding="utf-8")
    return ans


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0], allow_abbrev=False)
    ap.add_argument("--root", type=Path, required=True, help="abc_packets.py の --out")
    ap.add_argument("--shard", required=True, help="3 桁の分担番号（例 007）")
    ap.add_argument("--round", type=int, required=True)
    ap.add_argument("--attempt", type=int, default=1)
    args = ap.parse_args(argv)
    try:
        ans = answer(args.root, args.shard, args.round, args.attempt)
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    out = answer_path(args.root.resolve(), args.shard, args.attempt, args.round)
    if ans.get("ok"):
        print(
            f"answered round {ans['round']}: {len(ans['answers'])} answers, "
            f"{ans['queries_left']} queries left -> {out}"
        )
    else:
        print(f"request rejected ({ans.get('reason')}) -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
