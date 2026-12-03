"""AL-072 の禁止語の追加による誤拒否の測定（AL-123）。

差分の禁止語（``aegis_core.patching._WEAKEN_TERMS``）のうち、AL-072 で足した語
（``\\b_getframe`` から最後まで、25 語）が、それまで受理されていた差分を新たに拒否する
割合を、**リポジトリ内の固定の合成フィクスチャだけ**で測る。外部のリポジトリは取得しない。
ネットワークを使わない。対象のコードを読み込み・実行しない（文字列として読むだけ）。

資料:
- S1（合成の修正差分）: ``fixtures/semgrep-cases/app`` の ``positive<名前>.py``
  （検出すべき書き方）と ``negative<名前>.py``（検出してはならない書き方）の組を、
  同じパス ``app/case<名前>.py`` の「修正前 → 修正後」とみなして unified diff を作る。
  製品の ``validate_patch`` に、AL-072 の前の語だけの正規表現と、今の正規表現をそれぞれ
  当てる。実在の修正ではなく、脆弱な書き方を安全な書き方に置き換えた合成の差分である。
- S2（フィクスチャの全行）: ``fixtures/`` と ``tests/fixtures/`` のテキストファイルの
  全行を「追加行」とみなし、行ごと・ファイルごとに、前の語に当たるか・今の語だけに
  当たるかを数える（AL-072 の記録 §3 の資料 B と同じ方法）。

実行: ``uv run python scripts/al072_false_reject.py``（``--json`` で機械可読の出力）。
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import json
import re
import sys
import unicodedata
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

from aegis_core import patching

ROOT = Path(__file__).resolve().parents[1]
FIRST_AL072_TERM = r"\b_getframe"
AL072_TERM_COUNT = 25
PAIR_DIR = Path("fixtures/semgrep-cases/app")
S2_DIRS = (Path("fixtures"), Path("tests/fixtures"))
_TEXT_SUFFIXES = frozenset(
    {".py", ".json", ".txt", ".md", ".yml", ".yaml", ".toml", ".html", ".cfg", ".ini", ".sarif"}
)


def split_terms(terms: tuple[str, ...] = patching._WEAKEN_TERMS) -> tuple[list[str], list[str]]:
    """禁止語を AL-072 の前の語と AL-072 で足した語に分ける。足した語の数が違えば止める。"""

    if FIRST_AL072_TERM not in terms:
        raise SystemExit(f"{FIRST_AL072_TERM!r} が _WEAKEN_TERMS に無い（禁止語が変わった）")
    i = terms.index(FIRST_AL072_TERM)
    old, added = list(terms[:i]), list(terms[i:])
    if len(added) != AL072_TERM_COUNT:
        raise SystemExit(f"AL-072 の語の数が {len(added)}（想定 {AL072_TERM_COUNT}）。前提を見直す")
    return old, added


def compile_terms(terms: list[str]) -> re.Pattern[str]:
    # 製品の _TEST_WEAKENING と同じ組み立て（1 つの正規表現、大文字小文字を区別しない）
    return re.compile("|".join(terms), re.IGNORECASE)


def line_hits(pattern: re.Pattern[str], line: str) -> bool:
    # 製品の _check_added_line と同じく、元の行と NFKC で正規化した行の両方を照合する
    return bool(pattern.search(line) or pattern.search(unicodedata.normalize("NFKC", line)))


@contextlib.contextmanager
def weakening_pattern(pattern: re.Pattern[str]) -> Iterator[None]:
    """測定の間だけ、製品の禁止語の正規表現を差し替える（終われば必ず戻す）。"""

    saved = patching._TEST_WEAKENING
    patching._TEST_WEAKENING = pattern
    try:
        yield
    finally:
        patching._TEST_WEAKENING = saved


def make_diff(path: str, before: str, after: str) -> str:
    """同じパスの修正前・修正後から、git の形の unified diff を作る。"""

    a = before.splitlines(keepends=True)
    b = after.splitlines(keepends=True)
    for lines in (a, b):
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
    body = "".join(difflib.unified_diff(a, b, f"a/{path}", f"b/{path}"))
    return f"diff --git a/{path} b/{path}\n{body}"


def rejection_code(diff_text: str) -> str | None:
    try:
        patching.validate_patch(diff_text)
    except patching.PatchRejected as exc:
        return exc.code
    return None


@dataclass
class PairResult:
    name: str
    changed_lines: int
    old_code: str | None
    new_code: str | None
    added_term_lines: list[str] = field(default_factory=list)


def pair_names(root: Path = ROOT) -> list[str]:
    d = root / PAIR_DIR
    names = []
    for pos in sorted(d.glob("positive*.py")):
        suffix = pos.name[len("positive") : -len(".py")]
        if (d / f"negative{suffix}.py").is_file():
            names.append(suffix)
    return names


def measure_pairs(root: Path = ROOT) -> list[PairResult]:
    old_terms, added_terms = split_terms()
    old_re = compile_terms(old_terms)
    new_re = compile_terms(old_terms + added_terms)
    added_re = compile_terms(added_terms)
    d = root / PAIR_DIR
    out = []
    for suffix in pair_names(root):
        before = (d / f"positive{suffix}.py").read_text(encoding="utf-8")
        after = (d / f"negative{suffix}.py").read_text(encoding="utf-8")
        diff = make_diff(f"app/case{suffix or '_base'}.py", before, after)
        with weakening_pattern(old_re):
            old_code = rejection_code(diff)
        with weakening_pattern(new_re):
            new_code = rejection_code(diff)
        added_lines = [
            ln for ln in diff.splitlines() if ln.startswith("+") and not ln.startswith("+++")
        ]
        changed = sum(
            1 for ln in diff.splitlines() if ln[:1] in "+-" and not ln.startswith(("+++", "---"))
        )
        out.append(
            PairResult(
                name=suffix or "(なし)",
                changed_lines=changed,
                old_code=old_code,
                new_code=new_code,
                added_term_lines=[ln[:120] for ln in added_lines if line_hits(added_re, ln)],
            )
        )
    return out


@dataclass
class CorpusResult:
    files: int = 0
    lines: int = 0
    old_hit_lines: int = 0
    new_only_hit_lines: int = 0
    old_hit_files: int = 0
    new_only_hit_files: int = 0
    new_only_examples: list[str] = field(default_factory=list)
    skipped_non_utf8: int = 0


def corpus_files(root: Path = ROOT) -> list[Path]:
    files: set[Path] = set()
    for base in S2_DIRS:
        for p in (root / base).rglob("*"):
            if p.is_file() and not p.is_symlink() and p.suffix.lower() in _TEXT_SUFFIXES:
                files.add(p)
    return sorted(files)


def measure_corpus(root: Path = ROOT) -> CorpusResult:
    old_terms, added_terms = split_terms()
    old_re = compile_terms(old_terms)
    added_re = compile_terms(added_terms)
    res = CorpusResult()
    for p in corpus_files(root):
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            res.skipped_non_utf8 += 1
            continue
        res.files += 1
        file_old = file_new_only = False
        for line in text.splitlines():
            res.lines += 1
            if line_hits(old_re, line):
                res.old_hit_lines += 1
                file_old = True
            elif line_hits(added_re, line):
                res.new_only_hit_lines += 1
                file_new_only = True
                rel = p.relative_to(root).as_posix()
                res.new_only_examples.append(f"{rel}: {line.strip()[:100]}")
        res.old_hit_files += file_old
        # ファイル単位の「新たな拒否」: 前の語に 1 行も当たらず、今の語だけに当たる行がある
        res.new_only_hit_files += file_new_only and not file_old
    return res


def _pct(n: int, d: int) -> str:
    return "—" if d == 0 else f"{n / d * 100:.2f}%"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true", help="機械可読の出力")
    args = ap.parse_args(argv)

    old_terms, added_terms = split_terms()
    pairs = measure_pairs()
    corpus = measure_corpus()
    accepted_old = [p for p in pairs if p.old_code is None]
    newly = [p for p in accepted_old if p.new_code is not None]
    summary = {
        "terms": {"before_al072": len(old_terms), "added_by_al072": len(added_terms)},
        "s1_pairs": {
            "diffs": len(pairs),
            "accepted_before_al072": len(accepted_old),
            "newly_rejected": len(newly),
            "newly_rejected_rate_of_accepted": _pct(len(newly), len(accepted_old)),
            "per_pair": [asdict(p) for p in pairs],
        },
        "s2_corpus": asdict(corpus)
        | {
            "new_only_line_rate": _pct(corpus.new_only_hit_lines, corpus.lines),
            "new_only_file_rate": _pct(corpus.new_only_hit_files, corpus.files),
        },
    }
    if args.json:
        json.dump(summary, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0
    print(f"禁止語: AL-072 の前 {len(old_terms)} 語、AL-072 で追加 {len(added_terms)} 語")
    print(f"S1 合成の修正差分（{PAIR_DIR}）: {len(pairs)} 件")
    for p in pairs:
        print(
            f"  {p.name:<12} 変更 {p.changed_lines:>3} 行  前: {p.old_code or '受理'}  "
            f"今: {p.new_code or '受理'}  追加語の行: {len(p.added_term_lines)}"
        )
    print(
        f"  前の語で受理 {len(accepted_old)} 件のうち、今の語で新たに拒否 {len(newly)} 件"
        f"（{_pct(len(newly), len(accepted_old))}）"
    )
    print(
        f"S2 フィクスチャの全行（{', '.join(str(d) for d in S2_DIRS)}）: "
        f"{corpus.files} ファイル・{corpus.lines} 行（UTF-8 でなく除外 {corpus.skipped_non_utf8}）"
    )
    print(f"  前の語に当たる行 {corpus.old_hit_lines}、ファイル {corpus.old_hit_files}")
    print(
        f"  追加語だけに当たる行 {corpus.new_only_hit_lines}"
        f"（{_pct(corpus.new_only_hit_lines, corpus.lines)}）、"
        f"そのうち前の語に 1 行も当たらないファイル {corpus.new_only_hit_files}"
        f"（{_pct(corpus.new_only_hit_files, corpus.files)}）"
    )
    for ex in corpus.new_only_examples:
        print(f"    {ex}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
