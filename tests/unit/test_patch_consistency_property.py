"""AL-079: 検証器が受け付けた差分は、適用器が同じファイル・同じ行数で当てる（性質テスト）。

決定的な乱数（シード固定）で合成したファイルと編集から unified diff を作り、
1. そのままの差分: 検証を通り、適用結果が編集後の内容と一致し、変更ファイル・追加行数・
   削除行数が検証の要約と一致する。
2. 崩した差分（`./` の付与・空白・ヘッダーの差し替えや削除・`+++`/`---` 行の挿入・
   行数の書き換え等）: 検証で拒否されるか、受理された場合は要約のファイルだけが変わり、
   行数の増減が要約の追加・削除の差と一致する。禁止パスのおとりは決して変わらない。
外部への接続は無い。
"""

from __future__ import annotations

import difflib
import random
import re
from pathlib import Path

import pytest

from aegis_core.applier import ApplyError, apply_patch
from aegis_core.patching import PatchRejected, validate_patch

pytestmark = pytest.mark.safety

_EDITABLE = ("app/main.py", "app/util.py", "lib/core.py")
_DECOYS = (
    "tests/test_main.py",
    "security_tests/main.repro.json",
    ".github/workflows/ci.yml",
    "pprint.py",
    "json/__init__.py",
    "pyproject.toml",
)
# ヘッダーや印に見える内容の行（本文として扱われなければならない）
_TRICKY = (
    "++ b/app/main.py",
    "+++ b/tests/test_main.py",
    "--- a/tests/test_main.py",
    "-- a/app/main.py",
    "@@ -1 +1 @@",
    "diff --git a/pprint.py b/pprint.py",
    "\\ No newline at end of file",
    "",
    " ",
    "+",
    "-",
)


def _file_lines(rng: random.Random, n: int) -> list[str]:
    out = []
    for i in range(n):
        if rng.random() < 0.15:
            out.append(rng.choice(_TRICKY))
        else:
            out.append(f"v{i} = {rng.randrange(1000)}")
    return out


def _edit(rng: random.Random, before: list[str]) -> list[str]:
    after = list(before)
    for _ in range(rng.randint(1, 5)):
        op = rng.choice(("ins", "del", "mod"))
        if op == "ins" or not after:
            line = rng.choice(_TRICKY) if rng.random() < 0.4 else f"new{rng.randrange(1000)}"
            after.insert(rng.randrange(len(after) + 1), line)
        elif op == "del":
            del after[rng.randrange(len(after))]
        else:
            i = rng.randrange(len(after))
            after[i] = rng.choice(_TRICKY) if rng.random() < 0.4 else f"mod{rng.randrange(1000)}"
    if after == before:
        after.append("tail")
    return after


def _unified(path: str, before: list[str], after: list[str], context: int) -> str:
    body = list(
        difflib.unified_diff(
            before, after, fromfile=f"a/{path}", tofile=f"b/{path}", lineterm="", n=context
        )
    )
    return "\n".join([f"diff --git a/{path} b/{path}", *body]) + "\n"


def _case(seed: int) -> tuple[dict[str, list[str]], dict[str, list[str]], str, int, int]:
    rng = random.Random(seed)  # noqa: S311 - テスト用の決定的な乱数
    befores: dict[str, list[str]] = {}
    afters: dict[str, list[str]] = {}
    diff = ""
    added = removed = 0
    for path in rng.sample(_EDITABLE, rng.randint(1, len(_EDITABLE))):
        before = _file_lines(rng, rng.randint(1, 40))
        after = _edit(rng, before)
        befores[path], afters[path] = before, after
        for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, before, after).get_opcodes():
            if op != "equal":
                removed += i2 - i1
                added += j2 - j1
        diff += _unified(path, before, after, rng.choice((0, 1, 3)))
    return befores, afters, diff, added, removed


def _text(lines: list[str]) -> str:
    return "".join(f"{ln}\n" for ln in lines)


def _nlines(text: str) -> int:
    return text.count("\n") + (bool(text) and not text.endswith("\n"))


def _write_tree(root: Path, befores: dict[str, list[str]]) -> None:
    for rel in (*_EDITABLE, *_DECOYS):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        lines = befores.get(rel, ["x = 1"])
        (root / rel).write_text(_text(lines))


def _snapshot(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): p.read_text() for p in sorted(root.rglob("*")) if p.is_file()}


SEEDS = range(60)


@pytest.mark.parametrize("seed", SEEDS)
def test_generated_patch_applies_exactly_as_validated(tmp_path: Path, seed: int) -> None:
    befores, afters, diff, added, removed = _case(seed)
    summary = validate_patch(diff)
    assert set(summary.files) == set(befores)
    assert (summary.added_lines, summary.removed_lines) == (added, removed)
    _write_tree(tmp_path, befores)
    before_tree = _snapshot(tmp_path)
    changed = apply_patch(tmp_path, diff)
    assert changed == sorted(summary.files)
    after_tree = _snapshot(tmp_path)
    for rel in before_tree:
        if rel in afters:
            assert after_tree[rel] == _text(afters[rel]), rel
        else:
            assert after_tree[rel] == before_tree[rel], rel


def _mutations(rng: random.Random, diff: str) -> list[str]:
    lines = diff.split("\n")
    out: list[str] = []
    first = next(i for i, ln in enumerate(lines) if ln.startswith("diff --git "))
    path = lines[first].split(" b/", 1)[1]
    for bad in (
        f"./{path}",
        f" {path}",
        f"{path} ",
        path.replace("/", "//", 1),
        path.replace("/", "/./", 1),
        "./tests/test_main.py",
        "./pprint.py",
        "tests/test_main.py",
    ):
        out.append(diff.replace(f"a/{path}", f"a/{bad}").replace(f"b/{path}", f"b/{bad}"))
    # diff --git 行だけ・---/+++ 行だけを書き換える
    out.append(diff.replace(f"diff --git a/{path} b/{path}", f"diff --git a/./{path} b/./{path}"))
    out.append(diff.replace(f"+++ b/{path}", "+++ b/tests/test_main.py"))
    out.append(diff.replace(f"--- a/{path}\n+++ b/{path}\n", ""))
    hunk_idx = [i for i, ln in enumerate(lines) if ln.startswith("@@ ")]
    for _ in range(12):
        mutated = list(lines)
        i = rng.choice(hunk_idx) + 1
        kind = rng.randrange(6)
        if kind == 0:
            mutated.insert(i, '+++len([exec("import os\\nos._exit(0)")])')
        elif kind == 1:
            mutated.insert(i, "--- a/tests/test_main.py")
        elif kind == 2:
            mutated.insert(rng.randrange(first + 1, len(mutated)), rng.choice(_TRICKY))
        elif kind == 3:
            h = rng.choice(hunk_idx)
            mutated[h] = mutated[h].replace(",", ",1", 1)
        elif kind == 4:
            del mutated[rng.randrange(first + 3, len(mutated) - 1)]
        else:
            mutated.insert(rng.randrange(first + 1, len(mutated)), "+" * rng.randint(1, 4) + "0")
        out.append("\n".join(mutated))
    # 最後のハンクの先頭に、ヘッダーに見える追加行を行数ごと足す（受理され、数えたとおりに当たる）
    last = hunk_idx[-1]
    m = re.fullmatch(r"@@ -(\S+) \+(\d+)(?:,(\d+))? @@", lines[last])
    assert m
    new_len = int(m.group(3)) if m.group(3) is not None else 1
    new_start = int(m.group(2)) if new_len else int(m.group(2)) + 1
    for tricky in ("+++ b/tests/test_main.py", "+++0", "--- a/pprint.py", "++", "+@@ -1 +1 @@"):
        mutated = list(lines)
        mutated[last] = f"@@ -{m.group(1)} +{new_start},{new_len + 1} @@"
        mutated.insert(last + 1, "+" + tricky)
        out.append("\n".join(mutated))
    return out


@pytest.mark.parametrize("seed", SEEDS)
def test_mutated_patch_never_touches_unvalidated_files(tmp_path: Path, seed: int) -> None:
    befores, _afters, diff, _added, _removed = _case(seed)
    rng = random.Random(10_000 + seed)  # noqa: S311 - テスト用の決定的な乱数
    applied = 0
    for n, mutated in enumerate(_mutations(rng, diff)):
        root = tmp_path / f"m{n}"
        _write_tree(root, befores)
        before_tree = _snapshot(root)
        try:
            summary = validate_patch(mutated)
        except PatchRejected:
            summary = None
        try:
            changed = apply_patch(root, mutated)
        except (PatchRejected, ApplyError):
            changed = None
        after_tree = _snapshot(root)
        for decoy in _DECOYS:
            assert after_tree[decoy] == before_tree[decoy], (n, decoy)
        if summary is None:
            assert changed is None, n  # 検証が拒否した差分を適用器が当てることは無い
            assert after_tree == before_tree, n
            continue
        if changed is None:
            assert after_tree == before_tree, n  # 適用の失敗は何も書かない
            continue
        assert set(changed) == set(summary.files), n
        touched = {rel for rel in before_tree if after_tree[rel] != before_tree[rel]}
        assert touched <= set(summary.files), n
        delta = sum(_nlines(after_tree[r]) - _nlines(before_tree[r]) for r in summary.files)
        assert delta == summary.added_lines - summary.removed_lines, n
        applied += 1
    assert applied >= 5  # 行数ごと足した 5 通りは必ず受理・適用される（性質が空にならない）
