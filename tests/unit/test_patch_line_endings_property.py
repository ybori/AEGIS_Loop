"""AL-084: AL-079 の性質（検証器が受け付けた差分は、適用器が要約どおりに当てる）を改行の形へ広げる。

AL-079 の性質テスト（`test_patch_consistency_property.py`、LF のファイルだけ）は変えずに、
次の形を決定的な乱数（シード固定）で足す。
1. CRLF のファイル・LF のファイル・末尾の改行の有無・空のファイル（AL-082 I3）: 差分（LF のまま・
   全体を CRLF にしたもの）が検証を通り、適用結果が期待するバイト列と完全に一致する
   （ハンクの外は元のバイト列のまま、足した行はファイルの改行の形）。行の対応（`LineMap`）は
   Python の字句解析の行番号（`\\r\\n`・`\\r`・`\\n` で区切る）で、適用の結果と一致する。
2. 単独の CR を含むファイル（AL-082 F1）: 適用されず、どのファイルも変わらない。
3. 差分の行に単独の CR 等を入れたもの: 検証で拒否され、適用もされない。
外部への接続は無い。
"""

from __future__ import annotations

import difflib
import random
import re
from pathlib import Path

import pytest

from aegis_core.applier import ApplyError, apply_patch, line_maps
from aegis_core.patching import NO_NEWLINE_MARKER, PatchRejected, validate_patch

pytestmark = pytest.mark.safety

_EDITABLE = ("app/main.py", "app/util.py", "lib/core.txt")
_DECOYS = ("tests/test_main.py", "pyproject.toml")
_TRICKY = ("++ b/app/main.py", "+++ b/tests/test_main.py", "--- a/x", "@@ -1 +1 @@", "", " ")
_BREAKS = ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")


def _lines(rng: random.Random, n: int) -> list[str]:
    return [
        rng.choice(_TRICKY) if rng.random() < 0.15 else f"v{i} = {rng.randrange(1000)}"
        for i in range(n)
    ]


def _edit(rng: random.Random, before: list[str]) -> list[str]:
    after = list(before)
    for _ in range(rng.randint(1, 5)):
        op = rng.choice(("ins", "del", "mod"))
        if op == "ins" or not after:
            after.insert(rng.randrange(len(after) + 1), f"new{rng.randrange(1000)}")
        elif op == "del":
            del after[rng.randrange(len(after))]
        else:
            after[rng.randrange(len(after))] = f"mod{rng.randrange(1000)}"
    return after


def _tokens(lines: list[str], final_nl: bool) -> list[str]:
    """行の内容と末尾の改行の有無を、比較の単位（改行込みの行）にする（git と同じ）。"""

    toks = [f"{ln}\n" for ln in lines]
    if toks and not final_nl:
        toks[-1] = toks[-1][:-1]
    return toks


def _range(start: int, stop: int) -> str:
    length = stop - start
    if length == 1:
        return str(start + 1)
    return f"{start if not length else start + 1},{length}"


def _unified(path: str, old: list[str], new: list[str], context: int) -> str:
    """「改行なし」の印を含む unified diff（`git diff` と同じ形）。"""

    out = [f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}"]
    sm = difflib.SequenceMatcher(None, old, new, autojunk=False)
    for group in sm.get_grouped_opcodes(context):
        i1, i2, j1, j2 = group[0][1], group[-1][2], group[0][3], group[-1][4]
        out.append(f"@@ -{_range(i1, i2)} +{_range(j1, j2)} @@")
        for tag, a1, a2, b1, b2 in group:
            if tag == "equal":
                chunks = [(" ", t) for t in old[a1:a2]]
            else:
                chunks = [("-", t) for t in old[a1:a2]] + [("+", t) for t in new[b1:b2]]
            for sign, tok in chunks:
                out.append(sign + tok.removesuffix("\n"))
                if not tok.endswith("\n"):
                    out.append(NO_NEWLINE_MARKER)
    return "\n".join(out) + "\n"


def _encode(tokens: list[str], eol: str) -> bytes:
    return "".join(t.replace("\n", eol) for t in tokens).encode()


def _py_lines(data: bytes) -> list[str]:
    parts = re.split(r"\r\n|\r|\n", data.decode())
    return parts[:-1] if parts and parts[-1] == "" else parts


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()
    }


def _case(seed: int, *, lone_cr: bool = False):  # type: ignore[no-untyped-def]
    rng = random.Random(seed)  # noqa: S311 - テスト用の決定的な乱数
    befores: dict[str, bytes] = {}
    afters: dict[str, bytes] = {}
    diff = ""
    added = removed = 0
    for path in rng.sample(_EDITABLE, rng.randint(1, len(_EDITABLE))):
        eol = rng.choice(("\n", "\r\n"))
        empty = rng.random() < 0.2
        old_lines = [] if empty else _lines(rng, rng.randint(1, 30))
        new_lines = _edit(rng, old_lines)
        # 最後の行が空なら「改行なし」にしない（空の行に改行が無いと、行そのものが無くなる）
        old_nl = empty or not old_lines[-1] or rng.random() < 0.8
        if _tokens(old_lines, old_nl) == _tokens(new_lines, True):
            new_lines.append("tail")
        new_nl = not new_lines or not new_lines[-1] or rng.random() < 0.8
        old, new = _tokens(old_lines, old_nl), _tokens(new_lines, new_nl)
        before = _encode(old, eol)
        if lone_cr and old_lines:
            # ハンクに入らない行も含め、どこかの行の途中に単独の CR を入れる
            i = rng.randrange(len(old_lines))
            old_lines[i] += "\rcr"
            before = _encode(_tokens(old_lines, old_nl), eol)
        # 足した行の改行: ファイルの改行がすべて CRLF なら CRLF、それ以外（LF・混在・改行なし）は LF
        new_eol = (
            "\r\n" if b"\r\n" in before and b"\n" not in before.replace(b"\r\n", b"") else "\n"
        )
        befores[path] = before
        afters[path] = _after_bytes(old, new, eol, new_eol)
        for op, i1, i2, j1, j2 in difflib.SequenceMatcher(
            None, old, new, autojunk=False
        ).get_opcodes():
            if op != "equal":
                removed += i2 - i1
                added += j2 - j1
        diff += _unified(path, old, new, rng.choice((0, 1, 3)))
    if rng.random() < 0.5:
        diff = diff.replace("\n", "\r\n")  # 差分全体の CRLF は正規化される
    return befores, afters, diff, added, removed


def _after_bytes(old: list[str], new: list[str], eol: str, new_eol: str) -> bytes:
    """期待する適用結果: 変わらない行は元の改行、足した行は new_eol。"""

    out: list[str] = []
    sm = difflib.SequenceMatcher(None, old, new, autojunk=False)
    for tag, a1, a2, b1, b2 in sm.get_opcodes():
        if tag == "equal":
            out += [t.replace("\n", eol) for t in old[a1:a2]]
        else:
            out += [t.replace("\n", new_eol) for t in new[b1:b2]]
    return "".join(out).encode()


def _write(root: Path, befores: dict[str, bytes]) -> None:
    for rel in (*_EDITABLE, *_DECOYS):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(befores.get(rel, b"x = 1\r\n"))


SEEDS = range(80)


@pytest.mark.parametrize("seed", SEEDS)
def test_line_endings_apply_exactly_as_validated(tmp_path: Path, seed: int) -> None:
    befores, afters, diff, added, removed = _case(seed)
    summary = validate_patch(diff)
    assert set(summary.files) == set(befores)
    assert (summary.added_lines, summary.removed_lines) == (added, removed)
    _write(tmp_path, befores)
    before_tree = _snapshot(tmp_path)
    assert apply_patch(tmp_path, diff) == sorted(summary.files)
    after_tree = _snapshot(tmp_path)
    for rel in before_tree:
        assert after_tree[rel] == afters.get(rel, before_tree[rel]), rel
    # 行の対応は Python の行番号で、適用の結果と一致する
    for rel, lm in line_maps(diff).items():
        old, new = _py_lines(before_tree[rel]), _py_lines(after_tree[rel])
        unmapped = 0
        for n, text in enumerate(new, start=1):
            o = lm.to_old(n)
            if o is None:
                unmapped += 1
            else:
                assert old[o - 1] == text, (rel, n)
        assert unmapped <= summary.added_lines


@pytest.mark.parametrize("seed", SEEDS)
def test_file_with_lone_cr_is_never_rewritten(tmp_path: Path, seed: int) -> None:
    befores, _afters, diff, _added, _removed = _case(seed, lone_cr=True)
    _write(tmp_path, befores)
    before_tree = _snapshot(tmp_path)
    lone = any(re.search(rb"\r(?!\n)", data) for data in befores.values())
    try:
        apply_patch(tmp_path, diff)
    except (PatchRejected, ApplyError) as e:
        assert _snapshot(tmp_path) == before_tree
        assert e.code == "lone_cr_in_file", e.code
        return
    # 空のファイルだけの組み合わせ（単独の CR を入れる行が無い）なら適用されてよい
    assert not lone


@pytest.mark.parametrize("seed", SEEDS)
def test_line_break_in_any_diff_line_is_rejected(tmp_path: Path, seed: int) -> None:
    befores, _afters, diff, _added, _removed = _case(seed)
    rng = random.Random(20_000 + seed)  # noqa: S311 - テスト用の決定的な乱数
    lines = diff.replace("\r\n", "\n").split("\n")
    body = [
        i
        for i, ln in enumerate(lines)
        if ln[:1] in (" ", "-", "+", "@") and not ln.startswith(("--- ", "+++ ", "diff "))
    ]
    i = rng.choice(body)
    pos = rng.randint(1, len(lines[i]))
    # 区切りの後ろに 1 文字置く（行末の `\r` は CRLF の正規化で消えるため）
    lines[i] = lines[i][:pos] + rng.choice(_BREAKS) + "z" + lines[i][pos:]
    mutated = "\n".join(lines)
    with pytest.raises(PatchRejected) as ei:
        validate_patch(mutated)
    assert ei.value.code == "line_break_in_line"
    _write(tmp_path, befores)
    before_tree = _snapshot(tmp_path)
    with pytest.raises((PatchRejected, ApplyError)):
        apply_patch(tmp_path, mutated)
    assert _snapshot(tmp_path) == before_tree
