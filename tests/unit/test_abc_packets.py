"""AL-090: 構成 A・B・C のパケット（scripts/abc_packets.py）。

固定の合成フィクスチャ（tests/fixtures/codegraph-app・tests/fixtures/vulnlab）だけを使う。地図はホストで
``ast`` により構文解析するだけ（import・実行しない）。正解データ・ベンチマークの対象は使わない。
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from tests.abc_support import (
    CODEGRAPH,
    LAB,
    ROOT,
    SHOP,
    VULNLAB,
    build_fixture_packets,
    copy_fixture,
    load_script,
    target_input,
)

P = load_script("abc_packets")
bo = load_script("benchmark_oss")


def _read_all(d: Path) -> dict[str, bytes]:
    return {
        p.relative_to(d).as_posix(): p.read_bytes() for p in sorted(d.rglob("*")) if p.is_file()
    }


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, Any]]:
    out = tmp_path_factory.mktemp("abc") / "packets"
    return out, build_fixture_packets(out)


def test_build_is_deterministic(tmp_path: Path, built: tuple[Path, dict[str, Any]]) -> None:
    out, manifest = built
    again = tmp_path / "again"
    m2 = build_fixture_packets(again)
    assert m2 == manifest
    assert _read_all(again) == _read_all(out)


def test_manifest_records_digests_and_counts(built: tuple[Path, dict[str, Any]]) -> None:
    import hashlib

    out, m = built
    assert m["prereg_version"] == P.PREREG_VERSION
    assert m["parameters"]["shard_max_chars"] == P.SHARD_MAX_CHARS == 60_000
    assert m["parameters"]["A"] == {
        "strategy": "coverage",
        "budget_lines": 2000,
        "file_pass_lines": 5000,
    }
    for cfg in P.CONFIGS:
        c = m["configs"][cfg]
        assert c["shards"] == len(c["shard_files"]) >= 1
        assert c["shard_chars_total"] == sum(e["chars"] for e in c["shard_files"])
        for e in c["shard_files"]:
            text = (out / cfg / e["file"]).read_text(encoding="utf-8")
            assert hashlib.sha256(text.encode()).hexdigest() == e["sha256"]
            assert len(text) == e["chars"] <= P.SHARD_MAX_CHARS
            assert e["lines"] <= P.SHARD_MAX_LINES
    disk = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert disk == m


def _shown(out: Path, cfg: str) -> dict[tuple[str, str], list[int]]:
    ranges = _load(out / "private" / "ranges.json")[cfg]
    lines: dict[tuple[str, str], list[int]] = {}
    for e in ranges.values():
        for p, rs in e["files"].items():
            for a, b in rs:
                lines.setdefault((e["target"], p), []).extend(range(a, b + 1))
    return lines


@pytest.mark.parametrize("limits", [(None, None), (15_000, 200)])
def test_b_reads_every_in_scope_line_and_function_exactly_once(
    tmp_path: Path, limits: tuple[int | None, int | None]
) -> None:
    out = tmp_path / "p"
    m = build_fixture_packets(out, max_chars=limits[0], max_lines=limits[1])
    aliases = _load(out / "private" / "aliases.json")
    shown = _shown(out, "B")
    for ta, real in aliases["targets"].items():
        snap = CODEGRAPH if real == SHOP else VULNLAB
        py = sorted(p.relative_to(snap).as_posix() for p in snap.rglob("*.py"))
        rec = m["per_target"][ta]["BC"]
        assert rec["functions_covered_exactly_once"] == rec["functions_in_scope"] > 0
        assert rec["lines_covered_exactly_once"] == rec["lines_in_scope"]
        real_to_alias = {v: k for k, v in aliases["files"][ta].items()}
        for rel in py:
            n = len((snap / rel).read_text(encoding="utf-8").splitlines())
            got = sorted(shown.get((ta, real_to_alias[rel]), []))
            assert got == list(range(1, n + 1)), rel  # 全行がちょうど 1 回
    if limits[0] is not None:
        parts = sum(m["per_target"][ta]["BC"]["unit_parts"] for ta in aliases["targets"])
        units = sum(m["per_target"][ta]["BC"]["units"] for ta in aliases["targets"])
        assert m["configs"]["B"]["shards"] > 2 and parts > units
        text = "".join(
            (out / "B" / e["file"]).read_text() for e in m["configs"]["B"]["shard_files"]
        )
        assert re.search(r"\| function \| F[0-9]{3}\.py:[0-9-]+ \| part 2 of 2", text)


def test_unparsed_files_become_whole_file_units_and_out_of_scope_files_are_left_out(
    tmp_path: Path,
) -> None:
    snap = copy_fixture(CODEGRAPH, tmp_path / "snap")
    (snap / "shop" / "legacy.py").write_text('print "python 2 only"\nx = 1\n', encoding="utf-8")
    (snap / "shop" / "tests").mkdir()
    (snap / "shop" / "tests" / "test_x.py").write_text(
        "def test_x():\n    pass\n", encoding="utf-8"
    )
    ti = target_input(SHOP, snap, bo.in_scope)
    out = tmp_path / "p"
    m = P.build([ti], out, set_name="fixture", targets_file_sha256="0" * 64)
    rec = m["per_target"]["T01"]["BC"]
    assert rec["py_files_unparsed"] == 1
    aliases = _load(out / "private" / "aliases.json")["files"]["T01"]
    real_to_alias = {v: k for k, v in aliases.items()}
    shown = _shown(out, "B")
    assert sorted(shown[("T01", real_to_alias["shop/legacy.py"])]) == [1, 2]
    assert "shop/tests/test_x.py" not in real_to_alias or (
        ("T01", real_to_alias["shop/tests/test_x.py"]) not in shown
    )
    text = "".join((out / "B" / e["file"]).read_text() for e in m["configs"]["B"]["shard_files"])
    assert "| file-unparsed |" in text


def test_packets_use_aliases_only(built: tuple[Path, dict[str, Any]]) -> None:
    out, m = built
    aliases = _load(out / "private" / "aliases.json")
    real_paths = [p for files in aliases["files"].values() for p in files.values()]
    for cfg in P.CONFIGS:
        for name, data in _read_all(out / cfg).items():
            text = data.decode("utf-8")
            assert SHOP not in text and LAB not in text, name
            for line in text.splitlines():
                if line.startswith("--- FILE "):
                    assert re.fullmatch(r"--- FILE F[0-9]{3}\.py", line), line
                if re.match(r"[0-9]+: ", line):
                    continue  # 本文（コード）は変えない
                for rp in real_paths:
                    if "/" in rp:
                        assert rp not in line, (name, rp)
                for al in re.findall(r'"path":"([^"]+)"', line):
                    assert re.fullmatch(r"F[0-9]{3}\.py", al), line
    # 対応表・切り出しは private にだけある
    assert SHOP in (out / "private" / "aliases.json").read_text(encoding="utf-8")
    assert m["configs"]["A"]["shards"] >= 1


def test_line_numbers_follow_python_newlines_not_splitlines(tmp_path: Path) -> None:
    """\\x0c・\\u2028 は Python の改行ではない（地図・正解の行番号と揃える）。"""

    assert P.source_lines("a\x0cb\nc\r\nd\re f\n") == ["a\x0cb", "c", "d", "e f"]
    assert P.source_lines("") == [] and P.source_lines("x") == ["x"]
    snap = copy_fixture(CODEGRAPH, tmp_path / "snap")
    (snap / "shop" / "paged.py").write_text(
        "import os\n\x0c\n\ndef run(cmd):\n    return os.system(cmd)\n", encoding="utf-8"
    )
    out = tmp_path / "p"
    P.build([target_input(SHOP, snap)], out, set_name="fixture", targets_file_sha256="0" * 64)
    text = "".join(v.decode() for k, v in _read_all(out / "B").items() if k.startswith("shard-"))
    assert "5:     return os.system(cmd)" in text


def test_long_blocks_are_redacted_in_chunks_without_losing_lines(tmp_path: Path) -> None:
    """redact_text は 20,000 文字を超える値を切り詰める。長い塊でも全行が残ること。"""

    lines = [f"value_{i:04d} = compute(item, {i})  # filler" for i in range(1, 1201)]
    text = P._numbered(lines, 1, len(lines))
    assert len(text) > 40_000 and "[truncated]" not in text
    assert [int(r.split(":", 1)[0]) for r in text.split("\n")] == list(range(1, 1201))
    snap = copy_fixture(CODEGRAPH, tmp_path / "snap")
    (snap / "shop" / "big.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tmp_path / "p"
    m = P.build([target_input(SHOP, snap)], out, set_name="fixture", targets_file_sha256="0" * 64)
    for cfg in P.CONFIGS:
        assert m["configs"][cfg]["code_rows_merged_by_redaction"] == 0
        for e in m["configs"][cfg]["shard_files"]:
            body = (out / cfg / e["file"]).read_text(encoding="utf-8")
            assert len(re.findall(r"(?m)^[0-9]+: ", body)) == e["code_lines"]


def test_code_is_redacted(tmp_path: Path) -> None:
    snap = copy_fixture(CODEGRAPH, tmp_path / "snap")
    fake = "AKIA" + "Z7QXJ3V9W2LMN4PR"  # 合成の値（実在の鍵ではない）
    (snap / "shop" / "settings.py").write_text(
        f'AWS_ACCESS_KEY_ID = "{fake}"\n\n\ndef auth_token():\n    return "{fake}"\n',
        encoding="utf-8",
    )
    out = tmp_path / "p"
    P.build([target_input(SHOP, snap)], out, set_name="fixture", targets_file_sha256="0" * 64)
    for cfg in P.CONFIGS:
        text = "".join(v.decode() for v in _read_all(out / cfg).values())
        assert fake not in text
    assert "[REDACTED" in "".join(v.decode() for v in _read_all(out / "B").values())


def test_b_and_c_shards_are_identical_and_prompts_differ_only_in_config_sections(
    built: tuple[Path, dict[str, Any]],
) -> None:
    out, m = built
    b = {e["file"]: e["sha256"] for e in m["configs"]["B"]["shard_files"]}
    c = {e["file"]: e["sha256"] for e in m["configs"]["C"]["shard_files"]}
    assert b == c
    systems = {(out / cfg / "SYSTEM.txt").read_text(encoding="utf-8") for cfg in P.CONFIGS}
    assert len(systems) == 1
    ins = {cfg: (out / cfg / "INSTRUCTIONS.md").read_text(encoding="utf-8") for cfg in P.CONFIGS}
    assert "Code-graph queries" in ins["C"]
    assert "Code-graph queries" not in ins["A"] + ins["B"]
    assert "Paths of interest" in ins["A"] and "UNIT Uxxxx" in ins["B"]
    out_section = ins["A"][ins["A"].index("## What to report") :]
    for cfg in ("B", "C"):
        assert ins[cfg].endswith(out_section)
    assert ins["B"].replace("config B", "config C") in ins["C"].replace(
        ins["C"][ins["C"].index("## Code-graph queries") : ins["C"].index("## What to report")], ""
    ).replace(
        ", and the answer files `answers/shard-NNN-aA-rR.json` the parent names for you", ""
    ).replace(" and your query files `queries/shard-NNN-aA-rR.json`", "")


def test_a_shows_exactly_the_union_of_the_exported_slice_spans(
    built: tuple[Path, dict[str, Any]],
) -> None:
    out, m = built
    slices = _load(out / "private" / "slices-A.json")
    aliases = _load(out / "private" / "aliases.json")["files"]
    shown = _shown(out, "A")
    for ta, ss in slices.items():
        r2a = {v: k for k, v in aliases[ta].items()}
        want: dict[str, set[int]] = {}
        for s in ss:
            for p, a, b in s["spans"]:
                want.setdefault(r2a[p], set()).update(range(a, b + 1))
        got = {p: set(v) for (t, p), v in shown.items() if t == ta}
        assert got == want
        assert m["per_target"][ta]["A"]["union_lines"] == sum(len(v) for v in want.values())


def test_shard_lines_stay_readable(built: tuple[Path, dict[str, Any]]) -> None:
    out, _m = built
    for cfg in P.CONFIGS:
        for name, data in _read_all(out / cfg).items():
            if name.startswith("shard-"):
                assert max(len(x) for x in data.decode().splitlines()) <= 2000


def test_output_and_workdir_must_be_outside_the_repository(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        P._outside_repo(ROOT / "scratch-packets")
    assert P._outside_repo(tmp_path) == tmp_path.resolve()


@pytest.mark.safety
def test_packet_builder_never_reads_ground_truth() -> None:
    """パケットを作る段階では正解に触れない（範囲に正解が入るかは査読の後に採点器だけが数える）。"""

    src = (ROOT / "scripts" / "abc_packets.py").read_text(encoding="utf-8")
    for word in ("load_truth", "ground-truth", "ground_truth", "_TRUTH", "advisory_recall"):
        assert word not in src.replace("（ground-truth*.json を開かない）", ""), word


@pytest.mark.safety
def test_query_and_packet_scripts_do_not_spawn_or_eval() -> None:
    for name in ("abc_query_answer.py", "abc_score.py"):
        src = (ROOT / "scripts" / name).read_text(encoding="utf-8")
        for word in ("subprocess", "os.system", "eval(", "exec(", "__import__", "importlib"):
            assert word not in src, (name, word)
