"""AL-097: 構成 A・B・B2・D のパケット（scripts/abc_packets.py --experiment al097）。

固定の合成フィクスチャ（tests/fixtures/codegraph-app・tests/fixtures/vulnlab）だけを使う。地図はホストで
``ast`` により構文解析するだけ（import・実行しない）。正解データ・ベンチマークの対象は使わない。
事前登録: docs/evidence/AL-097-prereg.md。
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from tests.abc_support import (
    CODEGRAPH,
    LAB,
    SHOP,
    VULNLAB,
    build_fixture_packets,
    copy_fixture,
    load_script,
    target_input,
)

P = load_script("abc_packets")
bo = load_script("benchmark_oss")

# AL-097 の変更の前（2ca1d91 の scripts/abc_packets.py）に同じフィクスチャから作った AL-090 の
# マニフェスト（builder_sha256 を除く。分担・指示書・private の sha256 をすべて含む）の sha256。
AL090_MANIFEST_DIGEST = {
    "default": "717039849d74372deebbb32f532dae4b642d4e3e9be81f1a83c47504409605c1",
    "small": "bcb4948c24938d461f78c4b39e14e63c31fc226e02b5b0c9f14d7cacb951ca28",
}
SMALL = {"max_chars": 15_000, "max_lines": 200}


def _read_all(d: Path) -> dict[str, bytes]:
    return {
        p.relative_to(d).as_posix(): p.read_bytes() for p in sorted(d.rglob("*")) if p.is_file()
    }


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _strip_graph(text: str) -> str:
    """D の分担から GRAPH ブロック（GRAPH_OPEN の行から GRAPH_CLOSE の行まで）を除く。"""

    out: list[str] = []
    inside = False
    for line in text.split("\n"):
        if line == P.GRAPH_OPEN:
            assert not inside
            inside = True
            continue
        if inside:
            if line == P.GRAPH_CLOSE:
                inside = False
            continue
        out.append(line)
    assert not inside
    return "\n".join(out)


def _graph_blocks(text: str) -> list[list[str]]:
    blocks: list[list[str]] = []
    cur: list[str] | None = None
    for line in text.split("\n"):
        if line == P.GRAPH_OPEN:
            cur = [line]
        elif cur is not None:
            cur.append(line)
            if line == P.GRAPH_CLOSE:
                blocks.append(cur)
                cur = None
    return blocks


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, Any]]:
    out = tmp_path_factory.mktemp("al097") / "packets"
    return out, build_fixture_packets(out, experiment="al097")


@pytest.mark.parametrize("which", ["default", "small"])
def test_al090_packets_are_byte_identical_to_before_al097(tmp_path: Path, which: str) -> None:
    kw: dict[str, Any] = SMALL if which == "small" else {}
    m = build_fixture_packets(tmp_path / "p", **kw)
    m.pop("builder_sha256")
    digest = hashlib.sha256(json.dumps(m, sort_keys=True).encode()).hexdigest()
    assert digest == AL090_MANIFEST_DIGEST[which]
    assert sorted(p.name for p in (tmp_path / "p").iterdir()) == [
        "A",
        "B",
        "C",
        "manifest.json",
        "private",
    ]


def test_al097_build_is_deterministic(tmp_path: Path, built: tuple[Path, dict[str, Any]]) -> None:
    out, manifest = built
    again = tmp_path / "again"
    assert build_fixture_packets(again, experiment="al097") == manifest
    assert _read_all(again) == _read_all(out)


def test_al097_layout_and_manifest(built: tuple[Path, dict[str, Any]]) -> None:
    out, m = built
    assert m["format"] == "aegis-al097-manifest-v1"
    assert m["prereg_version"] == "al097-prereg-v1"
    assert m["reviewer_prompt_version"] == "aegis-al097-reviewer-v1"
    assert m["experiment"] == "al097"
    assert m["config_order"] == ["A", "B", "B2", "D"]
    assert sorted(p.name for p in out.iterdir()) == [
        "A",
        "B",
        "B2",
        "D",
        "manifest.json",
        "private",
    ]
    assert not (out / "private" / "querylog").exists()
    assert "query_max_rounds" not in m["parameters"] and "resume_message_c_sha256" not in m
    assert (
        m["parameters"]["shard_max_chars"] == 60_000 and m["parameters"]["shard_max_lines"] == 1_800
    )
    assert m["parameters"]["D"]["block_max_chars"] == P.D_BLOCK_MAX_CHARS
    assert m["launch_message_sha256"] == hashlib.sha256(P.LAUNCH_MESSAGE.encode()).hexdigest()
    for cfg in m["config_order"]:
        c = m["configs"][cfg]
        assert c["shards"] == len(c["shard_files"]) >= 1
        for e in c["shard_files"]:
            text = (out / cfg / e["file"]).read_text(encoding="utf-8")
            assert hashlib.sha256(text.encode()).hexdigest() == e["sha256"]
            assert len(text) == e["chars"] <= P.SHARD_MAX_CHARS
            assert e["lines"] <= P.SHARD_MAX_LINES
            assert max(len(x) for x in text.splitlines()) <= 2000
    assert _load(out / "manifest.json") == m


def test_b2_is_a_byte_copy_of_b(built: tuple[Path, dict[str, Any]]) -> None:
    out, m = built
    assert _read_all(out / "B2") == _read_all(out / "B")
    b2 = dict(m["configs"]["B2"])
    assert b2.pop("copy_of") == "B"
    assert b2 == m["configs"]["B"]
    ranges = _load(out / "private" / "ranges.json")
    assert ranges["B2"] == ranges["B"]


@pytest.mark.parametrize("limits", [{}, SMALL])
def test_d_equals_b_plus_graph_blocks_only(tmp_path: Path, limits: dict[str, int]) -> None:
    out = tmp_path / "p"
    m = build_fixture_packets(out, experiment="al097", **limits)
    b = m["configs"]["B"]["shard_files"]
    d = m["configs"]["D"]["shard_files"]
    assert [e["file"] for e in b] == [e["file"] for e in d]
    assert [e["target"] for e in b] == [e["target"] for e in d]
    units = 0
    for eb, ed in zip(b, d, strict=True):
        tb = (out / "B" / eb["file"]).read_text(encoding="utf-8")
        td = (out / "D" / ed["file"]).read_text(encoding="utf-8")
        assert P.GRAPH_OPEN not in tb and P.GRAPH_CLOSE not in tb
        assert _strip_graph(td) == tb  # D から GRAPH を除くと B とバイト単位で同じ
        assert eb["code_lines"] == ed["code_lines"] and eb["units"] == ed["units"]
        # 各単位（の各部分）に GRAPH がちょうど 1 つ、CONTEXT の直後・本文の前にある
        heads = re.findall(r"(?m)^======== UNIT ", td)
        blocks = _graph_blocks(td)
        assert len(heads) == len(blocks)
        units += len(heads)
        for chunk in td.split("\n======== UNIT ")[1:]:
            lines = chunk.split("\n")
            assert lines[1] == "CONTEXT"
            gi = lines.index(P.GRAPH_OPEN)
            assert all(not re.match(r"[0-9]+: |--- FILE ", x) for x in lines[1:gi])
            ge = lines.index(P.GRAPH_CLOSE)
            assert lines[ge + 1].startswith("--- FILE ")
    ranges = _load(out / "private" / "ranges.json")
    assert ranges["D"] == ranges["B"]
    parts = sum(v["BD"]["unit_parts"] for v in m["per_target"].values())
    assert units == parts
    if limits:
        assert m["configs"]["B"]["shards"] > 2 and parts > sum(
            v["BD"]["units"] for v in m["per_target"].values()
        )


@pytest.mark.parametrize("limits", [{}, SMALL])
def test_b_and_d_read_every_in_scope_line_and_function_exactly_once(
    tmp_path: Path, limits: dict[str, int]
) -> None:
    out = tmp_path / "p"
    m = build_fixture_packets(out, experiment="al097", **limits)
    aliases = _load(out / "private" / "aliases.json")
    ranges = _load(out / "private" / "ranges.json")
    for cfg in ("B", "D"):
        shown: dict[tuple[str, str], list[int]] = {}
        for e in ranges[cfg].values():
            for p, rs in e["files"].items():
                for a, b in rs:
                    shown.setdefault((e["target"], p), []).extend(range(a, b + 1))
        for ta, real in aliases["targets"].items():
            snap = CODEGRAPH if real == SHOP else VULNLAB
            rec = m["per_target"][ta]["BD"]
            assert rec["functions_covered_exactly_once"] == rec["functions_in_scope"] > 0
            assert rec["lines_covered_exactly_once"] == rec["lines_in_scope"]
            r2a = {v: k for k, v in aliases["files"][ta].items()}
            for p in sorted(snap.rglob("*.py")):
                rel = p.relative_to(snap).as_posix()
                n = len(p.read_text(encoding="utf-8").splitlines())
                assert sorted(shown.get((ta, r2a[rel]), [])) == list(range(1, n + 1)), rel


def test_prompts_differ_only_in_config_sections(
    tmp_path: Path, built: tuple[Path, dict[str, Any]]
) -> None:
    out, _m = built
    old = tmp_path / "al090"
    build_fixture_packets(old)
    systems = {(out / c / "SYSTEM.txt").read_text(encoding="utf-8") for c in ("A", "B", "B2", "D")}
    assert len(systems) == 1
    old_system = (old / "A" / "SYSTEM.txt").read_text(encoding="utf-8")
    assert systems.pop() == old_system.replace("aegis-al090-reviewer-v1", "aegis-al097-reviewer-v1")
    ins = {c: (out / c / "INSTRUCTIONS.md").read_text(encoding="utf-8") for c in ("A", "B", "D")}
    for c in ("A", "B"):  # A・B は AL-090 の指示書と版の表記だけが違う
        want = (old / c / "INSTRUCTIONS.md").read_text(encoding="utf-8")
        assert ins[c] == want.replace("aegis-al090-reviewer-v1", "aegis-al097-reviewer-v1")
    graph = ins["D"][ins["D"].index("## The GRAPH block") : ins["D"].index("## What to report")]
    assert ins["D"].replace(graph, "") == ins["B"].replace("config B", "config D")
    for c, text in ins.items():  # 問い合わせの手順は無く、触れもしない
        assert "quer" not in text.lower(), c
    assert "GRAPH" not in ins["A"] + ins["B"]


def test_graph_block_shows_the_cross_file_flow(built: tuple[Path, dict[str, Any]]) -> None:
    out, m = built
    text = "".join(
        (out / "D" / e["file"]).read_text(encoding="utf-8")
        for e in m["configs"]["D"]["shard_files"]
    )
    found = False
    for chunk in text.split("\n======== UNIT ")[1:]:
        head = chunk.split("\n", 1)[0]
        unit_file = re.search(r"\| (F[0-9]{3}\.py):", head)
        assert unit_file is not None
        for line in _graph_blocks(chunk)[0] if "| function |" in head else []:
            if line.startswith("  - ") and '"steps"' in line:
                path = json.loads(line[4:])
                if path["sink"]["path"] != unit_file.group(1):
                    found = True
                    assert path["sink"]["kind"] in ("command", "sql", "code-eval", "file")
    assert found
    # 関数でない単位は「当てはまらない」とだけ書く
    for chunk in text.split("\n======== UNIT ")[1:]:
        if "| module |" in chunk.split("\n", 1)[0]:
            block = _graph_blocks(chunk)[0]
            assert block[1] == "note: not a function unit; no precomputed graph results"
            assert len(block) == 3


def test_graph_block_respects_the_cap_and_records_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(P, "D_BLOCK_MAX_CHARS", 500)
    out = tmp_path / "p"
    m = build_fixture_packets(out, experiment="al097")
    capped = sum(v["D"]["graph_blocks_capped"] for v in m["per_target"].values())
    assert capped > 0
    assert m["parameters"]["D"]["block_max_chars"] == 500
    seen_omitted = False
    for e in m["configs"]["D"]["shard_files"]:
        td = (out / "D" / e["file"]).read_text(encoding="utf-8")
        tb = (out / "B" / e["file"]).read_text(encoding="utf-8")
        assert _strip_graph(td) == tb
        for block in _graph_blocks(td):
            assert sum(len(x) + 1 for x in block) <= 500
            if re.fullmatch(r"omitted: [0-9]+ lines \(block cap\)", block[-2]):
                seen_omitted = True
    assert seen_omitted


def test_unparsed_files_get_a_note_block_and_out_of_scope_files_are_left_out(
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
    m = P.build([ti], out, set_name="fixture", targets_file_sha256="0" * 64, experiment="al097")
    assert m["per_target"]["T01"]["BD"]["py_files_unparsed"] == 1
    text = "".join((out / "D" / e["file"]).read_text() for e in m["configs"]["D"]["shard_files"])
    chunk = next(c for c in text.split("\n======== UNIT ")[1:] if "| file-unparsed |" in c)
    assert _graph_blocks(chunk)[0][1].startswith("note: the code map could not parse this file")
    assert "test_x" not in text


def test_secrets_are_redacted_in_d(tmp_path: Path) -> None:
    snap = copy_fixture(CODEGRAPH, tmp_path / "snap")
    fake = "AKIA" + "Z7QXJ3V9W2LMN4PR"  # 合成の値（実在の鍵ではない）
    (snap / "shop" / "settings.py").write_text(
        f'AWS_ACCESS_KEY_ID = "{fake}"\n\n\ndef auth_token():\n    return "{fake}"\n',
        encoding="utf-8",
    )
    out = tmp_path / "p"
    P.build(
        [target_input(SHOP, snap)],
        out,
        set_name="fixture",
        targets_file_sha256="0" * 64,
        experiment="al097",
    )
    for cfg in ("A", "B", "B2", "D"):
        assert fake not in "".join(v.decode() for v in _read_all(out / cfg).values())


def test_packets_use_aliases_only(built: tuple[Path, dict[str, Any]]) -> None:
    out, _m = built
    aliases = _load(out / "private" / "aliases.json")
    real_paths = [p for files in aliases["files"].values() for p in files.values()]
    for cfg in ("A", "B", "B2", "D"):
        for name, data in _read_all(out / cfg).items():
            text = data.decode("utf-8")
            assert SHOP not in text and LAB not in text, name
            for line in text.splitlines():
                if re.match(r"[0-9]+: ", line):
                    continue
                for rp in real_paths:
                    if "/" in rp:
                        assert rp not in line, (name, rp)
                for al in re.findall(r'"path":"([^"]+)"', line):
                    assert re.fullmatch(r"F[0-9]{3}\.py", al), line


def test_pack_paired_uses_the_same_boundaries() -> None:
    def item(n: int) -> Any:
        return P.Item(["x" * n], [])

    small = [item(10), item(10), item(10)]
    big = [item(10), item(10), item(700)]
    # 小さい列だけなら 1 つの分担に入るが、大きい列の境目に合わせて両方を分ける
    assert [len(s.items) for s in P.pack("T01", small, "B", 1_000, 100)] == [3]
    a, b = P.pack_paired("T01", [small, big], 1_000, 100)
    assert [len(s.items) for s in a] == [len(s.items) for s in b] == [2, 1]
    assert [s.items for s in a] == [small[:2], small[2:]]
    assert P.pack_paired("T01", [small, small], 1_000, 100)[0][0].items == small
    with pytest.raises(ValueError):
        P.pack_paired("T01", [small, big[:2]], 1_000, 100)


@pytest.mark.parametrize(
    ("set_name", "experiment"), [("cve5", None), ("cve5", "al090"), ("cve4", "al097")]
)
def test_frozen_sets_are_bound_to_their_preregistered_experiment(
    tmp_path: Path, set_name: str, experiment: str | None
) -> None:
    args = ["--set", set_name, "--workdir", str(tmp_path / "w"), "--out", str(tmp_path / "o")]
    if experiment is not None:
        args += ["--experiment", experiment]
    with pytest.raises(SystemExit, match="pre-registered"):
        P.main(args)
    assert not (tmp_path / "w").exists() and not (tmp_path / "o").exists()


def test_cve5_is_wired_into_the_benchmark_sets() -> None:
    targets, truth = bo._select("cve5")
    assert truth == bo.CVE5_TRUTH and len(targets) == 18
    assert "cve5" in bo.ADVISORY_SETS
    assert P.PREREGISTERED_EXPERIMENT["cve5"] == "al097"
    S = load_script("abc_score")
    assert "cve5" in S.FROZEN_SETS


@pytest.mark.parametrize("experiment", ["al090", "al097"])
def test_module_units_with_many_gaps_stay_within_the_shard_limits(
    tmp_path: Path, experiment: str
) -> None:
    """切れ目（「     ...」の行）の多い module 単位でも、1 部分が分担の上限を超えない。"""

    snap = copy_fixture(CODEGRAPH, tmp_path / "snap")
    body = "".join(f"X_{i} = {i}\n\n\ndef f_{i}():\n    return X_{i}\n\n\n" for i in range(150))
    (snap / "shop" / "many.py").write_text(body, encoding="utf-8")
    out = tmp_path / "p"
    m = P.build(
        [target_input(SHOP, snap)],
        out,
        set_name="fixture",
        targets_file_sha256="0" * 64,
        max_chars=15_000,
        max_lines=200,
        experiment=experiment,
    )
    for cfg in ("B", "D") if experiment == "al097" else ("B", "C"):
        for e in m["configs"][cfg]["shard_files"]:
            assert e["lines"] <= 200 and e["chars"] <= 15_000
    rec = m["per_target"]["T01"]["BD" if experiment == "al097" else "BC"]
    assert rec["lines_covered_exactly_once"] == rec["lines_in_scope"]
    text = "".join((out / "B" / e["file"]).read_text() for e in m["configs"]["B"]["shard_files"])
    assert re.search(r"\| module \| F[0-9]{3}\.py:[^|]+\| part 2 of ", text)
