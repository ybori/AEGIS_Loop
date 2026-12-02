"""勧告レコード由来の深刻度（scripts/advisory_severity.py、AL-064）。固定の合成データのみ。"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "advisory_severity", ROOT / "scripts" / "advisory_severity.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = _load()


@pytest.mark.parametrize(
    ("vector", "version", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "3.1", 8.8),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "3.1", 6.5),
        ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "3.1", 7.8),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "3.1", 1.6),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", "3.1", 9.9),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", "3.1", 0.0),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.0", 9.8),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "3.0", 6.1),
    ],
)
def test_cvss3_reference_vectors(vector: str, version: str, score: float) -> None:
    assert A.cvss3_base_score(vector) == (version, score)


@pytest.mark.parametrize(
    ("score", "label"),
    [
        (None, None),
        (0.0, "None"),
        (0.1, "Low"),
        (3.9, "Low"),
        (4.0, "Medium"),
        (6.9, "Medium"),
        (7.0, "High"),
        (8.9, "High"),
        (9.0, "Critical"),
        (10.0, "Critical"),
    ],
)
def test_band_boundaries(score: float | None, label: str | None) -> None:
    assert A.band(score) == label


def test_cve3_wrapper_is_the_same_code() -> None:
    spec = importlib.util.spec_from_file_location(
        "cve3_severity_compat", ROOT / "scripts" / "cve3_severity.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert A.SETS["cve3"][0] == mod.TARGETS
    rec = {
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    }
    assert mod.severity_of(rec) == A.severity_of(rec)


@pytest.mark.parametrize(
    "layout",
    [
        lambda d: json.dumps(d, ensure_ascii=False, indent=1) + "\n",
        lambda d: json.dumps(d, ensure_ascii=False, indent=1),
        lambda d: A._dumps_one_line_per_target(d) + "\n",
    ],
)
def test_render_like_keeps_the_layout(layout: object) -> None:
    assert callable(layout)
    old = {"selected_at": "x", "targets": [{"name": "a", "advisory": "GHSA-1"}]}
    new = {"selected_at": "x", "targets": [{"name": "a", "advisory": "GHSA-1", "severity": None}]}
    assert A.render_like(layout(old), new) == layout(new)


def test_render_like_refuses_unknown_layout() -> None:
    with pytest.raises(ValueError):
        A.render_like('{"targets": []}', {"targets": []})


def _record(adv: str, severity: list[dict[str, str]], label: str | None) -> bytes:
    rec: dict[str, object] = {"id": adv, "severity": severity}
    if label is not None:
        rec["database_specific"] = {"severity": label}
    return json.dumps(rec).encode()


def _setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, str]:
    targets = tmp_path / "t.json"
    original = {
        "selected_at": "2026-01-01",
        "targets": [
            {"name": "a", "advisory": "GHSA-a", "include": ["x/"]},
            {"name": "b", "advisory": "GHSA-b", "include": ["y/"]},
            {"name": "c", "advisory": "GHSA-c", "include": ["z/"]},
        ],
    }
    targets.write_text(A._dumps_one_line_per_target(original) + "\n", encoding="utf-8")
    dump = tmp_path / "all.zip"
    with zipfile.ZipFile(dump, "w") as z:
        z.writestr(
            "GHSA-a.json",
            _record(
                "GHSA-a",
                [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                    {
                        "type": "CVSS_V4",
                        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",
                    },
                ],
                "CRITICAL",
            ),
        )
        z.writestr(
            "GHSA-b.json",
            _record(
                "GHSA-b",
                [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N"}],
                "LOW",
            ),
        )
        z.writestr("GHSA-c.json", _record("GHSA-c", [], None))
    monkeypatch.setitem(A.SETS, "cve", (targets, "severity_dump"))
    return targets, dump, hashlib.sha256(dump.read_bytes()).hexdigest()


def test_main_records_only_severity_and_dump(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    targets, dump, digest = _setup(tmp_path, monkeypatch)
    before = json.loads(targets.read_text(encoding="utf-8"))
    # 一括データの出所が未記録なら、--downloaded なしでは書かない（推測しない）
    with pytest.raises(SystemExit):
        A.main(["--set", "cve", "--dump", str(dump)])
    assert A.main(["--set", "cve", "--dump", str(dump), "--downloaded", "2026-12-01T00:00Z"]) == 0
    after = json.loads(targets.read_text(encoding="utf-8"))
    assert A.without_severity(after) == before
    assert list(after)[:3] == ["selected_at", "severity_dump", "targets"]
    assert after["severity_dump"]["sha256"] == digest
    sev = {t["name"]: t["severity"] for t in after["targets"]}
    assert sev["a"]["cvss_v3_base_score"] == 9.8 and sev["a"]["cvss_v3_band"] == "Critical"
    assert sev["a"]["cvss"][1]["base_score"] is None  # v4 は計算しない
    assert sev["b"]["cvss_v3_base_score"] is None and sev["b"]["ghsa_severity"] == "LOW"
    assert sev["c"]["cvss"] == [] and sev["c"]["ghsa_severity"] is None
    # 書式（1 対象 1 行）は保たれる
    assert targets.read_text(encoding="utf-8") == A._dumps_one_line_per_target(after) + "\n"
    assert A.main(["--set", "cve", "--dump", str(dump), "--check"]) == 0


def test_check_detects_tampering_and_wrong_dump(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    targets, dump, _ = _setup(tmp_path, monkeypatch)
    A.main(["--set", "cve", "--dump", str(dump), "--downloaded", "2026-12-01T00:00Z"])
    data = json.loads(targets.read_text(encoding="utf-8"))
    data["targets"][1]["severity"]["cvss_v3_base_score"] = 5.0  # 推定値の混入
    targets.write_text(A._dumps_one_line_per_target(data) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="mismatch"):
        A.main(["--set", "cve", "--dump", str(dump), "--check"])
    other = tmp_path / "other.zip"
    with zipfile.ZipFile(other, "w") as z:
        z.writestr("x.json", "{}")
    with pytest.raises(SystemExit, match="sha256"):
        A.main(["--set", "cve", "--dump", str(other), "--check"])


def test_missing_advisory_is_not_guessed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup(tmp_path, monkeypatch)
    dump = tmp_path / "partial.zip"
    with zipfile.ZipFile(dump, "w") as z:
        z.writestr("GHSA-a.json", _record("GHSA-a", [], None))
    with pytest.raises(SystemExit, match="not in the dump"):
        A.main(["--set", "cve", "--dump", str(dump), "--downloaded", "2026-12-01T00:00Z"])


@pytest.mark.parametrize("name", ["cve", "cve2", "cve3"])
def test_recorded_severity_is_consistent(name: str) -> None:
    path, dump_key = A.SETS[name]
    data = json.loads(path.read_text(encoding="utf-8"))
    # 3 セットとも同じ一括データ（AL-061 で取得したもの）から付けた
    assert data[dump_key]["sha256"] == (
        "3f0c3db00bad17b958cf92bf2ca2554a677605454d6201d990cd8b900055af1f"
    )
    for t in data["targets"]:
        sev = t["severity"]
        v3 = [e for e in sev["cvss"] if e["type"] == "CVSS_V3"]
        if v3:
            assert A.cvss3_base_score(v3[-1]["vector"])[1] == sev["cvss_v3_base_score"]
            assert A.band(sev["cvss_v3_base_score"]) == sev["cvss_v3_band"]
        else:
            assert sev["cvss_v3_base_score"] is None and sev["cvss_v3_band"] is None
        for e in sev["cvss"]:
            if e["type"] == "CVSS_V4":
                assert e["base_score"] is None


def test_recorded_severity_cve4() -> None:
    """cve4 は AL-089 で取得した別の一括データ（選定に使ったもの）から付けた。"""

    path, dump_key = A.SETS["cve4"]
    assert dump_key == "osv_dump"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data[dump_key]["sha256"] == (
        "688ab5ad6f2237be993128d2fb984c692b45caf6b4edb1ba84323cb3d7638649"
    )
    assert "severity_dump" not in data
    for t in data["targets"]:
        sev = t["severity"]
        v3 = [e for e in sev["cvss"] if e["type"] == "CVSS_V3"]
        if v3:
            assert A.cvss3_base_score(v3[-1]["vector"])[1] == sev["cvss_v3_base_score"]
            assert A.band(sev["cvss_v3_base_score"]) == sev["cvss_v3_band"]
        else:
            assert sev["cvss_v3_base_score"] is None and sev["cvss_v3_band"] is None
        for e in sev["cvss"]:
            if e["type"] == "CVSS_V4":
                assert e["base_score"] is None
    # 書式は cve3 と同じ（字下げ 1、末尾改行）なので、そのまま書き戻せる
    original = path.read_text(encoding="utf-8")
    assert A.render_like(original, json.loads(original)) == original


def test_recorded_severity_cve5() -> None:
    """cve5 は AL-096 で取得し直した一括データ（cve4 と同じ sha256）から付けた。"""

    path, dump_key = A.SETS["cve5"]
    assert dump_key == "osv_dump"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data[dump_key]["sha256"] == (
        "688ab5ad6f2237be993128d2fb984c692b45caf6b4edb1ba84323cb3d7638649"
    )
    assert "severity_dump" not in data
    for t in data["targets"]:
        sev = t["severity"]
        v3 = [e for e in sev["cvss"] if e["type"] == "CVSS_V3"]
        if v3:
            assert A.cvss3_base_score(v3[-1]["vector"])[1] == sev["cvss_v3_base_score"]
            assert A.band(sev["cvss_v3_base_score"]) == sev["cvss_v3_band"]
        else:
            assert sev["cvss_v3_base_score"] is None and sev["cvss_v3_band"] is None
        for e in sev["cvss"]:
            if e["type"] == "CVSS_V4":
                assert e["base_score"] is None
    original = path.read_text(encoding="utf-8")
    assert A.render_like(original, json.loads(original)) == original
