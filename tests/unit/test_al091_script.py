"""AL-091 の測定スクリプト（scripts/al091_confirm.py）の試験。Docker・AI は使わない。

- 選択のパケットに、コード・正解・ペイロード・実パスが入らないこと（safety）。
- 選択の検証（check）が件数と理由だけを返すこと。
- 採点（score）が正解と照合した件数を出すこと（合成の記録で確かめる）。
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from aegis_adapters.active_tester import _payload

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]


def _script() -> ModuleType:
    name = "al091_confirm"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def S() -> ModuleType:
    return _script()


@pytest.fixture
def out(tmp_path: Path, S: ModuleType) -> Path:
    o = tmp_path / "al091"
    assert S.main(["packets", "--out", str(o)]) == 0
    return o


def test_packets_hold_ids_only(out: Path, S: ModuleType) -> None:
    manifest = json.loads((out / "manifest.json").read_text("utf-8"))
    assert set(manifest["targets"]) == {"T01", "T02"}
    for tid in ("T01", "T02"):
        d = out / "packets" / tid
        assert sorted(p.name for p in d.iterdir()) == ["SELECTOR.md", "packet.json"]
        text = (d / "packet.json").read_text("utf-8")
        pkt = json.loads(text)
        assert set(pkt) == {"format", "target", "hypotheses", "catalog", "entries", "limits"}
        assert {h["path"] for h in pkt["hypotheses"]} <= {"F002.py", "F004.py"}
        for h in pkt["hypotheses"]:
            assert set(h) == {"id", "class", "path", "line"}
        for e in pkt["entries"]:
            assert set(e) == {"id", "method", "path", "param"}
        # 実パス・正解・コード・ペイロードは入れない
        for needle in ("app.py", "realistic.py", "vulnerable", "truth", "def ", "import "):
            assert needle not in text, needle
        for probe in ("reflected-xss", "sql-injection", "ssti", "xxe", "command-injection"):
            assert _payload(probe, "AEGISmarker") not in text
        assert "etc/passwd" not in text and "aegis.invalid" not in text
    msg = S.LAUNCH_MESSAGE.format(target="T01", attempt=1, dir="/x")
    assert "Read and Write" in msg and "selection-a1.json" in msg


def test_packets_are_deterministic_and_built_once(tmp_path: Path, S: ModuleType) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    assert S.main(["packets", "--out", str(a)]) == 0
    assert S.main(["packets", "--out", str(b)]) == 0
    for tid in ("T01", "T02"):
        assert (a / "packets" / tid / "packet.json").read_bytes() == (
            b / "packets" / tid / "packet.json"
        ).read_bytes()
    with pytest.raises(SystemExit):
        S.main(["packets", "--out", str(a)])


def test_out_must_be_outside_repo(S: ModuleType) -> None:
    with pytest.raises(SystemExit):
        S.main(["packets", "--out", str(ROOT / "tmp-al091")])


def test_check_reports_counts_only(
    out: Path, S: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert S.main(["check", "--out", str(out), "--target", "T01", "--attempt", "1"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "missing"
    sel = out / "packets" / "T01" / "selection-a1.json"
    sel.write_text(
        json.dumps(
            {
                "selections": [
                    {"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001"},
                    {"hypothesis": "H003", "probe": "reflected-xss", "entry": "/xss_vuln"},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert S.main(["check", "--out", str(out), "--target", "T01", "--attempt", "1"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep == {
        "target": "T01",
        "attempt": 1,
        "status": "ok",
        "accepted": 1,
        "dropped": {"unknown_entry": 1},
    }
    (out / "packets" / "T01" / "selection-a2.json").write_text("not json", encoding="utf-8")
    assert S.main(["check", "--out", str(out), "--target", "T01", "--attempt", "2"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "not_json"


def test_check_refuses_tampered_packet(out: Path, S: ModuleType) -> None:
    p = out / "packets" / "T02" / "packet.json"
    p.write_text(p.read_text("utf-8").replace("H001", "H999"), encoding="utf-8")
    with pytest.raises(SystemExit):
        S.main(["check", "--out", str(out), "--target", "T02", "--attempt", "1"])


def _record(outcomes: dict[str, tuple[str, str | None, int | None]]) -> dict[str, Any]:
    return {
        "target": "T02",
        "config": "D",
        "outcomes": [
            {
                "hypothesis": h,
                "outcome": o,
                "reason": r,
                "planned_entries": [],
                "entries_truncated": False,
                "hit_entries": [],
                "first_hit_send": f,
            }
            for h, (o, r, f) in sorted(outcomes.items())
        ],
        "sends": [
            {"entry": "E001", "probe": "reflected-xss", "hit": True},
            {"entry": "E006", "probe": "reflected-xss", "hit": True},  # /profile は安全
        ],
        "execution": {
            "sends": 2,
            "reached": 2,
            "unreached": 0,
            "boundary_checks": ["verified", "verified"],
            "stop_reasons": ["iteration_limit"],
            "completed": True,
            "lab_error": None,
        },
        "counts": {"confirmed": 2, "refuted": 1, "unknown": 10, "unknown_by_reason": {}},
        "selection": None,
    }


def test_score_counts_against_truth(S: ModuleType) -> None:
    outcomes: dict[str, tuple[str, str | None, int | None]] = {
        f"H{i:03d}": ("unknown", "link_incomplete", None) for i in range(1, 14)
    }
    outcomes["H001"] = ("confirmed", None, 1)  # 真
    outcomes["H007"] = ("confirmed", None, 1)  # 偽（/profile の行）
    outcomes["H004"] = ("refuted", None, None)  # 真（/go）→ 誤った反証
    s = S.score_record(_record(outcomes))
    assert s["true_hypotheses"] == 3 and s["false_hypotheses"] == 10
    assert s["vs_truth"]["confirmed_true"] == 1
    assert s["vs_truth"]["confirmed_false"] == 1
    assert s["refuted_but_vulnerable"] == ["H004"]
    assert s["confirmed_but_false"] == ["H007"]
    assert s["sends"]["hits_on_entries_not_in_oracle_truth"] == [
        {"entry": "E006", "probe": "reflected-xss"}
    ]
    assert s["first_confirmed_send"] == 1 and s["all_confirmed_true_by_send"] == 1
