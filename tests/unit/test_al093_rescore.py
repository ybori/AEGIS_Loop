"""AL-093 の受入: AL-091 の記録（同じ送信結果）を新しい規則（v2）で採点し直す。送信はやり直さない。

記録は docs/evidence/data/al091-record-T0*-{D,C-a1}.json（AL-091 の隔離ラボでの実測）。
登録（tests/fixtures/al091）・地図（tests/fixtures/vulnlab を codemap で解析）・ソースの構文木
だけから入口ごとの処理する範囲を決め、記録の送信の結果を分類し直す。Docker・ネットワーク・AI は
使わない。

- 偽の confirmed が 0、誤った refuted が 0（T01・T02、構成 C・D のどちらの記録でも）。
- 失った真の confirmed は、件数と理由を出す（隠さない）。
- 記録に無い（旧い規則の上限で送らなかった）組に依る仮説は unknown（``not_in_record``）。
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "docs" / "evidence" / "data"
RECORDS = ("T01-D", "T01-C-a1", "T02-D", "T02-C-a1")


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


def _rec(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((DATA / f"al091-record-{name}.json").read_text("utf-8"))
    return data


@pytest.fixture(scope="module")
def rescored(S: ModuleType) -> dict[str, dict[str, Any]]:
    return {name: S.rescore_record(_rec(name)) for name in RECORDS}


def test_old_rules_had_false_confirmed_and_wrong_refuted(
    rescored: dict[str, dict[str, Any]],
) -> None:
    """失敗する条件の確認: AL-091 の規則（v1）の分類は、偽の confirmed と誤った refuted を含む。"""

    for name in ("T01-D", "T01-C-a1"):
        before = rescored[name]["before"]
        assert before["vs_truth"]["confirmed_false"] == 8
        assert before["refuted_but_vulnerable"] == ["H002", "H015", "H020"]
    for name in ("T02-D", "T02-C-a1"):
        before = rescored[name]["before"]
        assert before["confirmed_but_false"] == ["H007", "H009", "H012"]
        assert before["vs_truth"]["refuted_true"] == 0


@pytest.mark.parametrize("name", RECORDS)
def test_new_rules_have_no_false_confirmed_and_no_wrong_refuted(
    rescored: dict[str, dict[str, Any]], name: str
) -> None:
    after = rescored[name]["after"]
    assert after["vs_truth"]["confirmed_false"] == 0
    assert after["confirmed_but_false"] == []
    assert after["vs_truth"]["refuted_true"] == 0
    assert after["refuted_but_vulnerable"] == []
    assert rescored[name]["rules"] == "aegis-confirm-rules-v2"


def test_t02_keeps_every_true_confirmed(rescored: dict[str, dict[str, Any]]) -> None:
    for name in ("T02-D", "T02-C-a1"):
        r = rescored[name]
        assert r["lost_true_confirmed"] == []
        after = r["after"]
        assert after["confirmed_true"] == ["H001", "H004", "H006"]
        assert after["counts"] == {
            "confirmed": 3,
            "refuted": 3,
            "unknown": 7,
            "unknown_by_reason": {"link_incomplete": 1, "not_in_catalog": 1, "not_in_record": 5},
        }
        assert after["refuted"] == ["H003", "H005", "H007"]  # どれも偽の仮説
        # 新しい規則で結び付く入口（/order・/invoice・/next 等）は、AL-091 では v1 の上限で
        # 送っていない: 記録から決められないので unknown（送り直さない）
        assert r["not_in_record"] == ["H008", "H009", "H010", "H011", "H012"]
        ranges = r["entry_ranges"]
        assert all(v["reason"] is None for v in ranges.values())
        # 範囲は分岐の本体の文の行（注釈だけの行は文ではない）
        assert (ranges["E001"]["start"], ranges["E001"]["end"]) == (50, 51)
        assert (ranges["E010"]["start"], ranges["E010"]["end"]) == (118, 122)
        assert ranges["E010"] == {**ranges["E011"], "entry": ranges["E010"]["entry"]}


def test_t01_loses_true_confirmed_and_says_why(rescored: dict[str, dict[str, Any]]) -> None:
    """T01 の振り分け関数は経路の変数を書き換える（修正後の双子の付け替え）。

    そのため、どの入口の範囲も決められない。
    """

    for name in ("T01-D", "T01-C-a1"):
        r = rescored[name]
        after = r["after"]
        assert after["counts"] == {
            "confirmed": 0,
            "refuted": 0,
            "unknown": 24,
            "unknown_by_reason": {"link_incomplete": 21, "not_in_catalog": 3},
        }
        lost = r["lost_true_confirmed"]
        assert [x["hypothesis"] for x in lost] == ["H003", "H006", "H008", "H010", "H013"]
        for x in lost:
            assert (x["outcome"], x["reason"]) == ("unknown", "link_incomplete")
            assert x["entry_range_reasons"] == {"dispatch_rebound": 16}
        assert {v["reason"] for v in r["entry_ranges"].values()} == {"dispatch_rebound"}


def test_t01_reference_without_the_rebinding_is_not_a_result(
    rescored: dict[str, dict[str, Any]],
) -> None:
    """参考（測定でも判定でもない）: 書き換えの 2 行が無いとした場合、同じ記録から何が言えたか。"""

    for name in ("T01-D", "T01-C-a1"):
        ref = rescored[name]["reference_without_rebinding"]
        assert ref["note"].startswith("reference only")
        assert ref["vs_truth"]["confirmed_false"] == 0
        assert ref["vs_truth"]["refuted_true"] == 0
        assert ref["confirmed_true"] == ["H003", "H006", "H008", "H010", "H013"]
    assert "reference_without_rebinding" not in rescored["T02-D"]


def test_each_rule_on_its_own(rescored: dict[str, dict[str, Any]]) -> None:
    """切り分け: 規則 2 だけ（結び付けは v1）でも誤った refuted は消える。

    偽の confirmed は残る（規則 1 が要る）。
    """

    for name in ("T01-D", "T01-C-a1"):
        ab = rescored[name]["ablation_rule2_only"]
        assert ab["refuted_but_vulnerable"] == []
        assert ab["vs_truth"]["refuted_true"] == 0
        assert ab["vs_truth"]["confirmed_false"] == 8  # 規則 1 が要る
        assert ab["counts"]["unknown_by_reason"]["entries_truncated"] == 6
    for name in ("T02-D", "T02-C-a1"):
        assert rescored[name]["ablation_rule2_only"]["vs_truth"]["confirmed_false"] == 3


def test_c_and_d_records_rescore_to_the_same_classification(
    rescored: dict[str, dict[str, Any]],
) -> None:
    for tid in ("T01", "T02"):
        d = {o["hypothesis"]: (o["outcome"], o["reason"]) for o in rescored[f"{tid}-D"]["outcomes"]}
        c = {
            o["hypothesis"]: (o["outcome"], o["reason"])
            for o in rescored[f"{tid}-C-a1"]["outcomes"]
        }
        assert c == d


def test_rescore_refuses_records_of_other_registrations(S: ModuleType) -> None:
    rec = _rec("T02-D")
    with pytest.raises(SystemExit):
        S.rescore_record({**rec, "entries_sha256": "0" * 64})
    with pytest.raises(SystemExit):
        S.rescore_record({**rec, "hypotheses_sha256": "0" * 64})
    with pytest.raises(SystemExit):
        S.rescore_record({**rec, "format": "other"})


def test_rescore_command_writes_the_document(S: ModuleType, tmp_path: Path) -> None:
    out = tmp_path / "rescore.json"
    assert S.main(["rescore", "--records", str(DATA), "--write", str(out)]) == 0
    doc = json.loads(out.read_text("utf-8"))
    assert doc["format"] == "aegis-al093-rescore-v1"
    assert [r["record"] for r in doc["records"]] == [
        "al091-record-T01-C-a1.json",
        "al091-record-T01-D.json",
        "al091-record-T02-C-a1.json",
        "al091-record-T02-D.json",
    ]
    # 送信はやり直していない: 記録の送信の数と結果をそのまま使う
    for r in doc["records"]:
        rec = json.loads((DATA / r["record"]).read_text("utf-8"))
        assert r["sends_used"] == len(rec["sends"])
