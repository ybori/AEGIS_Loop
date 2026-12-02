"""AL-090 構成 C: 問い合わせの分配器の包み（scripts/abc_query_answer.py）。

固定の合成フィクスチャから作ったパケットで、要求の検証・往復と問い合わせ数の上限・記録の改ざんの検出・
固定の場所以外を読まないことを確かめる。AI は使わない。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from tests.abc_support import build_fixture_packets, load_script

Q = load_script("abc_query_answer")


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    out = tmp_path / "packets"
    build_fixture_packets(out)
    return out


def _c_shard(root: Path, target: str = "T01") -> str:
    ranges = json.loads((root / "private" / "ranges.json").read_text(encoding="utf-8"))["C"]
    return str(sorted(s for s, e in ranges.items() if e["target"] == target)[0])


def _write(root: Path, shard: str, rnd: int, body: object, attempt: int = 1) -> Path:
    p: Path = Q.request_path(root, shard, attempt, rnd)
    p.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return p


def _q(fn: str, **args: Any) -> dict[str, Any]:
    return {"fn": fn, "args": args}


def test_answers_a_valid_request_and_logs_it(root: Path) -> None:
    shard = _c_shard(root)
    _write(root, shard, 1, {"queries": [_q("summary_of", fid=0), _q("callers_of", fid=0, depth=1)]})
    ans = Q.answer(root, shard, 1)
    assert ans["ok"] is True and ans["round"] == 1
    assert [a["ok"] for a in ans["answers"]] == [True, True]
    assert ans["queries_left"] == 18
    on_disk = json.loads(Q.answer_path(root, shard, 1, 1).read_text(encoding="utf-8"))
    assert on_disk == ans
    log = json.loads(Q.log_path(root, shard, 1).read_text(encoding="utf-8"))
    assert log["rounds_used"] == 1 and log["queries_used"] == 2
    assert len(log["log"]) == 1 and len(log["log"][0]["request_sha256"]) == 64
    # 答えには仮名のパスだけ（実パスを含まない）
    text = json.dumps(ans)
    assert "shop/" not in text and "helpers.py" not in text


def test_round_and_query_limits(root: Path) -> None:
    shard = _c_shard(root)
    _write(root, shard, 1, {"queries": [_q("summary_of", fid=0)] * 15})
    assert Q.answer(root, shard, 1)["queries_left"] == 5
    _write(root, shard, 2, {"queries": [_q("summary_of", fid=1)] * 10})
    ans = Q.answer(root, shard, 2)
    reasons = [a.get("reason") for a in ans["answers"]]
    assert reasons[:5] == [None] * 5 and reasons[5:] == ["query_limit"] * 5
    _write(root, shard, 3, {"queries": [_q("summary_of", fid=0)]})
    third = Q.answer(root, shard, 3)
    assert third == {"ok": False, "reason": "round_limit"}
    log = json.loads(Q.log_path(root, shard, 1).read_text(encoding="utf-8"))
    assert log["rounds_used"] == 2 and log["queries_used"] == 20


def test_more_than_twenty_queries_in_one_request_is_rejected(root: Path) -> None:
    shard = _c_shard(root)
    _write(root, shard, 1, {"queries": [_q("summary_of", fid=0)] * 21})
    assert Q.answer(root, shard, 1) == {"ok": False, "reason": "query_limit"}


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        '{"queries": [], "extra": 1}',
        '{"queries": [{"fn": "summary_of"}]}',
        '{"queries": [{"fn": "summary_of", "args": {"fid": 0}}], "queries": []}',
        '{"queries": [{"fn": "summary_of", "args": {"fid": NaN}}]}',
    ],
)
def test_malformed_requests_get_only_a_reason(root: Path, body: str) -> None:
    shard = _c_shard(root)
    _write(root, shard, 1, body)
    ans = Q.answer(root, shard, 1)
    assert ans == {"ok": False, "reason": "bad_request"}


def test_invalid_queries_are_answered_with_reasons(root: Path) -> None:
    shard = _c_shard(root)
    _write(
        root,
        shard,
        1,
        {
            "queries": [
                _q("run_shell", cmd="id"),
                _q("callers_of", fid=0, depth=9),
                _q("summary_of", fid=10_000),
                _q("function_at", path="shop/helpers.py", line=1),
                _q("summary_of", fid="0"),
            ]
        },
    )
    ans = Q.answer(root, shard, 1)
    assert [a["reason"] for a in ans["answers"]] == [
        "unknown_function",
        "out_of_range",
        "unknown_id",
        "unknown_path",
        "bad_type",
    ]


def test_symlinked_request_is_not_followed(root: Path, tmp_path: Path) -> None:
    shard = _c_shard(root)
    secret = tmp_path / "elsewhere.json"
    secret.write_text(json.dumps({"queries": [_q("summary_of", fid=0)]}), encoding="utf-8")
    os.symlink(secret, Q.request_path(root, shard, 1, 1))
    assert Q.answer(root, shard, 1) == {"ok": False, "reason": "bad_request"}


def test_refusals_do_not_consume_a_round(root: Path) -> None:
    shard = _c_shard(root)
    with pytest.raises(Q.Refused, match="no request file"):
        Q.answer(root, shard, 1)
    _write(root, shard, 2, {"queries": []})
    with pytest.raises(Q.Refused, match="expected round 1"):
        Q.answer(root, shard, 2)
    with pytest.raises(Q.Refused, match="3 digits"):
        Q.answer(root, "../x", 1)
    with pytest.raises(Q.Refused, match="not a config C shard"):
        Q.answer(root, "999", 1)
    with pytest.raises(Q.Refused, match="attempt"):
        Q.answer(root, shard, 1, attempt=3)
    assert not Q.log_path(root, shard, 1).exists()


def test_attempts_have_separate_budgets(root: Path) -> None:
    shard = _c_shard(root)
    _write(root, shard, 1, {"queries": [_q("summary_of", fid=0)] * 20})
    assert Q.answer(root, shard, 1)["queries_left"] == 0
    _write(root, shard, 1, {"queries": [_q("summary_of", fid=0)]}, attempt=2)
    assert Q.answer(root, shard, 1, attempt=2)["queries_left"] == 19


def test_tampered_log_or_code_map_is_refused(root: Path) -> None:
    shard = _c_shard(root)
    _write(root, shard, 1, {"queries": [_q("summary_of", fid=0)]})
    Q.answer(root, shard, 1)
    lp = Q.log_path(root, shard, 1)
    doc = json.loads(lp.read_text(encoding="utf-8"))
    doc["log"][0]["answer"] = doc["log"][0]["answer"].replace("true", "false", 1)
    lp.write_text(json.dumps(doc), encoding="utf-8")
    _write(root, shard, 2, {"queries": [_q("summary_of", fid=0)]})
    with pytest.raises(Q.Refused, match="digest mismatch"):
        Q.answer(root, shard, 2)
    cm = root / "private" / "codemap" / "T01.json"
    cm.write_text(cm.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(Q.Refused, match="code map digest"):
        Q.answer(root, shard, 2)


def test_cli_exit_codes(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shard = _c_shard(root)
    assert Q.main(["--root", str(root), "--shard", shard, "--round", "1"]) == 2
    _write(root, shard, 1, {"queries": [_q("summary_of", fid=0)]})
    assert Q.main(["--root", str(root), "--shard", shard, "--round", "1"]) == 0
    assert "19 queries left" in capsys.readouterr().out
