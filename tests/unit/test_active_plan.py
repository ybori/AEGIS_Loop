"""AI 攻撃計画 → 固定 ProbeSpec の厳密検証（AL-036）。AI の文字列は語彙に落とすだけ。"""

from __future__ import annotations

import pytest

from aegis_adapters.active_plan import MAX_SPECS, enumerate_specs, plan_to_specs

pytestmark = pytest.mark.safety


def test_valid_candidates_become_specs() -> None:
    specs = plan_to_specs([{"path": "/x", "param": "q", "class": "reflected-xss"}])
    assert len(specs) == 1 and specs[0].cls == "reflected-xss"


def test_rejects_absolute_url_and_bad_path() -> None:
    assert plan_to_specs([{"path": "http://evil/x", "param": "q", "class": "reflected-xss"}]) == []
    assert plan_to_specs([{"path": "no-slash", "param": "q", "class": "sql-injection"}]) == []
    assert plan_to_specs([{"path": "/a b", "param": "q", "class": "sql-injection"}]) == []


def test_rejects_unknown_class_and_bad_param() -> None:
    assert plan_to_specs([{"path": "/x", "param": "q", "class": "rce-magic"}]) == []
    assert plan_to_specs([{"path": "/x", "param": "a b", "class": "reflected-xss"}]) == []
    assert plan_to_specs([{"path": "/x", "param": "a-b", "class": "reflected-xss"}]) == []


def test_ignores_non_dict_and_dedups_and_caps() -> None:
    assert plan_to_specs(["nope", 5, None]) == []
    dup = [{"path": "/x", "param": "q", "class": "sql-injection"}] * 3
    assert len(plan_to_specs(dup)) == 1
    many = [
        {"path": f"/p{i}", "param": "q", "class": "sql-injection"} for i in range(MAX_SPECS + 50)
    ]
    assert len(plan_to_specs(many)) == MAX_SPECS


def test_enumerate_is_full_grid() -> None:
    from aegis_adapters.active_tester import ACTIVE_CLASSES

    specs = enumerate_specs([("/a", "q"), ("/b", "id")])
    assert len(specs) == 2 * len(ACTIVE_CLASSES)  # 2 箇所 × 全クラス
