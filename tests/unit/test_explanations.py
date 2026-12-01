"""AL-032 / T25: 説明テンプレートと分類、禁止語、未登録表示。"""

import json
from pathlib import Path

import pytest

from aegis_core.explanations import (
    CATEGORY_ANALOGIES,
    CATEGORY_LABELS,
    ExplanationLibrary,
    ExplanationTemplate,
    ForbiddenTermError,
    UnknownPlaceholderError,
)
from aegis_core.scanning import Category

pytestmark = pytest.mark.safety


@pytest.fixture
def lib(repo_root: Path) -> ExplanationLibrary:
    return ExplanationLibrary.load(repo_root / "config" / "explanations")


def test_all_categories_have_label_and_analogy() -> None:
    for cat in Category:
        assert cat in CATEGORY_LABELS
        assert cat in CATEGORY_ANALOGIES


def test_known_rule_renders_with_values(lib: ExplanationLibrary) -> None:
    r = lib.render(
        "aegis.python.subprocess-shell-true", Category.INPUT, {"path": "app/tasks.py", "line": "42"}
    )
    assert r.registered
    assert r.category_label == "入口の守り"
    assert "app/tasks.py" in r.lead and "42" in r.lead
    assert r.actions and r.unknowns
    assert "{path}" not in r.lead


def test_unknown_rule_is_marked_unregistered(lib: ExplanationLibrary) -> None:
    r = lib.render("some.unknown.rule", Category.OTHER)
    assert not r.registered
    assert "説明がまだ用意されていない" in r.headline
    assert r.actions == ()


def test_no_forbidden_terms_in_shipped_templates(lib: ExplanationLibrary, repo_root: Path) -> None:
    # load 自体が禁止語で例外になる。全テンプレートがロードできることを確認。
    assert len(lib.rule_ids()) >= 3


@pytest.mark.parametrize("term", ["安全です", "必ず", "ハッキングされ", "100%"])
def test_forbidden_term_rejected(term: str) -> None:
    tpl = ExplanationTemplate(
        rule_id="r",
        category=Category.OTHER,
        version=1,
        headline=f"これは{term}",
        lead="x",
        actions=(),
        unknowns=(),
    )
    with pytest.raises(ForbiddenTermError):
        tpl._check()


def test_unknown_placeholder_rejected() -> None:
    tpl = ExplanationTemplate(
        rule_id="r",
        category=Category.OTHER,
        version=1,
        headline="x",
        lead="secret is {password}",
        actions=(),
        unknowns=(),
    )
    with pytest.raises(UnknownPlaceholderError):
        tpl._check()


def test_unsafe_placeholder_value_ignored(lib: ExplanationLibrary) -> None:
    # 許可外のキーは差し込まれない（{path} 等のみ）
    r = lib.render(
        "github-pat", Category.SECRETS, {"path": "app/settings.py", "line": "3", "secret": "leak"}
    )
    blob = json.dumps(r.__dict__, default=str)
    assert "leak" not in blob


def test_rendered_explanation_has_no_forbidden_terms(lib: ExplanationLibrary) -> None:
    from aegis_core.explanations import FORBIDDEN_TERMS

    for rid in lib.rule_ids():
        r = lib.render(rid, Category.OTHER, {"path": "a", "line": "1"})
        text = r.headline + r.lead + "".join(r.actions) + "".join(r.unknowns) + r.impact
        assert not any(t in text for t in FORBIDDEN_TERMS)
