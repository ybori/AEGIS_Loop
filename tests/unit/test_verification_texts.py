"""AL-046: 確認結果の平易な説明文（config/explanations/verification-reasons.json）。

全ての判定結果・理由コードに文があること、禁止語を含まないこと、欠落・禁止語・未知の理由コードを
読み込み時に拒否すること、表示時の未知の理由・結果は成功に見せないことを確かめる。
"""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from aegis_core.explanations import FORBIDDEN_TERMS, ExplanationLibrary, ForbiddenTermError
from aegis_core.states import VerificationResult
from aegis_core.verification import TestOutcome as Outcome
from aegis_core.verification import VerificationReason
from aegis_core.verification_texts import STEP_KEYS, VerificationTexts

pytestmark = pytest.mark.safety


@pytest.fixture
def path(repo_root: Path) -> Path:
    return repo_root / "config" / "explanations" / "verification-reasons.json"


@pytest.fixture
def raw(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def test_shipped_texts_cover_everything(path: Path) -> None:
    t = VerificationTexts.load(path)
    assert set(t.results) == {r.value for r in VerificationResult}
    assert set(t.reasons) == {r.value for r in VerificationReason}
    assert set(t.steps) == set(STEP_KEYS)
    assert set(t.outcomes) == {o.value for o in Outcome}
    for reason in VerificationReason:
        if reason is not VerificationReason.OK:
            assert t.reason(reason.value).action, reason


def test_shipped_texts_have_no_forbidden_terms(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for term in FORBIDDEN_TERMS:
        assert term not in text, term


def test_result_headlines_are_distinct(path: Path) -> None:
    t = VerificationTexts.load(path)
    heads = {t.result(r.value).headline for r in VerificationResult}
    assert len(heads) == 3
    # 「確かめられなかった」は成功の言い回しを含まない
    unknown = t.result("unknown")
    assert "塞がった" not in unknown.headline and "直った" not in unknown.headline


@pytest.mark.parametrize("term", ["安全です", "問題ありません", "必ず", "完全に"])
def test_forbidden_term_rejected(raw: dict[str, Any], term: str) -> None:
    bad = copy.deepcopy(raw)
    bad["reasons"]["scan_incomplete"]["text"] += term
    with pytest.raises(ForbiddenTermError):
        VerificationTexts.from_dict(bad)
    bad = copy.deepcopy(raw)
    bad["results"]["pass"]["headline"] = term
    with pytest.raises(ForbiddenTermError):
        VerificationTexts.from_dict(bad)


def test_missing_reason_or_result_rejected(raw: dict[str, Any]) -> None:
    bad = copy.deepcopy(raw)
    del bad["reasons"]["repro_unknown"]
    with pytest.raises(ValueError, match="repro_unknown"):
        VerificationTexts.from_dict(bad)
    bad = copy.deepcopy(raw)
    del bad["results"]["unknown"]
    with pytest.raises(ValueError, match="unknown"):
        VerificationTexts.from_dict(bad)
    bad = copy.deepcopy(raw)
    bad["reasons"]["made_up"] = {"text": "x", "action": "y"}
    with pytest.raises(ValueError, match="made_up"):
        VerificationTexts.from_dict(bad)


def test_unknown_code_and_result_fall_back_safely(path: Path) -> None:
    t = VerificationTexts.load(path)
    r = t.reason("future_reason")
    assert r.code == "future_reason" and not r.known
    assert "直ったとはみなしていません" in r.text
    assert t.result("weird") == t.result("unknown")
    assert t.outcome(None) == t.outcome("unknown")


def test_explanation_library_ignores_verification_texts(repo_root: Path) -> None:
    # 同じディレクトリに置いても、ルールの説明テンプレートとしては読まれない
    lib = ExplanationLibrary.load(repo_root / "config" / "explanations")
    assert not any(rid in {r.value for r in VerificationReason} for rid in lib.rule_ids())
