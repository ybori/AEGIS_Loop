"""AL-040 / AL-041: 固定ルールと説明テンプレートの対応（説明のない指摘を出さない）。"""

import re
from pathlib import Path

import pytest

from aegis_adapters import semgrep
from aegis_core.explanations import ExplanationLibrary

pytestmark = pytest.mark.safety

# 実地検証（PyGoat / DVGA）で出た、または一般に頻出の Gitleaks ルール
GITLEAKS_COMMON = (
    "generic-api-key",
    "stripe-access-token",
    "aws-access-token",
    "private-key",
    "slack-bot-token",
    "jwt",
    "gcp-api-key",
    "github-pat",
    "gitlab-pat",
)


def _rule_ids() -> list[str]:
    # 依存を増やさないため、ルール id の行だけを読む（形式は実 Semgrep の docker テストで検証）
    text = semgrep._RULES_FILE.read_text(encoding="utf-8")
    return re.findall(r"^  - id: (\S+)$", text, flags=re.MULTILINE)


def _lib(repo_root: Path) -> ExplanationLibrary:
    return ExplanationLibrary.load(repo_root / "config" / "explanations")


def test_every_semgrep_rule_has_category_summary_and_template(repo_root: Path) -> None:
    lib = _lib(repo_root)
    ids = _rule_ids()
    assert len(ids) == len(set(ids))
    for rid in ids:
        assert rid.startswith(("aegis.python.", "aegis.html."))
        assert rid in semgrep._CATEGORIES, rid
        assert rid in semgrep._SUMMARIES, rid
        assert rid in lib.rule_ids(), rid


def test_common_gitleaks_rules_have_templates(repo_root: Path) -> None:
    lib = _lib(repo_root)
    for rid in GITLEAKS_COMMON:
        assert rid in lib.rule_ids(), rid
