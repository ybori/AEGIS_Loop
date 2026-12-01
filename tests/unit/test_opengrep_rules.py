"""ADR-019: Opengrep 固定ルールの生成と、分類・要約・説明テンプレートの対応（Docker 不要）。"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from aegis_adapters import opengrep, opengrep_rules
from aegis_core.explanations import ExplanationLibrary
from aegis_core.scanning import Category

pytestmark = pytest.mark.safety


def test_committed_rules_file_matches_generator() -> None:
    # 手で編集された・生成し忘れたルールで検査しない
    assert opengrep_rules.RULES_FILE.read_text(encoding="utf-8") == opengrep_rules.render()


def test_rules_file_uses_no_yaml_aliases() -> None:
    # Opengrep 2.1.0 はアンカー／エイリアスを解決しない（実測）。展開済みであること
    text = opengrep_rules.RULES_FILE.read_text(encoding="utf-8")
    body = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert not re.search(r"(^|\s)[&*][A-Za-z]", body)


def test_rule_ids_are_fixed_and_namespaced() -> None:
    text = opengrep_rules.RULES_FILE.read_text(encoding="utf-8")
    ids = re.findall(r'^  - id: "(\S+)"$', text, flags=re.MULTILINE)
    assert tuple(ids) == opengrep_rules.RULE_IDS
    assert len(ids) == len(set(ids)) == 9
    for rid in ids:
        assert re.fullmatch(r"aegis\.interfile\.[a-z-]+", rid), rid


def test_every_rule_is_interfile_taint_with_shared_sources() -> None:
    for rule in opengrep_rules.rules():
        assert rule["mode"] == "taint"
        assert rule["languages"] == ["python"]
        options = rule["options"]
        assert isinstance(options, dict)
        assert options["interfile"] is True and options["taint_intrafile"] is True
        # 入口の定義は全ルールで同一（クラスごとに入口がずれない）
        assert rule["pattern-sources"] is opengrep_rules.WEB_SOURCES
        sanitizers = rule["pattern-sanitizers"]
        assert isinstance(sanitizers, list)
        assert {"pattern": "int(...)"} in sanitizers


def test_class_specific_sanitizers() -> None:
    by_id = {r["id"]: r for r in opengrep_rules.rules()}

    def sanitizers(rid: str) -> str:
        return repr(by_id[rid]["pattern-sanitizers"])

    assert "shlex.quote" in sanitizers("aegis.interfile.command")
    assert "os.path.basename" in sanitizers("aegis.interfile.path")
    assert "secure_filename" in sanitizers("aegis.interfile.path")
    assert "url_has_allowed_host_and_scheme" in sanitizers("aegis.interfile.redirect")
    # shlex.quote はコマンド以外の無害化ではない
    assert "shlex.quote" not in sanitizers("aegis.interfile.sql")


def test_every_rule_has_category_summary_and_template(repo_root: Path) -> None:
    lib = ExplanationLibrary.load(repo_root / "config" / "explanations")
    for rid in opengrep_rules.RULE_IDS:
        assert opengrep_rules.CATEGORIES[rid] is Category.INPUT
        summary = opengrep_rules.SUMMARIES[rid]
        assert summary.isascii() and "\n" not in summary and len(summary) < 100
        assert rid in lib.rule_ids(), rid
        assert lib.render(rid, Category.OTHER).category is opengrep_rules.CATEGORIES[rid]
        # Semgrep との重複除去の対応表もある
        assert rid in opengrep.SEMGREP_EQUIVALENTS


def test_semgrep_equivalents_are_real_semgrep_rules() -> None:
    from aegis_adapters import semgrep

    for rid, equivalents in opengrep.SEMGREP_EQUIVALENTS.items():
        assert rid in opengrep_rules.RULE_IDS
        for sid in equivalents:
            assert sid in semgrep._CATEGORIES, sid


def test_emitter_quotes_scalars_and_blocks() -> None:
    out: list[str] = []
    opengrep_rules._emit({"a": "x: y", "b": True, "c": ["$X", {"d": "l1\nl2\n"}]}, 0, out)
    assert out == ['a: "x: y"', "b: true", "c:", '  - "$X"', "  - d: |", "      l1", "      l2"]
    with pytest.raises(TypeError):
        opengrep_rules._scalar(1.5)
