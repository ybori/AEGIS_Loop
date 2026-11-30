"""説明テンプレートと分類（AL-032 / FR17, NFR13, ADR-011 §11）。

検査ルールごとの固定テンプレートから、非専門家向けの説明（見出し・リード文・やること・
分かっていないこと・影響）を生成する。AI には書かせない。テンプレートが無いルールは
「説明未登録」とし、推測で書かない。禁止語（断定・煽り）を機械検査する。

テンプレートはリポジトリ内 `config/explanations/*.json`（版付き）に置き、実行時入力で
変更できない。差し込める値はファイル名・行・パッケージ名など安全な項目のみ。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .scanning import Category

# 分類ごとの日常語名と、たとえ1文（02-design §11.1）
CATEGORY_LABELS: dict[Category, str] = {
    Category.SECRETS: "鍵の管理",
    Category.INPUT: "入口の守り",
    Category.COMPONENTS: "古い部品",
    Category.CONFIG: "設定の甘さ",
    Category.EXPOSURE: "情報の漏れ",
    Category.TRANSPORT: "通信の守り",
    Category.ACCESS: "入室の確認",
    Category.OTHER: "その他",
}

CATEGORY_ANALOGIES: dict[Category, str] = {
    Category.SECRETS: "合鍵を玄関に貼ったままにしている",
    Category.INPUT: "受付が来た人の言うことを確かめずに通している",
    Category.COMPONENTS: "回収対象の部品を使い続けている",
    Category.CONFIG: "窓の鍵を開けたままにしている",
    Category.EXPOSURE: "書類を外から見える机に置いている",
    Category.TRANSPORT: "大事な手紙をはがきで送っている",
    Category.ACCESS: "名札を確かめずに部屋へ入れている",
    Category.OTHER: "",
}

# 断定・煽りの禁止語（NFR13）。説明文に含まれてはならない。
FORBIDDEN_TERMS: tuple[str, ...] = (
    "安全です",
    "問題ありません",
    "問題はありません",
    "完全に",
    "必ず",
    "ハッキングされ",
    "攻撃されています",
    "危険はありません",
    "絶対に",
    "100%",
)

# 差し込みプレースホルダに使ってよい安全な項目名のみ
_ALLOWED_PLACEHOLDERS = frozenset({"path", "line", "package", "version", "rule_id"})
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


class ForbiddenTermError(ValueError):
    pass


class UnknownPlaceholderError(ValueError):
    pass


@dataclass(frozen=True)
class ExplanationTemplate:
    rule_id: str
    category: Category
    version: int
    headline: str  # 起きうることを主語にした見出し
    lead: str  # 2〜3文: 事実 / 起きうること(「おそれ」) / あなたがやること
    actions: tuple[str, ...]
    unknowns: tuple[str, ...]
    impact: str = ""

    def _check(self) -> None:
        for field_text in (self.headline, self.lead, *self.actions, *self.unknowns, self.impact):
            for term in FORBIDDEN_TERMS:
                if term in field_text:
                    raise ForbiddenTermError(f"forbidden term {term!r} in rule {self.rule_id}")
            for ph in _PLACEHOLDER.findall(field_text):
                if ph not in _ALLOWED_PLACEHOLDERS:
                    raise UnknownPlaceholderError(f"placeholder {{{ph}}} not allowed")


@dataclass(frozen=True)
class RenderedExplanation:
    rule_id: str
    registered: bool
    category: Category
    category_label: str
    analogy: str
    headline: str
    lead: str
    actions: tuple[str, ...]
    unknowns: tuple[str, ...]
    impact: str


def _safe_format(text: str, values: dict[str, str]) -> str:
    def repl(m: re.Match[str]) -> str:
        key = m.group(1)
        return values.get(key, f"{{{key}}}")

    return _PLACEHOLDER.sub(repl, text)


class ExplanationLibrary:
    def __init__(self, templates: dict[str, ExplanationTemplate]) -> None:
        self._templates = templates

    @classmethod
    def load(cls, directory: Path) -> ExplanationLibrary:
        templates: dict[str, ExplanationTemplate] = {}
        for path in sorted(directory.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            for entry in raw.get("templates", []):
                tpl = ExplanationTemplate(
                    rule_id=entry["rule_id"],
                    category=Category(entry["category"]),
                    version=int(entry["version"]),
                    headline=entry["headline"],
                    lead=entry["lead"],
                    actions=tuple(entry.get("actions", [])),
                    unknowns=tuple(entry.get("unknowns", [])),
                    impact=entry.get("impact", ""),
                )
                tpl._check()
                if tpl.rule_id in templates:
                    raise ValueError(f"duplicate template for rule {tpl.rule_id}")
                templates[tpl.rule_id] = tpl
        return cls(templates)

    def render(
        self, rule_id: str, category: Category, values: dict[str, str] | None = None
    ) -> RenderedExplanation:
        v = {k: str(val) for k, val in (values or {}).items() if k in _ALLOWED_PLACEHOLDERS}
        tpl = self._templates.get(rule_id)
        if tpl is None:
            # 未登録: 推測で書かない（ADR-011）
            return RenderedExplanation(
                rule_id=rule_id,
                registered=False,
                category=category,
                category_label=CATEGORY_LABELS[category],
                analogy=CATEGORY_ANALOGIES[category],
                headline="説明がまだ用意されていない問題が見つかりました",
                lead="この種類の問題には、まだ平易な説明が登録されていません。詳細を見て対応してください。",
                actions=(),
                unknowns=(),
                impact="",
            )
        return RenderedExplanation(
            rule_id=rule_id,
            registered=True,
            category=tpl.category,
            category_label=CATEGORY_LABELS[tpl.category],
            analogy=CATEGORY_ANALOGIES[tpl.category],
            headline=_safe_format(tpl.headline, v),
            lead=_safe_format(tpl.lead, v),
            actions=tuple(_safe_format(a, v) for a in tpl.actions),
            unknowns=tpl.unknowns,
            impact=_safe_format(tpl.impact, v),
        )

    def rule_ids(self) -> frozenset[str]:
        return frozenset(self._templates)
