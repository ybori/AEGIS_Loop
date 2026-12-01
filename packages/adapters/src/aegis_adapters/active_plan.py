"""AI の攻撃計画を固定検査器の狙い撃ちに変換する（AL-036 / ADR-012 §FR21, ADR-004）。

AI は「どの path のどのパラメータに、どのクラスを試すか」の候補だけを出す（未信頼データ）。
送信も判定も固定の能動検査器（active_tester）が行い、AI の文字列はペイロードにもコマンドにも
URL にもしない。計画は ProbeSpec（固定の語彙）に厳密検証して落とし込む。無効な候補は捨てる。
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .active_tester import ACTIVE_CLASSES, ProbeSpec

MAX_SPECS = 500
_PATH_MAX = 512
_PARAM_MAX = 128


@dataclass(frozen=True)
class PlanError(ValueError):
    reason: str


def _ok_path(p: object) -> bool:
    return (
        isinstance(p, str)
        and 1 <= len(p) <= _PATH_MAX
        and p.startswith("/")
        and "\n" not in p
        and " " not in p
        and "://" not in p  # 絶対 URL は不可（宛先は base_url に固定）
    )


def _ok_param(p: object) -> bool:
    return isinstance(p, str) and 1 <= len(p) <= _PARAM_MAX and p.isidentifier()


def plan_to_specs(candidates: Iterable[object]) -> list[ProbeSpec]:
    """AI 等が出した候補（dict の列）を検証して ProbeSpec に変換する。無効は捨てる。

    各候補は {"path","param","class"}。path は相対・先頭 /・空白や scheme を含まない。
    param は識別子。class は固定の語彙のみ。重複は 1 件にまとめる。上限 MAX_SPECS。
    """

    seen: set[tuple[str, str, str]] = set()
    out: list[ProbeSpec] = []
    for c in candidates:
        if not isinstance(c, dict):
            continue
        path, param, cls = c.get("path"), c.get("param"), c.get("class")
        if not (_ok_path(path) and _ok_param(param) and cls in ACTIVE_CLASSES):
            continue
        if not (isinstance(path, str) and isinstance(param, str) and isinstance(cls, str)):
            continue
        key = (path, param, cls)
        if key in seen:
            continue
        seen.add(key)
        out.append(ProbeSpec(path, param, cls))
        if len(out) >= MAX_SPECS:
            break
    return out


def enumerate_specs(
    paths_params: Sequence[tuple[str, str]], classes: Sequence[str] = ACTIVE_CLASSES
) -> list[ProbeSpec]:
    """計画なしの総当たり（基準線）。既知の path+param すべてに全クラスを試す。"""

    cands: list[dict[str, str]] = []
    for path, param in paths_params:
        for cls in classes:
            cands.append({"path": path, "param": param, "class": cls})
    return plan_to_specs(cands)
