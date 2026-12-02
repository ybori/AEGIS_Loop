"""能動検査の計画を固定検査器の ProbeSpec に変換する（AL-036 / ADR-012, ADR-004, ADR-032）。

AL-036 では AI が「どの path のどのパラメータに、どのクラスを試すか」の候補を出し、ここで
ProbeSpec（固定の語彙）に厳密検証して落とし込んでいた（案 B）。

ADR-032（AL-091）で狭めた: **AI 由来の候補は `plan_to_specs` に渡さない。** 案 B では入口が
AI の書いた文字列で、登録されていない入口を指せるため。
- AI 由来の候補は `ids_to_specs` だけで受け付ける: `{"entry": "E002", "probe": "sql-injection"}`
  の id の組だけ（入口の id は、人が登録した入口の一覧の順に E001… と振る。項目の id は固定の
  カタログ）。要求は登録済みの入口とカタログからだけ組み立て、AI の文字列は要求に入らない。
- `plan_to_specs` は、人が登録した・試験の固定の一覧（`enumerate_specs` の総当たりの基準線）の
  変換にだけ使う。呼び出し元は試験で固定する（tests/unit/test_active_confirm_safety.py）。
- 仮説（AI の指摘）を裏付ける用途は、仮説の id も含めた別の検証（AL-091 の裏付けのモジュール）
  を通す。

送信も判定も固定の能動検査器（active_tester）が行い、文字列はペイロードにもコマンドにも URL にも
しない。無効な候補は捨てる。
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .active_tester import ACTIVE_CLASSES, ProbeSpec

MAX_SPECS = 500
AI_CANDIDATE_KEYS = frozenset({"entry", "probe"})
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
    """固定の候補（dict の列）を検証して ProbeSpec に変換する。無効は捨てる。

    AI 由来の候補は渡さない（ADR-032。AI は id の組だけを選び、別の検証を通す）。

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


def registered_entry_ids(endpoints: Sequence[tuple[str, str]]) -> dict[str, tuple[str, str]]:
    """人が登録した入口の一覧に、一覧の順で id（E001…）を振る。不正な入口は id を振らない。"""

    table: dict[str, tuple[str, str]] = {}
    for i, (path, param) in enumerate(endpoints, 1):
        if _ok_path(path) and _ok_param(param):
            table[f"E{i:03d}"] = (path, param)
    return table


def ids_to_specs(
    candidates: Iterable[object], endpoints: Sequence[tuple[str, str]]
) -> list[ProbeSpec]:
    """AI 由来の候補（ADR-032）を検証して ProbeSpec に変換する。無効は捨てる。

    各候補は `{"entry", "probe"}` ちょうど。entry は `registered_entry_ids(endpoints)` の id、
    probe は固定のカタログ（ACTIVE_CLASSES）の id。どちらも完全一致の文字列で、それ以外の値・
    余分なキー（path・url・payload 等）を含む候補は捨てる。要求の path・param は登録済みの入口から
    取り、AI の文字列は使わない。重複は 1 件にまとめる。上限 MAX_SPECS。
    """

    table = registered_entry_ids(endpoints)
    seen: set[ProbeSpec] = set()
    out: list[ProbeSpec] = []
    for c in candidates:
        if not isinstance(c, dict) or set(c) != AI_CANDIDATE_KEYS:
            continue
        entry, probe = c["entry"], c["probe"]
        if not (isinstance(entry, str) and isinstance(probe, str)):
            continue
        if entry not in table or probe not in ACTIVE_CLASSES:
            continue
        path, param = table[entry]
        spec = ProbeSpec(path, param, probe)
        if spec in seen:
            continue
        seen.add(spec)
        out.append(spec)
        if len(out) >= MAX_SPECS:
            break
    return out
