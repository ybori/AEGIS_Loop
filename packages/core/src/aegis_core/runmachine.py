"""Run 状態機械（AL-008 / NFR03, NFR04, T13, T17, T24）。

02-design §4:
  queued → policy_check → running → normalizing → completed / partial / failed / canceled / blocked
終端状態は変更不可。許可されない遷移は拒否。起動時の孤児 run は failed 化。

この関数群は純粋（DB 非依存）。永続化・トランザクション・監査は API 側（AL-008 routes）で行う。
"""

from __future__ import annotations

from collections.abc import Mapping

from .states import RUN_TERMINAL, RunStatus

# 正常な前進遷移。各状態から進める先を列挙する。
_FORWARD: Mapping[RunStatus, frozenset[RunStatus]] = {
    RunStatus.QUEUED: frozenset({RunStatus.POLICY_CHECK, RunStatus.CANCELED, RunStatus.BLOCKED}),
    RunStatus.POLICY_CHECK: frozenset(
        {RunStatus.RUNNING, RunStatus.BLOCKED, RunStatus.CANCELED, RunStatus.FAILED}
    ),
    RunStatus.RUNNING: frozenset(
        {RunStatus.NORMALIZING, RunStatus.CANCELED, RunStatus.FAILED, RunStatus.BLOCKED}
    ),
    RunStatus.NORMALIZING: frozenset(
        {RunStatus.COMPLETED, RunStatus.PARTIAL, RunStatus.FAILED, RunStatus.CANCELED}
    ),
}

# 実行中（まだ終端でない）とみなす状態
ACTIVE: frozenset[RunStatus] = frozenset(_FORWARD)


class InvalidTransition(Exception):
    def __init__(self, src: RunStatus, dst: RunStatus) -> None:
        super().__init__(f"invalid run transition {src.value} -> {dst.value}")
        self.src = src
        self.dst = dst


def can_transition(src: RunStatus, dst: RunStatus) -> bool:
    return dst in _FORWARD.get(src, frozenset())


def check_transition(src: RunStatus, dst: RunStatus) -> None:
    if src in RUN_TERMINAL:
        raise InvalidTransition(src, dst)
    if not can_transition(src, dst):
        raise InvalidTransition(src, dst)


def is_terminal(status: RunStatus) -> bool:
    return status in RUN_TERMINAL


def orphan_terminal_status() -> RunStatus:
    """再起動時、実行中のまま残った孤児 run を倒す終端状態。"""

    return RunStatus.FAILED
