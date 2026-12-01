"""AL-008: Run 状態機械の遷移規則（02-design §4）。"""

import pytest

from aegis_core.runmachine import (
    ACTIVE,
    InvalidTransition,
    can_transition,
    check_transition,
    is_terminal,
)
from aegis_core.states import RUN_TERMINAL, RunStatus

pytestmark = pytest.mark.safety

VALID = [
    (RunStatus.QUEUED, RunStatus.POLICY_CHECK),
    (RunStatus.POLICY_CHECK, RunStatus.RUNNING),
    (RunStatus.RUNNING, RunStatus.NORMALIZING),
    (RunStatus.NORMALIZING, RunStatus.COMPLETED),
    (RunStatus.NORMALIZING, RunStatus.PARTIAL),
    (RunStatus.POLICY_CHECK, RunStatus.BLOCKED),
    (RunStatus.RUNNING, RunStatus.CANCELED),
    (RunStatus.RUNNING, RunStatus.FAILED),
]
INVALID = [
    (RunStatus.QUEUED, RunStatus.RUNNING),
    (RunStatus.QUEUED, RunStatus.COMPLETED),
    (RunStatus.POLICY_CHECK, RunStatus.NORMALIZING),
    (RunStatus.RUNNING, RunStatus.COMPLETED),
    (RunStatus.NORMALIZING, RunStatus.RUNNING),
    (RunStatus.COMPLETED, RunStatus.RUNNING),
]


@pytest.mark.parametrize(("src", "dst"), VALID)
def test_valid_transitions(src: RunStatus, dst: RunStatus) -> None:
    assert can_transition(src, dst)
    check_transition(src, dst)


@pytest.mark.parametrize(("src", "dst"), INVALID)
def test_invalid_transitions_rejected(src: RunStatus, dst: RunStatus) -> None:
    assert not can_transition(src, dst)
    with pytest.raises(InvalidTransition):
        check_transition(src, dst)


@pytest.mark.parametrize("terminal", sorted(RUN_TERMINAL))
def test_no_transition_out_of_terminal(terminal: RunStatus) -> None:
    assert is_terminal(terminal)
    for dst in RunStatus:
        assert not can_transition(terminal, dst)
        with pytest.raises(InvalidTransition):
            check_transition(terminal, dst)


def test_active_and_terminal_partition_all_states() -> None:
    assert set(RunStatus) == ACTIVE | RUN_TERMINAL
    assert set() == ACTIVE & RUN_TERMINAL
