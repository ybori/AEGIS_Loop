from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    # safety マーカーを JUnit に記録し、scripts/check-python.sh で SKIP を検出する
    for item in items:
        if item.get_closest_marker("safety") is not None:
            item.user_properties.append(("safety", "1"))
