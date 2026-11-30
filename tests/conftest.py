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


@pytest.fixture(autouse=True)
def _restore_umask():  # type: ignore[no-untyped-def]
    """CLI の main() はプロセスの umask を 077 にする。テスト間で漏らさない。"""
    import os

    saved = os.umask(0o022)
    os.umask(saved)
    yield
    os.umask(saved)
