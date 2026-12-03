import ast
from collections.abc import Generator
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


def _declares_safety(path: Path) -> bool:
    """モジュールのソースが safety マーカー（``mark.safety``）を使っているか（AL-115）。

    収集時にモジュールごと SKIP されると項目が作られず、JUnit に safety の印が残らない。
    そこで印の有無はソースから判定する。読めない・解析できない場合は safety とみなす（安全側）。

    AL-101 再レビュー R1-N5: ``m = pytest.mark; pytestmark = m.safety`` のような別名や
    ``getattr(pytest.mark, "safety")`` も見逃さないよう、土台を問わず ``.safety`` の属性参照と、
    文字列の定数 ``"safety"`` があれば safety とみなす（広く取る側。誤って safety とみなしても、
    モジュールごとの SKIP が失敗になるだけ）。
    """

    try:
        tree = ast.parse(path.read_bytes(), filename=str(path))
    except (OSError, SyntaxError, ValueError):
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "safety":
            return True
        if isinstance(node, ast.Constant) and node.value == "safety":
            return True
    return False


@pytest.hookimpl(wrapper=True)
def pytest_make_collect_report(
    collector: pytest.Collector,
) -> Generator[None, pytest.CollectReport, pytest.CollectReport]:
    """safety モジュールの収集時の SKIP（allow_module_level・importorskip など）を失敗にする。

    AL-115: 項目単位の SKIP は scripts/check-python.sh が JUnit の safety 印で検出する。
    モジュールごとの SKIP は印が残らず素通りになるため、ここで収集の失敗に変える
    （安全関連の SKIP はリリース不可）。
    """

    report = yield
    if report.skipped and isinstance(collector, pytest.Module) and _declares_safety(collector.path):
        reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else str(report.longrepr)
        report.outcome = "failed"
        report.longrepr = f"safety module skipped at collection (release-blocking): {reason}"
    return report


@pytest.fixture(autouse=True)
def _restore_umask():  # type: ignore[no-untyped-def]
    """CLI の main() はプロセスの umask を 077 にする。テスト間で漏らさない。"""
    import os

    saved = os.umask(0o022)
    os.umask(saved)
    yield
    os.umask(saved)
