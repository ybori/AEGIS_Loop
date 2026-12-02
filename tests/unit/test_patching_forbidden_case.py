"""AL-086（AL-082 I2）: 禁止パスの前方一致・後方一致を大文字・小文字を区別せずに判定する。

AL-082 I2: `Tests/test_x.py`・`TESTS/test_x.py`・`Config/x.py`・`key.PEM`・`x.PTH`・
`.GitHub/…`・`.GIT/config` が検証を通った。大文字・小文字を区別しないファイルシステム
（macOS・Windows の既定）では `tests/`・`.pem` 等と同じものを指す。FORBIDDEN_PREFIXES・
FORBIDDEN_SUFFIXES の判定を、大文字・小文字を区別しないものに変える（FORBIDDEN_NAMES・
再現テストは以前から区別しない）。値は固定の合成値。
"""

from __future__ import annotations

import pytest

from aegis_core import patching
from aegis_core.patching import (
    FORBIDDEN_PREFIXES,
    FORBIDDEN_SUFFIXES,
    PatchRejected,
    validate_patch,
)

pytestmark = pytest.mark.safety


def _diff(path: str) -> str:
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        "@@ -1,1 +1,1 @@\n-old line\n+new line\n"
    )


# AL-082 I2 の再現値と、各規則の大文字・混在の形
CASE_VARIANTS = [
    "Tests/test_x.py",
    "TESTS/test_x.py",
    "Test/test_x.py",
    "Config/x.py",
    "CONFIG/settings.py",
    ".GitHub/workflows/ci.yml",
    ".GITHUB/workflows/ci.yml",
    ".GIT/config",
    ".Git/hooks/pre-commit",
    "Fixtures/data.json",
    "Migrations/0001_x.py",
    "Infra/main.tf",
    "Deploy/app.yaml",
    "CI/run.sh",
    ".CircleCI/config.yml",
    "key.PEM",
    "certs/server.Pem",
    "id.KEY",
    "prod.ENV",
    "x.PTH",
    "site/evil.Pth",
    "deps.LOCK",
    "UV.LOCK",
    "Package-Lock.JSON",
    "Yarn.Lock",
    "Poetry.LOCK",
]


@pytest.mark.parametrize("path", CASE_VARIANTS)
def test_case_variants_of_forbidden_paths_are_rejected(path: str) -> None:
    assert patching._is_forbidden(path)
    with pytest.raises(PatchRejected) as e:
        validate_patch(_diff(path))
    assert e.value.code == "forbidden_path"


@pytest.mark.parametrize("prefix", FORBIDDEN_PREFIXES)
def test_every_prefix_is_case_insensitive(prefix: str) -> None:
    for variant in (prefix.upper(), prefix.title(), prefix.swapcase()):
        assert patching._is_forbidden(f"{variant}x.py"), variant


@pytest.mark.parametrize("suffix", FORBIDDEN_SUFFIXES)
def test_every_suffix_is_case_insensitive(suffix: str) -> None:
    for variant in (suffix.upper(), suffix.title(), suffix.swapcase()):
        assert patching._is_forbidden(f"app/name{variant}"), variant


def test_rules_are_registered_in_lower_case() -> None:
    """比較は小文字にした値で行うため、登録も小文字でなければならない。"""
    assert all(p == p.lower() for p in FORBIDDEN_PREFIXES)
    assert all(s == s.lower() for s in FORBIDDEN_SUFFIXES)


# 大文字・小文字を区別しなくても、禁止の規則に当たらない普通のパス
ORDINARY = [
    "app/tasks.py",
    "App/Views.py",
    "src/Config.py",  # 前方一致ではない（`config/` は先頭のみ）
    "src/TestUtils.py",
    "Testing/helpers.py",  # `test/`・`tests/` ではない
    "Contest/x.py",
    "lib/Keyboard.py",
    "docs/Environment.md",
    "app/Path.py",
    "app/models/Lockfile.py",
    "README.md",
]


@pytest.mark.parametrize("path", ORDINARY)
def test_ordinary_mixed_case_paths_are_still_accepted(path: str) -> None:
    assert not patching._is_forbidden(path)
    assert validate_patch(_diff(path)).files == (path,)
