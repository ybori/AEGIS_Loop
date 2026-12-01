"""AL-057: 標準ライブラリ名のファイルと Dockerfile / Makefile を変える差分の拒否。

M-4: 隔離テスト実行の固定スクリプトは標準ライブラリを使う。リポジトリ直下の `pprint.py` 等を
書き換える差分は、実行スクリプトより先に読み込まれて結果を偽装する足場になるため承認時に拒否する。
L-5: `FORBIDDEN_NAMES` の大文字の登録が `name.lower()` との比較で一致しなかった。
"""

import pytest

from aegis_core.patching import FORBIDDEN_NAMES, PatchRejected, validate_patch

pytestmark = pytest.mark.safety


def _diff(path: str) -> str:
    lines = [f"diff --git a/{path} b/{path}", "--- a/" + path, "+++ b/" + path, "@@ -1,2 +1,2 @@"]
    lines += ["-old line", "+new line"]
    return "\n".join(lines) + "\n"


def _rejected_code(diff: str) -> str:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    return ei.value.code


@pytest.mark.parametrize(
    "path",
    [
        "pprint.py",
        "json.py",
        "unittest.py",
        "os.py",
        "difflib.py",
        "traceback.py",
        "site.py",
        "cProfile.py",
        "Pprint.py",  # 大文字小文字の違い（大文字小文字を区別しないファイルシステム対策）
        "json/__init__.py",
        "email/__init__.py",
        "unittest/__init__.py",
        "winreg.py",  # この環境に無い標準ライブラリ名も、読み込みが対象側に落ちうるため拒否
    ],
)
def test_root_level_stdlib_module_rejected(path: str) -> None:
    assert _rejected_code(_diff(path)) == "forbidden_path"


def test_stdlib_name_in_hunk_header_rejected() -> None:
    """diff --git 行と食い違うハンクヘッダーで標準ライブラリ名のファイルを狙う。"""
    diff = (
        "diff --git a/app.py b/app.py\n--- a/pprint.py\n+++ b/pprint.py\n"
        "@@ -1,2 +1,2 @@\n-old line\n+new line\n"
    )
    assert _rejected_code(diff) == "forbidden_path"


@pytest.mark.parametrize(
    "path",
    [
        "app/json.py",  # 入れ子（sys.path の直下ではないので標準ライブラリを隠さない）
        "app/pprint.py",
        "util.py",
        "app.py",
        # 標準ライブラリ名のディレクトリでも、パッケージ本体（__init__.py）でなければ対象外
        "html/index.html",
        "json.md",
        "email/templates/welcome.txt",
    ],
)
def test_non_shadowing_paths_allowed(path: str) -> None:
    assert validate_patch(_diff(path)).files == (path,)


@pytest.mark.parametrize(
    "path",
    [
        "Dockerfile",
        "DOCKERFILE",
        "dockerfile",
        "Makefile",
        "makefile",
        "MAKEFILE",
        "services/web/Dockerfile",
        "Jenkinsfile",
    ],
)
def test_dockerfile_and_makefile_rejected_case_insensitively(path: str) -> None:
    assert _rejected_code(_diff(path)) == "forbidden_path"


def test_forbidden_names_are_stored_lowercase() -> None:
    """比較は name.lower() で行うため、登録も小文字でなければ一致しない（L-5 の原因）。"""
    assert all(n == n.lower() for n in FORBIDDEN_NAMES)
    assert {"dockerfile", "makefile"} <= FORBIDDEN_NAMES
