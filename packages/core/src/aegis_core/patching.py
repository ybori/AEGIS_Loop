"""差分（パッチ）の安全検証（AL-020 / FR10, NFR02, T10）。

AI が提案した差分を適用する前に検証する。方針:
- unified diff のみ受け付け、変更対象ファイルを抽出する。
- 禁止パス（テスト・CI・設定・秘密・ロックファイル・固定テストマニフェスト等）の変更を拒否。
- リポジトリ直下の標準ライブラリ名のファイル（`pprint.py`・`json/__init__.py` 等）の
  変更を拒否（AL-057）。
- サイズ上限（変更行数・ファイル数）を超える差分を拒否。
- 新規ファイル追加・削除・リネームは MVP では拒否（既存ファイルの最小修正のみ）。
- 差分ハッシュを計算し、承認はこのハッシュ・対象コミット・ポリシー版に紐付く（内容が変われば失効）。

適用自体（git apply）は隔離環境で行う（worker、AL-021）。ここでは検証と抽出のみ。
"""

from __future__ import annotations

import hashlib
import re
import sys
from dataclasses import dataclass

# 禁止パス（これらを変更する差分は適用しない）。前方一致・サフィックスで判定。
FORBIDDEN_PREFIXES: tuple[str, ...] = (
    "tests/",
    # 再現テスト（AL-045 / ADR-020 §3）。修正の差分で再現テストを書き換えさせない
    "security_tests/",
    "test/",
    ".github/",
    ".ci/",
    "ci/",
    "infra/",
    "config/",
    "fixtures/",
    "migrations/",
    ".git/",
    ".circleci/",
    ".gitlab/",
    ".buildkite/",
    ".azure-pipelines/",
    "deploy/",
)
_CASE_INSENSITIVE_PREFIXES: tuple[str, ...] = ("security_tests/",)
FORBIDDEN_SUFFIXES: tuple[str, ...] = (
    ".lock",
    "uv.lock",
    "package-lock.json",
    "yarn.lock",
    "poetry.lock",
    ".pem",
    ".key",
    ".env",
    ".pth",
)
# 比較は `name.lower()` で行うため、登録も小文字に正規化する（AL-057 / L-5: 大文字の
# "Dockerfile" / "Makefile" が一致せず、禁止されていなかった）。
FORBIDDEN_NAMES: frozenset[str] = frozenset(
    n.lower()
    for n in {
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "requirements.txt",
        "package.json",
        "Dockerfile",
        "docker-compose.yml",
        "Makefile",
        ".env",
        "conftest.py",
        "pytest.ini",
        "tox.ini",
        ".gitignore",
        "scanners.lock.json",
        ".gitlab-ci.yml",
        "jenkinsfile",
        ".pre-commit-config.yaml",
        "azure-pipelines.yml",
        # 検査器の抑制設定・インタープリタ起動時に自動実行されるファイル（赤チーム検証）
        ".semgrepignore",
        ".semgrep.yml",
        ".semgrep.yaml",
        ".gitleaks.toml",
        ".gitleaksignore",
        ".trivyignore",
        ".trivyignore.yaml",
        "trivy.yaml",
        "sitecustomize.py",
        "usercustomize.py",
    }
)
# 標準ライブラリのモジュール名（小文字）。リポジトリ直下の `<名前>.py` と `<名前>/__init__.py` は
# 隔離テスト実行の sys.path で標準ライブラリと同じ名前空間に並ぶ。実行スクリプトは標準ライブラリを
# 先に読む（AL-057 / M-4）が、多層防御として差分での変更も拒否する。
# 入れ子のファイル・.py 以外は対象外。名前の一覧は検証するインタープリタ（3.13）のもので、
# この環境に無いモジュール名（winreg 等）も含む。
_STDLIB_MODULE_NAMES: frozenset[str] = frozenset(n.lower() for n in sys.stdlib_module_names)
# テストを弱める変更の検出（ざっくり）。該当行の追加を疑う。
_WEAKEN_TERMS = (
    r"\bxfail\b",
    r"\bskip\b",
    r"\bskipif\b",
    r"pytest\.mark\.skip",
    r"\.mark\.skipif",
    r"\bassert True\b",
    r"# ?noqa",
    r"\bdisable\b",
    # 検査器の抑制コメント（赤チーム検証: 1 行足すだけで指摘が消えた）
    r"\bnosem(grep)?\b",
    r"\bnosec\b",
    r"gitleaks:allow",
    r"trivy:ignore",
    r"\bNOSONAR\b",
    # テスト実行そのものを偽る手口（同一プロセスで動くため、静的に拒否する）
    r"\bos\._exit\b",
    r"\bunittest\b",
    r"\bTestCase\b",
    r"\bsys\.modules\b",
    r"\bbuiltins\b",
    r"\batexit\b",
    # AL-072 / ADR-026 推奨 2（Q3）: 同じプロセスで動くテストの判定を偽る手口（AL-071 の実験 E1）。
    # A1: フレームをたどって実行スクリプトの局所変数（合言葉）を読む。A2: unittest の結果
    # オブジェクトの記録関数を無効化する。どちらも従来の禁止語を含まず受理されていた。
    # `getattr` と文字列連結で回避できる点は既存の語と同じで、多層防御の 1 つにすぎない。
    # フレーム・トレース・GC の内省
    r"\b_getframe",  # sys._getframe / sys._getframemodulename
    r"\b_current_frames\b",
    r"\bf_back\b",
    r"\bf_locals\b",
    r"\bf_globals\b",
    r"\btb_frame\b",
    r"\bcurrentframe\b",  # inspect.currentframe / from inspect import currentframe
    r"\binspect\.(stack|trace)\b",
    r"\bget(outer|inner)frames\b",
    r"\bwalk_stack\b",
    r"\bcapture_locals\b",
    r"\bsettrace",  # sys.settrace / threading.settrace / settrace_all_threads
    r"\bsetprofile",
    r"\bsys\.monitoring\b",
    r"\bgc\.get_(objects|referrers|referents)\b",
    r"\bget_referrers\b",
    r"\bget_referents\b",
    r"\bfrom\s+gc\s+import\b",
    # 文字列で組み立てたモジュール名の読み込み（`__import__("g" "c")` 等。上の語を避ける常套手段）
    r"\b__import__\b",
    # 実行スクリプトの結果行・unittest の結果の記録（TestResult の属性）
    r"AEGIS-RESULT",
    r"\bTestResult\b",
    r"\badd(Failure|Error|Skip|Success|SubTest|ExpectedFailure|UnexpectedSuccess)\b",
    r"\bwasSuccessful\b",
    r"\btestsRun\b",
    r"\b(start|stop)Test(Run)?\b",
)
_TEST_WEAKENING = re.compile("|".join(_WEAKEN_TERMS), re.IGNORECASE)

DEFAULT_MAX_CHANGED_LINES = 300
DEFAULT_MAX_FILES = 10

_DIFF_GIT = re.compile(r"^diff --git a/(.+?) b/(.+)$")
_HUNK = re.compile(r"^@@ ")
_RENAME = re.compile(r"^(rename|copy) (from|to) ")
_NEWFILE = re.compile(r"^(new file|deleted file) mode ")
_MINUS_HDR = re.compile(r"^--- (?:a/)?(.+)$")
_PLUS_HDR = re.compile(r"^\+\+\+ (?:b/)?(.+)$")


class PatchRejected(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _shadows_stdlib(norm: str) -> bool:
    """リポジトリ直下で標準ライブラリのモジュール名になるファイルか（AL-057）。"""

    parts = norm.split("/")
    if len(parts) == 1:
        stem, dot, suffix = parts[0].rpartition(".")
        return bool(dot) and suffix.lower() == "py" and stem.lower() in _STDLIB_MODULE_NAMES
    return (
        len(parts) == 2
        and parts[1].lower() == "__init__.py"
        and parts[0].lower() in _STDLIB_MODULE_NAMES
    )


def _is_forbidden(path: str) -> bool:
    norm = path.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1]
    if norm.startswith("/") or ".." in norm.split("/"):
        return True
    if name.lower() in FORBIDDEN_NAMES:
        return True
    if _shadows_stdlib(norm):
        return True
    if any(norm.startswith(p) for p in FORBIDDEN_PREFIXES):
        return True
    # 再現テストは大文字小文字を問わず拒否する（大文字小文字を区別しないファイルシステム対策）
    if norm.lower().startswith(_CASE_INSENSITIVE_PREFIXES):
        return True
    return any(norm.endswith(s) for s in FORBIDDEN_SUFFIXES)


@dataclass(frozen=True)
class PatchSummary:
    files: tuple[str, ...]
    added_lines: int
    removed_lines: int
    digest: str


def patch_digest(diff_text: str) -> str:
    # 改行を正規化してハッシュ（CRLF 差異を吸収）
    normalized = diff_text.replace("\r\n", "\n").strip("\n") + "\n"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def validate_patch(
    diff_text: str,
    *,
    max_changed_lines: int = DEFAULT_MAX_CHANGED_LINES,
    max_files: int = DEFAULT_MAX_FILES,
) -> PatchSummary:
    if not diff_text.strip():
        raise PatchRejected("empty_patch", "patch is empty")
    files: list[str] = []
    added = removed = 0
    in_hunk = False
    for raw in diff_text.replace("\r\n", "\n").split("\n"):
        m = _DIFF_GIT.match(raw)
        if m:
            a, b = m.group(1), m.group(2)
            if a != b:
                raise PatchRejected("rename_not_allowed", "file rename/move is not allowed")
            if _is_forbidden(b):
                raise PatchRejected("forbidden_path", f"patch modifies forbidden path: {b}")
            files.append(b)
            in_hunk = False
            continue
        if _RENAME.match(raw):
            raise PatchRejected("rename_not_allowed", "file rename/copy is not allowed")
        if _NEWFILE.match(raw):
            raise PatchRejected("add_delete_not_allowed", "file add/delete is not allowed")
        # F3: ハンクヘッダー(--- a/..., +++ b/...)のパスも検証する。
        # diff --git 名と食い違う差分で禁止パスを狙う攻撃を防ぐ。
        hdr = _MINUS_HDR.match(raw) or _PLUS_HDR.match(raw)
        if hdr:
            hpath = hdr.group(1).strip()
            if hpath not in ("/dev/null",) and _is_forbidden(hpath):
                raise PatchRejected("forbidden_path", f"patch modifies forbidden path: {hpath}")
        if _HUNK.match(raw):
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added += 1
            if _TEST_WEAKENING.search(raw):
                raise PatchRejected("test_weakening", "patch appears to weaken tests/checks")
        elif raw.startswith("-") and not raw.startswith("---"):
            removed += 1
    if not files:
        raise PatchRejected("no_files", "patch changes no files")
    if len(files) != len(set(files)):
        raise PatchRejected("duplicate_files", "patch references a file more than once")
    if len(files) > max_files:
        raise PatchRejected("too_many_files", f"patch changes {len(files)} files (max {max_files})")
    if added + removed > max_changed_lines:
        raise PatchRejected(
            "too_large", f"patch changes {added + removed} lines (max {max_changed_lines})"
        )
    return PatchSummary(
        files=tuple(files), added_lines=added, removed_lines=removed, digest=patch_digest(diff_text)
    )
