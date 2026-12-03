"""差分（パッチ）の安全検証（AL-020 / FR10, NFR02, T10）。

AI が提案した差分を適用する前に検証する。方針:
- unified diff のみ受け付け、変更対象ファイルを抽出する。
- 禁止パス（テスト・CI・設定・秘密・ロックファイル・固定テストマニフェスト等）の変更を拒否。
  テスト・CI の定義・コンテナの定義・環境と依存のファイルは、木のどこにあっても拒否する（AL-120 /
  G5-F1。直下の `tests/` 等だけでなく `src/pkg/tests/`・`app/test_x.py`・`.gitea/workflows/`・
  `Dockerfile.dev`・`compose.yaml`・`.envrc`・`requirements-dev.txt` 等）。
- 変えてよいファイルは許可の一覧（`ALLOWED_SOURCE_EXTENSIONS`: Python のソース・テンプレート・文書・
  テキスト）に限る（AL-120 再レビュー R4-N1）。拡張子の無いファイル・設定とスクリプトの拡張子・
  隠しファイルと隠しディレクトリ・テストの階層の形のディレクトリは拒否する。拒否の規則の比較は
  大文字小文字と互換文字を畳み込み、要素の末尾の点と空白を取り除いた形でも行う。許可の一覧の判定は
  内容の検査（宣言等）の後に行う（どちらでも拒否。先に当たった理由を返す）。
- リポジトリ直下の標準ライブラリ名のファイル（`pprint.py`・`json/__init__.py` 等）の
  変更を拒否（AL-057）。
- サイズ上限（変更行数・ファイル数）を超える差分を拒否。
- 新規ファイル追加・削除・リネームは MVP では拒否（既存ファイルの最小修正のみ）。
- 差分ハッシュを計算し、承認はこのハッシュ・対象コミット・ポリシー版に紐付く（内容が変われば失効）。
- 解析（パスの正規の形・ヘッダーの一致・@@ の行数どおりのハンク）は適用器と共有する（AL-079）。
- 行の定義は 1 つ（AL-084）: 差分全体の CRLF を LF にした後、`\n` で区切る。ハンクの行の中に
  単独の `\r` など改行と見なされうる文字があれば拒否する。追加行の制御文字・双方向制御文字も拒否し、
  禁止語は元の行と NFKC で正規化した行の両方で照合する。
- 符号化の宣言（PEP 263）は変えさせない（AL-098 / AL-094 F1）: 1・2 行目の宣言を足す・消す・
  変える差分と、宣言の効き方（1 行目の後の 2 行目の宣言が効くか・行のずれ・BOM）を変える差分を
  拒否する。
  追加行の見えない文字（書式文字・不可視の識別子文字）も拒否する（AL-094 I1）。

適用自体は applier.py（AL-038）。ここでは検証と解析のみ。
"""

from __future__ import annotations

import hashlib
import posixpath
import re
import sys
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from itertools import product

from .source_encoding import BOM, DECLARATION_LINES, declaration_state, is_declaration_line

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
        # AL-120（G5-F1）: 環境・依存・ビルドとテストの設定（木のどこでも）
        ".envrc",  # direnv がディレクトリに入ると実行する
        ".npmrc",
        ".pypirc",
        "pip.conf",
        "pipfile",
        "noxfile.py",
        "gnumakefile",
        ".coveragerc",
        ".dockerignore",
        ".python-version",
        ".gitattributes",
        ".gitmodules",
        "pnpm-lock.yaml",
        "go.sum",
        # AL-120 再レビュー（R4-N1）: 許可の一覧の拡張子（.py・.md）でも、ツールが規約で実行する・
        # 自動で読むファイル（タスクの定義・ビルドの差し込み・AI のエージェントへの指示）
        "fabfile.py",
        "dodo.py",
        "pavement.py",
        "hatch_build.py",
        "agents.md",
        "claude.md",
        "claude.local.md",
        "gemini.md",
        # AL-120 再々レビュー（N1）: tox のプラグイン、cookiecutter・システムの依存の一覧
        # （Binder・Streamlit Cloud の `packages.txt`・`apt.txt`、OpenStack の `bindep.txt`）、
        # AI のエージェントへの指示（`AGENT.md`）、パッケージのエントリポイント（N2）
        "toxfile.py",
        "packages.txt",
        "apt.txt",
        "bindep.txt",
        "agent.md",
        "entry_points.txt",
    }
)
# AL-120（G5-F1）: 木のどこにあっても、この名前のディレクトリの中は禁止する（パスの途中の要素を
# 小文字で比較）。テスト（入れ子のテストの階層も、固定テストと同じく修正の差分で変えさせない）・
# CI の定義・開発コンテナ・エディタの自動実行の設定・依存の一覧。
FORBIDDEN_DIR_NAMES: frozenset[str] = frozenset(
    {
        # `testing/` は含めない（AL-086 の試験が `Testing/helpers.py` を普通のパスとして受け付ける
        # ことを求める。中のテストのファイルは名前の形で拒否する）
        "tests",
        "test",
        "security_tests",
        ".git",
        ".github",
        ".gitea",
        ".forgejo",
        ".gitlab",
        ".circleci",
        ".buildkite",
        ".azure-pipelines",
        ".woodpecker",
        ".semaphore",
        ".tekton",
        ".devcontainer",
        ".vscode",
        "requirements",
    }
)
# AL-120（G5-F1）: CI・コンテナの YAML の定義。拡張子は `.yml`・`.yaml` のどちらも禁止する
# （木のどこでも）
FORBIDDEN_YAML_STEMS: frozenset[str] = frozenset(
    {
        ".travis",
        "bitbucket-pipelines",
        ".drone",
        "appveyor",
        ".appveyor",
        ".cirrus",
        ".woodpecker",
        "buildspec",
        "cloudbuild",
        ".gitlab-ci",
        "azure-pipelines",
        ".pre-commit-config",
        "compose",
        "docker-compose",
    }
)
# AL-120（G5-F1）: 名前の形で禁止するファイル（小文字にした名前全体に一致させる。木のどこでも）
_FORBIDDEN_NAME_SHAPES = re.compile(
    r"(?:docker|container)file(?:\..*)?"  # Dockerfile・Dockerfile.dev・Containerfile.ci
    r"|.+\.(?:docker|container)file"  # app.Dockerfile
    r"|(?:docker-)?compose[.-].*\.ya?ml"  # docker-compose.override.yml・compose.prod.yaml
    r"|\.env\..+"  # .env.local・.env.production
    r"|(?:requirements|constraints).*\.txt"  # requirements-dev.txt・constraints.txt
    # テストのファイル（pytest の既定の探索: test_*.py・*_test.py。Django の tests.py）
    r"|test_.*\.py|tests?\.py|.+_tests?\.py"
)
# AL-120 再レビュー（R4-N1・R4-N4）: 差分で変えてよいファイルの種類（許可の一覧）。
# 名前の最後の拡張子（小文字）がこの一覧に無いファイルは、上の拒否の規則に当たらなくても拒否する。
# 拒否の一覧に名前を足すだけでは、同じ種類の CI・Git のフック・コンテナ・依存・ビルド・環境の定義
# （`Jenkinsfile.release`・`.gitlab-ci/x.yml`・`action.yml`・`.husky/pre-commit`・
# `Dockerfile-dev`・`requirements.in`・`go.mod`・`codecov.yml`・`mypy.ini`・`.flaskenv` 等）が
# 残った。それらは拡張子が無いか、設定・スクリプトの拡張子（yml・json・toml・ini・cfg・in・sh・mk・
# groovy 等）なので、この一覧で種類ごと閉じる。一覧は検査の範囲（python-static-v1: Python の
# ソースと、その指摘が出るテンプレート）・説明の文書・テキスト（`txt`。既存の試験が `lib/core.txt`・
# `app/m.txt`・`email/templates/welcome.txt` を普通のファイルとして求める）だけ。
# 設定のファイル（yaml・json 等）の指摘は差分で直させない（修正案は拒否で止まる。安全側）。
ALLOWED_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {"py", "pyi", "html", "htm", "jinja", "jinja2", "md", "txt"}
)
# AL-120 再レビュー（R4-N1）: 許可の一覧の拡張子でも拒否する名前の形（畳み込んだ名前全体）。
# テストとして集められる名前（型の定義の `.pyi`・`tests_*.py`・`*_spec.py`）、配備のときに
# 実行される設定（`gunicorn.conf.py` 等）、テキストの依存の一覧（`dev-requirements.txt`・
# `base-constraints.txt`・`reqs.txt`）、pytest が既定で集める doctest（`test*.txt`）、
# ビルドと実行環境の定義（`CMakeLists.txt`・`runtime.txt`）
_FORBIDDEN_SOURCE_NAME_SHAPES = re.compile(
    r"(?:test_.*|tests?|.+_tests?|tests_.*|.+_spec|conftest)\.pyi?"
    r"|.+\.conf\.py"
    r"|.*(?:requirements|constraints).*\.txt|(?:.*[-_.])?reqs?(?:[-_.].*)?\.txt"
    r"|test.*\.txt|runtime\.txt|cmakelists\.txt"
    # AL-120 再々レビュー（N1）: cookiecutter のフック（テンプレートの生成で実行される）
    r"|(?:pre|post)_gen_project\.py|pre_prompt\.py"
)
# AL-120 再レビュー（R4-N1・R4-N3 の一部）: 木のどこにあっても、中を禁止するディレクトリの名前の
# 形（畳み込んだ要素全体）。テストの階層（`unit_tests`・`integration-test`・`__tests__`・`spec`・
# `testcases`・`testsuite`・`fixtures`）、CI・Git のフックの置き場（`jenkins`・`githooks`）、
# 依存の一覧の置き場。隠しディレクトリ（`.husky`・`.githooks`・`.jenkins`・`.gitlab-ci` 等）は
# 名前に依らず拒否する（`_outside_allow_list`）。
# `testing` は含めない（AL-086 の試験が `Testing/helpers.py` を普通のパスとして求める。R4-N3）。
_FORBIDDEN_DIR_SHAPES = re.compile(
    r"(?:.+[_-])?tests?(?:[_-].+)?|__tests?__|specs?|test(?:case|suite)s?|fixtures"
    r"|jenkins|githooks|git-hooks"
    # 依存の一覧の置き場（`requirements/`・`dev-requirements/`・`constraints/`・`reqs/`）
    r"|(?:.*[-_.])?(?:requirements|constraints|reqs?)(?:[-_.].*)?"
    # AL-120 再々レビュー（N2）: パッケージのメタデータ（エントリポイント・プラグインの登録）
    r"|.+\.(?:egg|dist)-info"
)
# Sphinx の設定（文書の構築で実行される）。文書のディレクトリの直下の `conf.py` だけ
_DOC_DIR_NAMES: frozenset[str] = frozenset({"doc", "docs"})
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

# AL-079: 差分の解析は検証器と適用器で 1 つにする（AL-076 M1・M2: 検証器は書かれたままのパスと
# 「`+++` で始まらない行」を見て、適用器は正規化したパスと全ての行を当てていた）。
_DIFF_GIT_PREFIX = "diff --git a/"
_LOOSE_DIFF_GIT = re.compile(r"^diff --git a/(.+?) b/(.+)$")
_NUM = r"(0|[1-9][0-9]{0,8})"
_HUNK_HEADER = re.compile(rf"@@ -{_NUM}(?:,{_NUM})? \+{_NUM}(?:,{_NUM})? @@(?: .*)?")
_INDEX = re.compile(r"index [0-9a-f]{7,64}\.\.[0-9a-f]{7,64}(?: [0-7]{6})?")
_RENAME = re.compile(r"^(rename|copy) (from|to) ")
_NEWFILE = re.compile(r"^(new file|deleted file) mode ")
NO_NEWLINE_MARKER = "\\ No newline at end of file"
# パスに許さない文字の種類（制御・書式・サロゲート・私用・未割り当て・行と段落の区切り）
_BAD_PATH_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# AL-084 / AL-082 F1: 行の定義。差分の行は「差分全体の `\r\n` を `\n` にした後、`\n` で
# 区切ったもの」だけとし、行の中に改行と見なされうる文字を残さない。単独の `\r` は
# Python の字句解析（と構文木の行番号を使う Bandit）が改行とし、ほかは `str.splitlines` が
# 改行とする。どれかが行の中にあれば、検証器・適用器・`LineMap` の行と、Python・検査器の
# 行が食い違う（隠れた文・行数の数え漏れ・行番号のずれ）。対象ファイル側の単独の `\r` は
# 適用器が拒否する（applier.py）。
_LINE_BREAK_IN_LINE = re.compile("[\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
# AL-084 / AL-082 I1: 追加行に許さない文字。タブ以外の C0・DEL・C1 の制御文字と、双方向制御文字
# （Bidi_Control: U+061C・U+200E・U+200F・U+202A〜202E・U+2066〜2069。Trojan Source の手口）
_CONTROL_IN_ADDED = re.compile(
    "[\x00-\x08\x0a-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
# AL-098 / AL-094 I1: 追加行に許さない見えない文字。一般カテゴリ Cf（幅の無い空白・結合子・
# U+FEFF・U+00AD・タグ文字等）は別に判定し、ここには Cf 以外の Default_Ignorable_Code_Point
# （Unicode の DerivedCoreProperties。ハングルの埋め字 U+115F・U+1160・U+3164・U+FFA0 は Python の
# 識別子に使える）を並べる。行頭の BOM は 1 行目に限り、宣言の検査（BOM の有無を比べる）に任せる。
_INVISIBLE_IN_ADDED = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    "\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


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


def canonical_patch_path(path: str) -> str:
    """差分のパスが正規の形であることを確かめ、そのまま返す（AL-079 / AL-076 M1）。

    検証器と適用器が同じ値を使うための唯一の関数。正規化で値が変わるパス（`./`・`//`・
    `.`・`..`・空の要素・末尾の `/`・前後の空白・バックスラッシュ・制御文字等）は、直さずに
    拒否する（直した値で判定すると、人が承認した表記と書き込み先が食い違うため）。
    """

    shown = repr(path)[:80]
    if path.startswith("/") or ".." in path.replace("\\", "/").split("/"):
        raise PatchRejected("forbidden_path", f"patch modifies forbidden path: {shown}")
    if (
        not path
        or path != path.strip()
        or "\\" in path
        or path.endswith("/")
        or any(unicodedata.category(c) in _BAD_PATH_CATEGORIES for c in path)
        or any(part in ("", ".") for part in path.split("/"))
        or posixpath.normpath(path) != path
    ):
        raise PatchRejected("non_canonical_path", f"patch uses a non-canonical path: {shown}")
    return path


def _fold(norm: str) -> str:
    """大文字小文字・互換文字を区別せず、要素の末尾の点と空白を取り除くファイルシステムで同じ
    ファイルを指す形（比較だけに使う。AL-120 再レビュー R4-N4）。

    `.lower()` だけでは `ſ`（casefold で `s`）・全角の文字（NFKC で半角）が一致せず、Windows は
    要素の末尾の `.`・空白を取り除く（`app/tests./x.py` は `app/tests/x.py`）。
    """

    return "/".join(
        unicodedata.normalize("NFKC", part).casefold().rstrip(". ") for part in norm.split("/")
    )


def _outside_allow_list(lowered: str) -> bool:
    """小文字にした（または畳み込んだ）パスが、差分で変えてよいファイルの種類の外か（R4-N1）。"""

    parts = lowered.split("/")
    name = parts[-1]
    # 隠しファイル・隠しディレクトリ（ツールの設定・フックの置き場）と、畳み込みで空になった要素
    if any(not part or part.startswith(".") for part in parts):
        return True
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem or ext not in ALLOWED_SOURCE_EXTENSIONS:
        return True
    if _FORBIDDEN_SOURCE_NAME_SHAPES.fullmatch(name):
        return True
    if any(_FORBIDDEN_DIR_SHAPES.fullmatch(part) for part in parts[:-1]):
        return True
    # AL-120 再々レビュー（N1）: invoke が読むリポジトリ直下の `tasks.py`（入れ子の `tasks.py` は
    # Celery・Django の普通のモジュールなので受け付ける）
    if len(parts) == 1 and name == "tasks.py":
        return True
    # Sphinx の設定は文書のディレクトリの下のどこでも（`docs/conf.py`・`docs/source/conf.py`）
    return name == "conf.py" and any(part in _DOC_DIR_NAMES for part in parts[:-1])


def _is_denied(norm: str) -> bool:
    """拒否の規則を、書かれたままのパスと畳み込んだパスの両方に当てる（R4-N4）。"""

    return _matches_deny_rules(norm) or _matches_deny_rules(_fold(norm))


def _outside_allowed_kinds(norm: str) -> bool:
    """許可の一覧の外か。小文字にした形と畳み込んだ形の両方が一覧の中のときだけ許す（R4-N1）。"""

    return _outside_allow_list(norm.lower()) or _outside_allow_list(_fold(norm))


def _is_forbidden(path: str) -> bool:
    """正規の形のパス（`canonical_patch_path` を通ったもの）が禁止の対象か。

    拒否の規則（`_matches_deny_rules`）に当たるか、許可の一覧（`_outside_allow_list`）の外なら
    禁止（AL-120 再レビュー R4-N1）。
    """

    norm = canonical_patch_path(path)
    return _is_denied(norm) or _outside_allowed_kinds(norm)


def _matches_deny_rules(norm: str) -> bool:
    """拒否の一覧（AL-020・AL-057・AL-086・AL-120 G5-F1）に当たるか。"""

    name = norm.rsplit("/", 1)[-1]
    if norm.startswith("/") or ".." in norm.split("/"):
        return True
    lname = name.lower()
    if lname in FORBIDDEN_NAMES:
        return True
    # AL-120（G5-F1）: テスト・CI・コンテナ・環境と依存のファイルは木のどこでも禁止する
    if any(part.lower() in FORBIDDEN_DIR_NAMES for part in norm.split("/")[:-1]):
        return True
    stem, dot, ext = lname.rpartition(".")
    if dot and ext in ("yml", "yaml") and stem in FORBIDDEN_YAML_STEMS:
        return True
    if _FORBIDDEN_NAME_SHAPES.fullmatch(lname):
        return True
    if _shadows_stdlib(norm):
        return True
    # AL-086（AL-082 I2）: 前方一致・後方一致は大文字小文字を区別しない（`Tests/`・`key.PEM`・
    # `x.PTH`・`.GitHub/` は、大文字小文字を区別しないファイルシステムでは禁止の対象と同じ）。
    # 一覧は小文字で登録している（試験で確認）。再現テストは AL-045 から区別していない。
    lowered = norm.lower()
    if lowered.startswith(FORBIDDEN_PREFIXES) or lowered.startswith(_CASE_INSENSITIVE_PREFIXES):
        return True
    return lowered.endswith(FORBIDDEN_SUFFIXES)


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


def _checked_path(path: str) -> str:
    # 正規の形でなければ canonical_patch_path が拒否する。許可の一覧は _check_allowed_kinds で見る
    if _is_denied(canonical_patch_path(path)):
        raise PatchRejected("forbidden_path", f"patch modifies forbidden path: {path}")
    return path


def _check_allowed_kinds(parsed: tuple[FilePatch, ...]) -> None:
    """変えるファイルが全て許可の一覧の中か（AL-120 再レビュー R4-N1）。

    解析と内容の検査（宣言・禁止語等）の後に見る。拒否の規則（解析のときに forbidden_path）とは
    別の最後の関門で、どちらの順でも差分は拒否される。後に置くのは、内容の検査の理由（例:
    拡張子の無いファイルに宣言を足す差分の宣言の拒否）を従来どおり返すため。
    """

    for fp in parsed:
        if _outside_allowed_kinds(fp.path):
            raise PatchRejected(
                "forbidden_path", f"patch modifies a file kind that is not allowed: {fp.path}"
            )


@dataclass(frozen=True)
class Hunk:
    """1 つのハンク。`lines` は先頭記号付き（' '・'-'・'+'）で、行数は @@ の値と一致する。"""

    old_start: int
    old_len: int
    new_start: int
    new_len: int
    lines: tuple[str, ...]
    old_no_newline: bool
    new_no_newline: bool


@dataclass(frozen=True)
class FilePatch:
    path: str  # canonical_patch_path を通った値。適用器はこの値へ書く
    hunks: tuple[Hunk, ...]


def _diff_git_path(line: str) -> str:
    """`diff --git a/X b/X` の X。両側が同じ X でなければ拒否する。"""

    if line.startswith(_DIFF_GIT_PREFIX):
        rest = line[len(_DIFF_GIT_PREFIX) :]
        half, odd = divmod(len(rest) - 3, 2)
        if half > 0 and not odd and rest[half : half + 3] == " b/" and rest[:half] == rest[-half:]:
            return _checked_path(rest[:half])
    m = _LOOSE_DIFF_GIT.match(line)
    if m and m.group(1) != m.group(2):
        raise PatchRejected("rename_not_allowed", "file rename/move is not allowed")
    raise PatchRejected("malformed_header", f"malformed file header: {line[:80]!r}")


def _file_header_path(line: str) -> str:
    """`--- a/X` / `+++ b/X` の X。`/dev/null`（追加・削除）は拒否する。"""

    value = line[4:]
    if value == "/dev/null":
        raise PatchRejected("add_delete_not_allowed", "file add/delete is not allowed")
    side = "a/" if line.startswith("--- ") else "b/"
    if not value.startswith(side):
        raise PatchRejected("malformed_header", f"malformed file header: {line[:80]!r}")
    return _checked_path(value[2:])


class _Lines:
    def __init__(self, diff_text: str) -> None:
        lines = diff_text.replace("\r\n", "\n").split("\n")
        while lines and lines[-1] == "":
            lines.pop()  # 末尾の空行だけは読み飛ばす
        self.lines = lines
        self.i = 0

    def peek(self) -> str | None:
        return self.lines[self.i] if self.i < len(self.lines) else None


def _bad_hunk(message: str) -> PatchRejected:
    return PatchRejected("malformed_hunk", message)


def _check_line_breaks(line: str) -> None:
    """ハンクの見出し・本文の行に、改行と見なされうる文字が残っていれば拒否する（AL-084）。

    検証器・適用器・`LineMap` は同じ解析器を通るので、3 つとも同じ行の定義になる。
    """

    if _LINE_BREAK_IN_LINE.search(line):
        raise PatchRejected(
            "line_break_in_line",
            f"patch line contains a line-break character: {line[:40]!r}",
        )


def _parse_hunk(src: _Lines, header: str, check_added: Callable[[str, int], None] | None) -> Hunk:
    _check_line_breaks(header)
    m = _HUNK_HEADER.fullmatch(header)
    if not m:
        raise _bad_hunk(f"malformed hunk header: {header[:80]!r}")
    old_start, new_start = int(m.group(1)), int(m.group(3))
    old_len = int(m.group(2)) if m.group(2) is not None else 1
    new_len = int(m.group(4)) if m.group(4) is not None else 1
    if not (old_len or new_len) or (old_len and not old_start) or (new_len and not new_start):
        raise _bad_hunk(f"malformed hunk header: {header[:80]!r}")
    body: list[str] = []
    new_at = new_start - 1 if new_len else new_start  # 新しい側の 0 起点の開始位置
    old_seen = new_seen = 0
    old_nonl = new_nonl = False
    after_marker = False

    def marker() -> None:
        nonlocal old_nonl, new_nonl, after_marker
        if not body or after_marker:
            raise _bad_hunk("misplaced 'No newline' marker")
        last = body[-1][:1]
        if last == "+":
            new_nonl = True
        else:
            old_nonl = True
            new_nonl = new_nonl or last == " "
        after_marker = True

    # 本文の範囲は @@ の行数だけで決める。範囲内の行は先頭が `+++`/`---` でも本文として数え、
    # 追加行は禁止語を検査する（AL-076 M2）。
    while old_seen < old_len or new_seen < new_len:
        line = src.peek()
        if line is None:
            raise _bad_hunk("hunk body is shorter than its header")
        src.i += 1
        _check_line_breaks(line)
        if line == NO_NEWLINE_MARKER:
            marker()
            continue
        tag = line[:1]
        if tag == " " and old_seen < old_len and new_seen < new_len:
            old_seen += 1
            new_seen += 1
        elif tag == "-" and old_seen < old_len:
            old_seen += 1
        elif tag == "+" and new_seen < new_len:
            new_seen += 1
            if check_added is not None:
                check_added(line, new_at + new_seen)  # 新しい側の行番号（1 起点）
        else:
            raise _bad_hunk(f"hunk body does not match its header: {line[:40]!r}")
        if (old_nonl and tag in " -") or (new_nonl and tag in " +"):
            raise _bad_hunk("line after a 'No newline' marker")
        after_marker = False
        body.append(line)
    if src.peek() == NO_NEWLINE_MARKER:
        src.i += 1
        marker()
    return Hunk(old_start, old_len, new_start, new_len, tuple(body), old_nonl, new_nonl)


def _parse_file(src: _Lines, check_added: Callable[[str, int], None] | None) -> FilePatch:
    path = _diff_git_path(src.lines[src.i])
    src.i += 1
    # 拡張ヘッダーは index 行（任意・1 回）だけを認める（モードの変更等は適用器が当てない）
    seen_index = False
    while (meta := src.peek()) is not None and not meta.startswith(("--- ", "+++ ", "@@", "diff ")):
        if _RENAME.match(meta):
            raise PatchRejected("rename_not_allowed", "file rename/copy is not allowed")
        if _NEWFILE.match(meta):
            raise PatchRejected("add_delete_not_allowed", "file add/delete is not allowed")
        if seen_index or not _INDEX.fullmatch(meta):
            raise PatchRejected("malformed_header", f"unsupported header line: {meta[:40]!r}")
        seen_index = True
        src.i += 1
    names: list[str] = []
    for marker in ("--- ", "+++ "):
        nxt = src.peek()
        if nxt is not None and nxt.startswith(marker):
            names.append(_file_header_path(nxt))
            src.i += 1
    nxt = src.peek()
    if not names and (nxt is None or nxt.startswith("diff ")):
        raise PatchRejected("no_hunks", f"{path}: no hunks")
    # `diff --git`・`---`・`+++` の 3 つが同じファイルを指すこと（AL-076 M1）
    if names != [path, path]:
        raise PatchRejected("malformed_header", f"{path}: '---'/'+++' lines must name the file")
    hunks: list[Hunk] = []
    old_end = delta = 0
    while (nxt := src.peek()) is not None and nxt.startswith("@@"):
        if hunks and (hunks[-1].old_no_newline or hunks[-1].new_no_newline):
            raise _bad_hunk("hunk after a 'No newline' marker")
        src.i += 1
        hk = _parse_hunk(src, nxt, check_added)
        # 0 起点の開始位置。行数 0 の側は「その行の後ろ」を指す（git と同じ）
        old_at = hk.old_start - 1 if hk.old_len else hk.old_start
        new_at = hk.new_start - 1 if hk.new_len else hk.new_start
        if old_at < old_end or new_at != old_at + delta:
            raise _bad_hunk(f"{path}: hunks overlap, are out of order or are misnumbered")
        old_end = old_at + hk.old_len
        delta += hk.new_len - hk.old_len
        hunks.append(hk)
    if not hunks:
        raise PatchRejected("no_hunks", f"{path}: no hunks")
    if nxt is not None and not nxt.startswith("diff "):
        raise _bad_hunk(f"unexpected line after hunk: {nxt[:40]!r}")
    return FilePatch(path, tuple(hunks))


def _parse(diff_text: str, check_added: Callable[[str, int], None] | None) -> tuple[FilePatch, ...]:
    src = _Lines(diff_text)
    while src.peek() == "":
        src.i += 1  # 先頭の空行
    files: list[FilePatch] = []
    while (line := src.peek()) is not None:
        if not line.startswith("diff "):
            if line.startswith(("--- ", "+++ ")):
                _file_header_path(line)  # 禁止パスなら forbidden_path を優先して返す
            raise PatchRejected("malformed_header", f"expected a 'diff --git' line: {line[:40]!r}")
        files.append(_parse_file(src, check_added))
    return tuple(files)


def parse_patch(diff_text: str) -> tuple[FilePatch, ...]:
    """差分を解析する（適用器・行の対応が使う）。形とパスの検査は validate_patch と同じ。"""

    parsed = _parse(diff_text, None)
    _check_allowed_kinds(parsed)
    return parsed


def _has_invisible(text: str) -> bool:
    """見えない文字（Cf と Default_Ignorable_Code_Point）を含むか（AL-098 / AL-094 I1）。"""

    if text.isascii():
        return False
    return bool(_INVISIBLE_IN_ADDED.search(text)) or any(
        unicodedata.category(c) == "Cf" for c in text
    )


def _check_added_line(line: str, new_lineno: int) -> None:
    if _CONTROL_IN_ADDED.search(line):  # AL-084 / AL-082 I1
        raise PatchRejected(
            "control_character", f"added line contains a control character: {line[:40]!r}"
        )
    body = line[1:]
    if new_lineno == 1 and body.startswith(BOM):
        body = body[len(BOM) :]  # 1 行目の先頭の BOM は宣言の検査が BOM の有無を比べる
    if _has_invisible(body):
        raise PatchRejected(
            "invisible_character",
            f"added line contains an invisible or format character: {line[:40]!r}",
        )
    # AL-084 / AL-082 F3: Python は識別子を NFKC で正規化する（全角の `ｍｏｄｕｌｅｓ` は
    # `modules`）。正規化した行と元の行の両方を照合する（正規化で語の境界が消える形が
    # あるため、元の行も残す）
    if _TEST_WEAKENING.search(line) or _TEST_WEAKENING.search(unicodedata.normalize("NFKC", line)):
        raise PatchRejected("test_weakening", "patch appears to weaken tests/checks")


# 差分に見えない行（ハンクの外の変わらない行）の代わりに当てはめる行の種類。宣言の効き方は、行が
# 宣言の形か・空行かコメントか・それ以外かだけで決まる
_UNKNOWN_KINDS = ("x = 0", "#", "# coding: latin-1")


@dataclass
class _Head:
    """差分の前後の 1・2 行目。値は行の内容（str）か、差分に見えない元の行の番号（int）。

    ハンクの外の行は変わらないので、前後で同じ番号（同じ「見えない行」）になる。
    """

    old: dict[int, str | int]
    new: dict[int, str | int]
    changes: list[tuple[str, int]]  # 1・2 行目に当たる追加行・削除行（行, その側の行番号）


def _head(fp: FilePatch) -> _Head:
    limit = DECLARATION_LINES
    head = _Head({}, {}, [])
    old_pos = new_pos = 1  # 次に並べる行番号（1 起点）

    def unchanged(value: str | int) -> None:
        nonlocal old_pos, new_pos
        head.old[old_pos] = head.new[new_pos] = value
        old_pos += 1
        new_pos += 1

    for hk in fp.hunks:
        if old_pos > limit and new_pos > limit:
            break
        old_at = hk.old_start - 1 if hk.old_len else hk.old_start
        while old_pos <= old_at and (old_pos <= limit or new_pos <= limit):
            unchanged(old_pos)
        old_pos, new_pos = old_at + 1, (hk.new_start - 1 if hk.new_len else hk.new_start) + 1
        for ln in hk.lines:
            tag, text = ln[:1], ln[1:]
            if tag == " ":
                unchanged(text)
            elif tag == "-":
                head.old[old_pos] = text
                if old_pos <= limit:
                    head.changes.append((text, old_pos))
                old_pos += 1
            else:
                head.new[new_pos] = text
                if new_pos <= limit:
                    head.changes.append((text, new_pos))
                new_pos += 1
    while old_pos <= limit or new_pos <= limit:
        unchanged(old_pos)  # 最後のハンクの後ろの行（ファイルの終わりかもしれない）
    return head


def _strip_bom(text: str, lineno: int) -> str:
    return text[len(BOM) :] if lineno == 1 and text.startswith(BOM) else text


def _check_declarations(fp: FilePatch) -> None:
    """符号化の宣言（PEP 263）を足す・消す・変える差分を拒否する（AL-098 / AL-094 F1）。

    差分から見える行だけで判定する。
    1. 1・2 行目に当たる追加行・削除行が宣言の形なら、効くかどうかに依らず拒否する。
    2. 1・2 行目に当たる追加行・削除行があれば、前後の宣言の状態（宣言の形の行・効いている宣言・
       BOM）を比べる。見えない行は「コードの行」として比べ、見える 1・2 行目に宣言の形の行か BOM が
       あれば、見えない行がどの種類（コード・コメント・宣言）でも状態が変わらないことを求める。
    見えない行だけが関わる形（文脈の無い差分で先頭に行を足し、元の 1 行目が見えない等）は、
    適用器がファイル全体で同じ比較をやり直して拒否する。
    """

    head = _head(fp)
    if not head.changes:
        return  # 1・2 行目は前後で同じ行
    reject = PatchRejected(
        "encoding_declaration",
        f"{fp.path}: patch adds, removes or changes an encoding declaration (PEP 263)",
    )
    if any(is_declaration_line(_strip_bom(text, n)) for text, n in head.changes):
        raise reject
    rows = range(1, DECLARATION_LINES + 1)
    shown = [(n, v) for side in (head.old, head.new) for n in rows if isinstance(v := side[n], str)]
    risky = any(
        (n == 1 and v.startswith(BOM)) or is_declaration_line(_strip_bom(v, n)) for n, v in shown
    )
    hidden = sorted(
        {v for side in (head.old, head.new) for n in rows if isinstance(v := side[n], int)}
    )
    kinds = (
        product(_UNKNOWN_KINDS, repeat=len(hidden))
        if risky
        else [(_UNKNOWN_KINDS[0],) * len(hidden)]
    )
    for chosen in kinds:
        fill = dict(zip(hidden, chosen, strict=True))
        before, after = (
            declaration_state(*(v if isinstance(v := side[n], str) else fill[v] for n in rows))
            for side in (head.old, head.new)
        )
        if before != after:
            raise reject


def validate_patch(
    diff_text: str,
    *,
    max_changed_lines: int = DEFAULT_MAX_CHANGED_LINES,
    max_files: int = DEFAULT_MAX_FILES,
) -> PatchSummary:
    if not diff_text.strip():
        raise PatchRejected("empty_patch", "patch is empty")
    parsed = _parse(diff_text, _check_added_line)
    for fp in parsed:
        _check_declarations(fp)
    _check_allowed_kinds(parsed)
    files = [fp.path for fp in parsed]
    added = sum(ln[:1] == "+" for fp in parsed for hk in fp.hunks for ln in hk.lines)
    removed = sum(ln[:1] == "-" for fp in parsed for hk in fp.hunks for ln in hk.lines)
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
