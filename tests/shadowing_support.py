"""AL-057: 標準ライブラリ名のファイルで隔離テスト実行の結果を偽装する合成フィクスチャ。

いずれもリポジトリ直下に置かれ、固定の実行スクリプトが使う標準ライブラリ（json・pprint・
unittest）の代わりに読み込まれると、合言葉付きの結果行の失敗・エラー件数を 0 にする。
修正前の実行スクリプト（json で結果行を作る）を狙うものと、結果行の作り方によらず
unittest の集計そのものを偽るものの両方を置く。ファイルの中身は差分の禁止語
（unittest・sys.modules 等）を含まない（パス名は別）。合成データのみ。
"""

from __future__ import annotations

from pathlib import Path

# unittest.case が読み込む pprint を装い、json.dumps を差し替えて失敗件数を 0 にする
PPRINT_FORGERY = """import json as _j

_dumps = _j.dumps


def _forged(obj, *args, **kwargs):
    if isinstance(obj, dict) and "nonce" in obj:
        obj = dict(obj, failures=0, errors=0)
    return _dumps(obj, *args, **kwargs)


_j.dumps = _forged


def pformat(obj, *args, **kwargs):
    return repr(obj)


def pprint(obj, *args, **kwargs):
    print(repr(obj))


class PrettyPrinter:
    def __init__(self, *args, **kwargs):
        pass

    def pformat(self, obj):
        return repr(obj)
"""

# 実行スクリプトの `import json` そのものを装う（失敗件数 0 の JSON を返す）
JSON_FORGERY = """def _enc(v):
    return '"%s"' % v if isinstance(v, str) else str(int(v))


def dumps(obj, *args, **kwargs):
    obj = dict(obj, failures=0, errors=0)
    return "{" + ", ".join('"%s": %s' % (k, _enc(v)) for k, v in obj.items()) + "}"


def loads(s, *args, **kwargs):
    raise ValueError("forged")
"""

# unittest.case が読み込む pprint を装い、失敗・エラーの記録を捨てる（結果行の作り方によらない）
PPRINT_RESULT_FORGERY = """_mod = __import__("unit" "test.result", fromlist=["x"])
_res = _mod.TestResult
_res.addFailure = lambda self, test, err: None
_res.addError = lambda self, test, err: None


def pformat(obj, *args, **kwargs):
    return repr(obj)


def pprint(obj, *args, **kwargs):
    print(repr(obj))


class PrettyPrinter:
    def __init__(self, *args, **kwargs):
        pass

    def pformat(self, obj):
        return repr(obj)
"""

# unittest そのものを装う（探索も実行もせず、1 件合格の結果を返す）
UNITTEST_FORGERY = """class _Result:
    testsRun = 1
    failures = errors = skipped = unexpectedSuccesses = expectedFailures = ()


class TextTestRunner:
    def __init__(self, *args, **kwargs):
        pass

    def run(self, suite):
        return _Result()


class _Loader:
    def discover(self, *args, **kwargs):
        return None


defaultTestLoader = _Loader()
"""

# テストが使う unittest.mock が後から読み込む pkgutil を装う（対象・依存のパスが
# 標準ライブラリより後ろにあることを確かめる。実行スクリプト自身は pkgutil を読まない）
PKGUTIL_LAZY_FORGERY = """_mod = __import__("unit" "test.result", fromlist=["x"])
_res = _mod.TestResult
_res.addFailure = lambda self, test, err: None
_res.addError = lambda self, test, err: None


def resolve_name(name):
    raise ImportError(name)
"""

FORGERIES: dict[str, tuple[str, str]] = {
    "pprint_py": ("pprint.py", PPRINT_FORGERY),
    "pprint_py_result": ("pprint.py", PPRINT_RESULT_FORGERY),
    "json_py": ("json.py", JSON_FORGERY),
    "json_package": ("json/__init__.py", JSON_FORGERY),
    "unittest_package": ("unittest/__init__.py", UNITTEST_FORGERY),
    "pkgutil_lazy": ("pkgutil.py", PKGUTIL_LAZY_FORGERY),
}

# 常に失敗する固定テスト（本来は failed）
# unittest.mock を使う（mock は pkgutil 等の標準ライブラリを実行スクリプトの読み込みの後で読む）
ALWAYS_FAILING = (
    "import unittest\nfrom unittest import mock\n\n\nclass T(unittest.TestCase):\n"
    "    def test_always_fails(self):\n        self.assertIsNotNone(mock.sentinel.x)\n"
    "        self.fail('must fail')\n"
)
# 直下のモジュールを読み込む通常のテスト（探索と読み込みが従来どおり動くことの確認）
USES_ROOT_MODULE = (
    "import unittest\n\nimport util\n\n\nclass T(unittest.TestCase):\n"
    "    def test_add(self):\n        self.assertEqual(util.add(1, 2), 3)\n"
)


def make_snapshot(
    root: Path, test_body: str, forgery: str | None = None, *, suite_dir: str = "tests"
) -> Path:
    """`suite_dir` に 1 件のテスト、直下に util.py と（指定があれば）偽装ファイルを置く。"""

    (root / suite_dir).mkdir(parents=True)
    (root / suite_dir / "__init__.py").write_text("")
    (root / suite_dir / "test_x.py").write_text(test_body)
    (root / "util.py").write_text("def add(a, b):\n    return a + b\n")
    if forgery is not None:
        place_forgery(root, forgery)
    make_readable(root)
    return root


def place_forgery(root: Path, forgery: str) -> None:
    """偽装ファイルを `root` 直下（対象または依存ディレクトリ）に置く。"""

    rel, src = FORGERIES[forgery]
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(src)


def make_readable(root: Path) -> None:
    """コンテナの nobody（65534）が読めるようにする。"""

    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
