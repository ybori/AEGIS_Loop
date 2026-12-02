"""コードの地図（関数・入口・危険な呼び出し・呼び出しの関係）の抽出（AL-048 / ADR-021 §K）。

隔離コンテナ内で ``python3 -I -B analyzer.py /input`` として実行する（ADR-018 の
wrapper_sinks と同じ実行方式・同じ固定イメージ・同じ隔離条件）。対象コードは ``ast`` で
構文解析するだけで import・実行しない。標準ライブラリのみを使い、Python 3.12 でも動く。
単独のファイルとして動く（同じパッケージの他のモジュールを import しない。``-I`` では
スクリプトのディレクトリが sys.path に入らないため）。

出力（標準出力の JSON）は「事実」だけ: モジュール・クラス・関数（位置と大きさ）、import の別名、
入口（Web のルート・ビュー・GraphQL リゾルバー・タスク・CLI・LLM のツール関数など）、
危険な呼び出し（版付きの一覧 ``CATALOG_VERSION``）、呼び出しの関係（解決できたもの）と
解決できなかった呼び出しの数。**コードの本文は出力しない**（位置と識別子だけ）。
経路の切り出し（スライス）はホスト側で、検証済みのこの出力から行う（``slicer.py``）。
ホスト側はこの出力を信頼しない入力として厳格に検証する（``model.py``）。

識別子は ASCII の識別子だけを出す（それ以外の名前・パスの関数やファイルは出力せず、数だけ数える）。
決定的（ファイル・関数を名前順・行順に処理）で、件数・サイズ・時間に上限がある。
"""

from __future__ import annotations

import ast
import json
import keyword
import os
import re
import sys
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FORMAT_VERSION = 1
# 危険な呼び出し・入口の判定規則の版。規則を変えたら上げる（記憶の再利用判定に使う）。
# v2（AL-062）: try/except の代替 import の別名でも危険な呼び出しを判定する。種の指定できる
# 乱数生成器の作成（random.Random・numpy.random.RandomState・numpy.random.default_rng）を加える。
CATALOG_VERSION = "codemap-catalog-v2"

# --- 上限（決定的・有界） --------------------------------------------------------------
MAX_FILES = 20_000
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_FUNCTIONS = 200_000
MAX_CLASSES = 100_000
MAX_CALLS = 1_000_000
MAX_SINKS = 200_000
MAX_ENTRIES = 100_000
MAX_IMPORTS_PER_MODULE = 2_000
MAX_LINES = 1_000_000  # 1 ファイルの行数上限（行番号の上限としてもホストが検証する）
MAX_DOTTED_PARTS = 8
TIME_LIMIT_SECONDS = 240.0
MAX_AST_DEPTH = 400  # これより深い入れ子のファイルは解析しない（再帰の暴走を避ける）

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
_PATH_RE = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}(?:/[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}){0,31}$"
)

# --- 入口の種類 -------------------------------------------------------------------------
ENTRY_KINDS = frozenset(
    {
        "http-route",  # @app.route / @router.get / aiohttp RouteTableDef など
        "url-pattern",  # Django path()/re_path()/url()、add_url_rule、Starlette Route などで登録
        "class-view",  # Django/DRF/Flask MethodView/Starlette HTTPEndpoint/aiohttp View のメソッド
        "request-handler",  # 第 1 引数が request の関数（Django の関数ビューなど、推定）
        "http-handler",  # BaseHTTPRequestHandler の do_GET など
        "graphql-resolver",  # graphene resolve_*/mutate、ariadne @x.field、strawberry
        "task",  # Celery @app.task / @shared_task、dramatiq @actor
        "cli",  # click/typer、argparse を使う関数、__main__ から呼ばれる関数
        "wsgi-asgi",  # (environ, start_response) / (scope, receive, send)
        "llm-tool",  # @tool / @function_tool / @mcp.tool / FunctionTool.from_defaults など
    }
)

# --- 危険な呼び出しの種類（クラス）と優先度の段（1 が高い） ------------------------------
SINK_TIERS: dict[str, int] = {
    "command": 1,
    "code-eval": 1,
    "sql": 1,
    "deserialization": 1,
    "template": 1,
    "xml": 1,
    "ldap": 1,
    "archive": 1,
    "ssrf": 2,
    "redirect": 2,
    "file": 2,
    "html-output": 2,
    "path-join": 3,
    "weak-crypto": 3,
    "insecure-random": 3,
    "jwt": 3,
    "config": 3,
}
SINK_KINDS = frozenset(SINK_TIERS)

# 出力に現れる固定の語（ホスト側の検証で使う）
ENTRY_HOWS = frozenset(
    {
        "route-decorator",
        "drf-action",
        "task-decorator",
        "cli-decorator",
        "tool-decorator",
        "field-decorator",
        "strawberry",
        "request-param",
        "wsgi-signature",
        "asgi-signature",
        "argparse",
        "main-name",
        "main-block",
        "view-base",
        "do-method",
        "handler-base",
        "graphene-name",
        "url-register",
        "tool-register",
    }
)
CALL_HOWS = frozenset({"exact", "name"})
TRUNCATION_REASONS = frozenset(
    {
        "file_limit",
        "byte_limit",
        "time_limit",
        "function_limit",
        "class_limit",
        "call_limit",
        "sink_limit",
        "entry_limit",
        "import_limit",
    }
)
SKIP_REASONS = frozenset(
    {
        "unsupported_path",
        "unreadable",
        "file_too_large",
        "syntax_error",
        "too_deep",
        "too_many_lines",
    }
)


def _names(kind: str, *names: str) -> dict[str, str]:
    return dict.fromkeys(names, kind)


# 完全修飾名（import の別名を解決した後の名前）→ 種類
QUALIFIED_SINKS: dict[str, str] = {
    **_names(
        "command",
        "os.system",
        "os.popen",
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnlpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "os.posix_spawn",
        "os.posix_spawnp",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "commands.getoutput",
        "commands.getstatusoutput",
        "pty.spawn",
        "asyncio.create_subprocess_shell",
        "asyncio.create_subprocess_exec",
        "pexpect.spawn",
        "pexpect.run",
        "platform.popen",
    ),
    **_names(
        "code-eval",
        "eval",
        "exec",
        "compile",
        "__import__",
        "builtins.eval",
        "builtins.exec",
        "builtins.compile",
        "importlib.import_module",
        "runpy.run_path",
        "runpy.run_module",
        "numexpr.evaluate",
        "sympy.sympify",
        "pandas.eval",
    ),
    **_names(
        "sql",
        "sqlalchemy.text",
        "sqlalchemy.sql.text",
        "sqlalchemy.sql.expression.text",
        "pandas.read_sql",
        "pandas.read_sql_query",
        "django.db.models.expressions.RawSQL",
        "django.db.models.RawSQL",
    ),
    **_names(
        "deserialization",
        "pickle.load",
        "pickle.loads",
        "pickle.Unpickler",
        "cPickle.load",
        "cPickle.loads",
        "_pickle.load",
        "_pickle.loads",
        "dill.load",
        "dill.loads",
        "cloudpickle.load",
        "cloudpickle.loads",
        "joblib.load",
        "torch.load",
        "numpy.load",
        "shelve.open",
        "marshal.load",
        "marshal.loads",
        "jsonpickle.decode",
        "jsonpickle.loads",
        "pandas.read_pickle",
        "yaml.load",
        "yaml.load_all",
        "yaml.unsafe_load",
        "yaml.unsafe_load_all",
        "yaml.full_load",
        "yaml.full_load_all",
    ),
    **_names(
        "template",
        "jinja2.Template",
        "jinja2.Environment.from_string",
        "flask.render_template_string",
        "mako.template.Template",
        "django.template.Template",
        "tornado.template.Template",
    ),
    **_names(
        "xml",
        "xml.etree.ElementTree.parse",
        "xml.etree.ElementTree.fromstring",
        "xml.etree.ElementTree.XML",
        "xml.etree.ElementTree.iterparse",
        "xml.etree.ElementTree.XMLParser",
        "xml.etree.cElementTree.parse",
        "xml.etree.cElementTree.fromstring",
        "xml.etree.cElementTree.XML",
        "xml.etree.cElementTree.iterparse",
        "xml.dom.minidom.parse",
        "xml.dom.minidom.parseString",
        "xml.dom.pulldom.parse",
        "xml.dom.pulldom.parseString",
        "xml.sax.parse",
        "xml.sax.parseString",
        "xml.sax.make_parser",
        "lxml.etree.parse",
        "lxml.etree.fromstring",
        "lxml.etree.XML",
        "lxml.etree.XMLParser",
        "lxml.etree.iterparse",
        "lxml.objectify.parse",
        "lxml.objectify.fromstring",
    ),
    **_names("archive", "shutil.unpack_archive"),
    **_names(
        "ssrf",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.patch",
        "requests.delete",
        "requests.head",
        "requests.options",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.patch",
        "httpx.delete",
        "httpx.head",
        "httpx.options",
        "httpx.request",
        "httpx.stream",
        "urllib.request.urlopen",
        "urllib.request.Request",
        "urllib.request.urlretrieve",
        "urllib.urlopen",
        "urllib2.urlopen",
        "urllib2.Request",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
        "socket.create_connection",
        "aiohttp.request",
        "ftplib.FTP",
        "smtplib.SMTP",
    ),
    **_names(
        "redirect",
        "flask.redirect",
        "werkzeug.utils.redirect",
        "django.shortcuts.redirect",
        "django.http.HttpResponseRedirect",
        "django.http.HttpResponsePermanentRedirect",
        "django.http.response.HttpResponseRedirect",
        "starlette.responses.RedirectResponse",
        "fastapi.responses.RedirectResponse",
        "aiohttp.web.HTTPFound",
        "aiohttp.web.HTTPSeeOther",
        "aiohttp.web.HTTPTemporaryRedirect",
    ),
    **_names(
        "file",
        "open",
        "io.open",
        "codecs.open",
        "os.open",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.rename",
        "os.replace",
        "os.listdir",
        "os.scandir",
        "shutil.rmtree",
        "shutil.copy",
        "shutil.copyfile",
        "shutil.copytree",
        "shutil.move",
        "flask.send_file",
        "flask.send_from_directory",
        "django.http.FileResponse",
        "starlette.responses.FileResponse",
        "fastapi.responses.FileResponse",
        "aiohttp.web.FileResponse",
        "pathlib.Path",
    ),
    **_names(
        "html-output",
        "flask.make_response",
        "flask.Markup",
        "markupsafe.Markup",
        "django.http.HttpResponse",
        "django.utils.safestring.mark_safe",
        "django.utils.html.format_html",
        "starlette.responses.HTMLResponse",
        "fastapi.responses.HTMLResponse",
        "aiohttp.web.Response",
    ),
    **_names("path-join", "os.path.join", "posixpath.join", "ntpath.join"),
    **_names(
        "weak-crypto",
        "hashlib.md5",
        "hashlib.sha1",
        "hashlib.new",
        "Crypto.Cipher.DES.new",
        "Crypto.Cipher.ARC4.new",
        "Crypto.Cipher.Blowfish.new",
        "Cryptodome.Cipher.DES.new",
        "Cryptodome.Cipher.ARC4.new",
    ),
    **_names(
        "insecure-random",
        "random.random",
        "random.randint",
        "random.randrange",
        "random.choice",
        "random.choices",
        "random.shuffle",
        "random.sample",
        "random.getrandbits",
        "random.uniform",
        "random.seed",
        "numpy.random.shuffle",
        "numpy.random.seed",
        "numpy.random.randint",
        "numpy.random.choice",
        "numpy.random.permutation",
        # 種を指定できる乱数生成器の作成（予測可能な乱数。AL-062）
        "random.Random",
        "numpy.random.RandomState",
        "numpy.random.default_rng",
    ),
    **_names("jwt", "jwt.decode", "jose.jwt.decode", "jwt.api_jwt.decode"),
}

# 受け手が分からないメソッド呼び出し（``cursor.execute(...)``）→ (種類, 必要な import の接頭辞)。
# 接頭辞が空でなければ、そのモジュールがそのどれかを import している場合だけ数える。
METHOD_SINKS: dict[str, tuple[str, tuple[str, ...]]] = {
    "execute": ("sql", ()),
    "executemany": ("sql", ()),
    "executescript": ("sql", ()),
    "execute_statement": ("sql", ()),
    "raw": ("sql", ("django",)),
    "extra": ("sql", ("django",)),
    "mogrify": ("sql", ()),
    "from_string": ("template", ()),
    "render_template_string": ("template", ()),
    "recv_pyobj": ("deserialization", ()),
    "exec_command": ("command", ("paramiko",)),
    "search_s": ("ldap", ()),
    "search_st": ("ldap", ()),
    "search_ext": ("ldap", ("ldap",)),
    "search_ext_s": ("ldap", ()),
    "search": ("ldap", ("ldap", "ldap3")),
    "extractall": ("archive", ()),
    "extract": ("archive", ("tarfile", "zipfile")),
    "send_file": ("file", ()),
    "parseString": ("xml", ("xml", "lxml")),
}

# 受け手が分からないメソッド呼び出しを「同名のメソッドがプロジェクトに 1 つだけ」で解決しない名前
_COMMON_METHOD_NAMES = frozenset(
    {
        "get",
        "set",
        "put",
        "post",
        "run",
        "call",
        "add",
        "update",
        "delete",
        "remove",
        "close",
        "open",
        "read",
        "write",
        "send",
        "save",
        "load",
        "start",
        "stop",
        "append",
        "extend",
        "pop",
        "items",
        "keys",
        "values",
        "copy",
        "clear",
        "format",
        "join",
        "split",
        "strip",
        "encode",
        "decode",
        "lower",
        "upper",
        "replace",
        "filter",
        "all",
        "first",
        "count",
        "exists",
        "create",
        "render",
        "process",
        "handle",
        "execute",
        "parse",
        "validate",
        "init",
        "setup",
        "reset",
        "next",
        "find",
        "match",
        "search",
        "sort",
        "index",
        "insert",
        "flush",
        "commit",
        "rollback",
        "info",
        "debug",
        "warning",
        "error",
        "exception",
        "log",
    }
)

# 入口とみなすデコレーター（最後の名前）
_ROUTE_DECORATORS = frozenset(
    {
        "route",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "websocket",
        "api_route",
        "view",
        "websocket_route",
    }
)
_TASK_DECORATORS = frozenset({"task", "shared_task", "actor", "periodic_task"})
_CLI_DECORATORS = frozenset({"command", "group", "callback"})
_TOOL_DECORATORS = frozenset(
    {
        "tool",
        "function_tool",
        "kernel_function",
        "ai_function",
        "llm_tool",
        "call_tool",
        "resource",
        "prompt",
    }
)
# ツールとして関数を登録する呼び出し（最後の名前）と、関数を渡すキーワード
_TOOL_REGISTER_CALLS = frozenset(
    {"from_defaults", "from_function", "Tool", "StructuredTool", "FunctionTool", "add_tool"}
)
_TOOL_REGISTER_KEYWORDS = frozenset({"fn", "func", "function", "coroutine", "handler"})
# URL 登録の呼び出し（最後の名前）と、ビュー関数を渡すキーワード
_URL_REGISTER_CALLS = frozenset(
    {
        "path",
        "re_path",
        "url",
        "Route",
        "WebSocketRoute",
        "add_url_rule",
        "add_api_route",
        "add_api_websocket_route",
        "add_route",
        "add_get",
        "add_post",
        "add_put",
        "add_patch",
        "add_delete",
        "add_view",
        "register",
    }
)
_URL_REGISTER_KEYWORDS = frozenset({"view", "view_func", "endpoint", "handler", "viewset"})
_HTTP_METHOD_NAMES = frozenset(
    {
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "trace",
        "dispatch",
        # DRF の viewset / 汎用ビュー
        "list",
        "create",
        "retrieve",
        "update",
        "partial_update",
        "destroy",
        "perform_create",
        "perform_update",
        "perform_destroy",
        "get_queryset",
        "get_object",
        "get_context_data",
        "form_valid",
        "post_save",
        # aiohttp / tornado
        "on_message",
        "prepare",
    }
)
_VIEW_BASES = frozenset(
    {
        "View",
        "APIView",
        "GenericAPIView",
        "ViewSet",
        "ModelViewSet",
        "GenericViewSet",
        "ReadOnlyModelViewSet",
        "ViewSetMixin",
        "TemplateView",
        "FormView",
        "ListView",
        "DetailView",
        "CreateView",
        "UpdateView",
        "DeleteView",
        "RedirectView",
        "MethodView",
        "HTTPEndpoint",
        "WebSocketEndpoint",
        "RequestHandler",
        "WebSocketHandler",
        "Resource",
        "ListAPIView",
        "RetrieveAPIView",
        "CreateAPIView",
        "UpdateAPIView",
        "DestroyAPIView",
        "ListCreateAPIView",
        "RetrieveUpdateAPIView",
        "RetrieveUpdateDestroyAPIView",
    }
)
_HTTP_HANDLER_BASES = frozenset(
    {"BaseHTTPRequestHandler", "SimpleHTTPRequestHandler", "CGIHTTPRequestHandler"}
)
_GRAPHQL_BASES = frozenset({"ObjectType", "Mutation", "Interface", "ClientIDMutation"})
_SECRET_NAME_RE = re.compile(
    r"(?i)(secret|passw(or)?d|passwd|api_?key|private_?key|access_?key|auth_?token|token)"
)


# =====================================================================================
# 読み込み
# =====================================================================================


def is_identifier(name: str) -> bool:
    return bool(_IDENT_RE.fullmatch(name)) and not keyword.iskeyword(name)


def module_name(rel_path: str) -> str:
    """スナップショット相対パス → ドット区切りのモジュール名（識別子でない上位は切り捨て）。"""

    parts = rel_path[: -len(".py")].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts or not is_identifier(parts[-1]):
        return ""
    keep: list[str] = []
    for part in reversed(parts):
        if not is_identifier(part):
            break
        keep.append(part)
    return ".".join(reversed(keep[:MAX_DOTTED_PARTS]))


_LINE_RE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+\Z")


def split_lines(text: str) -> list[str]:
    """Python の字句解析と同じ改行（\\r\\n・\\r・\\n）で行に分ける（改行文字を残す）。

    ``str.splitlines`` は \\x0c や \\u2028 でも分けるため、ast の行番号とずれる。
    """

    return _LINE_RE.findall(text)


@dataclass
class Func:
    fid: int
    path: str
    qual: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    cls: str | None  # 直接属するクラス（メソッドなら）
    parent: int | None  # 入れ子の関数なら外側の関数 id
    start: int
    end: int
    chars: int
    params: tuple[str, ...]


@dataclass
class Klass:
    path: str
    name: str  # モジュール内の修飾名（入れ子のクラスは A.B）
    node: ast.ClassDef
    bases: tuple[str, ...]  # ドット名（解決前の表記）
    methods: dict[str, int] = field(default_factory=dict)  # name → fid（最初の定義）
    # self.x = Cls() → x → (クラスのあるモジュールのパス, クラス修飾名)
    attr_types: dict[str, tuple[str, str]] = field(default_factory=dict)


@dataclass
class Module:
    path: str
    name: str
    package: str
    tree: ast.Module
    lines: int
    line_chars: list[int]
    bindings: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # 同じ名前への import の別名すべて（try/except ImportError の代替 import など。AL-062）。
    # 危険な呼び出しの判定にだけ使う（呼び出しの解決は最後の別名 bindings のまま）。
    alt_bindings: dict[str, list[tuple[str, ...]]] = field(default_factory=dict)
    funcs: dict[str, int] = field(default_factory=dict)  # 修飾名 → fid（最初の定義）
    classes: dict[str, Klass] = field(default_factory=dict)
    imported: set[str] = field(default_factory=set)  # import したモジュール名（ドット名）


@dataclass
class Result:
    files_parsed: int = 0
    files_skipped: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)
    names_skipped: int = 0
    truncated: set[str] = field(default_factory=set)

    def skip(self, reason: str) -> None:
        self.files_skipped += 1
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + 1


def _iter_py_files(root: Path) -> list[tuple[str, Path]]:
    """root 配下の通常ファイル *.py（シンボリックリンクはたどらない）を相対パスの名前順で返す。"""

    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
        base = Path(dirpath)
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            p = base / fname
            if p.is_symlink() or not p.is_file():
                continue
            entries.append((p.relative_to(root).as_posix(), p))
    entries.sort()
    return entries


def _depth_ok(tree: ast.AST) -> bool:
    stack: list[tuple[ast.AST, int]] = [(tree, 0)]
    while stack:
        node, d = stack.pop()
        if d > MAX_AST_DEPTH:
            return False
        stack.extend((c, d + 1) for c in ast.iter_child_nodes(node))
    return True


def _dotted(expr: ast.expr) -> list[str] | None:
    parts: list[str] = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if isinstance(expr, ast.Name):
        parts.append(expr.id)
        return list(reversed(parts))
    return None


def _dotted_ok(parts: Sequence[str]) -> bool:
    return 1 <= len(parts) <= MAX_DOTTED_PARTS and all(is_identifier(p) for p in parts)


class Analyzer:
    def __init__(self, root: Path, deadline: float) -> None:
        self.root = root
        self.deadline = deadline
        self.res = Result()
        self.modules: dict[str, Module] = {}
        self.by_name: dict[str, list[Module]] = {}
        self.funcs: list[Func] = []
        self.entries: dict[tuple[int, str], str] = {}  # (fid, kind) → how
        self.sinks: list[dict[str, Any]] = []
        self.calls: dict[tuple[int, int, int], str] = {}  # (caller, line, callee) → how
        self.unresolved: dict[int, int] = {}
        self.module_unresolved = 0
        self.external_calls = 0
        self.methods_by_name: dict[str, list[int]] = {}
        self.children: dict[int, list[int]] = {}
        self.funcs_by_path: dict[str, list[int]] = {}

    # --- 時間 -------------------------------------------------------------------------
    def out_of_time(self) -> bool:
        if time.monotonic() > self.deadline:
            self.res.truncated.add("time_limit")
            return True
        return False

    # --- 読み込み ---------------------------------------------------------------------
    def load(self) -> None:
        total = 0
        for count, (rel, path) in enumerate(_iter_py_files(self.root)):
            if count >= MAX_FILES:
                self.res.truncated.add("file_limit")
                break
            if self.out_of_time():
                break
            if not _PATH_RE.fullmatch(rel) or any(p in (".", "..") for p in rel.split("/")):
                self.res.skip("unsupported_path")
                continue
            try:
                size = path.stat().st_size
            except OSError:
                self.res.skip("unreadable")
                continue
            if size > MAX_FILE_BYTES:
                self.res.skip("file_too_large")
                continue
            total += size
            if total > MAX_TOTAL_BYTES:
                self.res.truncated.add("byte_limit")
                break
            try:
                source = path.read_bytes()
                tree = ast.parse(source, filename=rel)
            except (SyntaxError, ValueError, RecursionError, MemoryError, OSError):
                self.res.skip("syntax_error")
                continue
            if not _depth_ok(tree):
                self.res.skip("too_deep")
                continue
            text = source.decode("utf-8", "replace")
            line_chars = [len(x) for x in split_lines(text)]
            if len(line_chars) > MAX_LINES:
                self.res.skip("too_many_lines")
                continue
            name = module_name(rel)
            if rel.endswith("__init__.py"):
                package = name
            elif name:
                package = name.rpartition(".")[0]
            else:
                package = module_name(rel.rpartition("/")[0] + "/__init__.py") if "/" in rel else ""
            mod = Module(rel, name, package, tree, len(line_chars), line_chars)
            self.res.files_parsed += 1
            self.modules[rel] = mod
            if name:
                parts = name.split(".")
                for i in range(len(parts)):
                    self.by_name.setdefault(".".join(parts[i:]), []).append(mod)
            self._collect_defs(mod)

    def _span_chars(self, mod: Module, start: int, end: int) -> int:
        return sum(mod.line_chars[start - 1 : end])

    def _collect_defs(self, mod: Module) -> None:
        def visit(
            body: Sequence[ast.stmt],
            prefix: str,
            cls: Klass | None,
            parent: int | None,
        ) -> None:
            for node in body:
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    if not is_identifier(node.name):
                        self.res.names_skipped += 1
                        continue
                    if len(self.funcs) >= MAX_FUNCTIONS:
                        self.res.truncated.add("function_limit")
                        return
                    qual = f"{prefix}{node.name}"
                    if qual.count(".") >= MAX_DOTTED_PARTS:
                        self.res.names_skipped += 1
                        continue
                    start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                    end = node.end_lineno or node.lineno
                    args = [*node.args.posonlyargs, *node.args.args]
                    fn = Func(
                        fid=len(self.funcs),
                        path=mod.path,
                        qual=qual,
                        node=node,
                        cls=cls.name if cls is not None else None,
                        parent=parent,
                        start=start,
                        end=end,
                        chars=self._span_chars(mod, start, end),
                        params=tuple(a.arg for a in args),
                    )
                    self.funcs.append(fn)
                    self.funcs_by_path.setdefault(mod.path, []).append(fn.fid)
                    if parent is not None:
                        self.children.setdefault(parent, []).append(fn.fid)
                    mod.funcs.setdefault(qual, fn.fid)
                    if cls is not None:
                        cls.methods.setdefault(node.name, fn.fid)
                        self.methods_by_name.setdefault(node.name, []).append(fn.fid)
                    visit(node.body, f"{qual}.", None, fn.fid)
                elif isinstance(node, ast.ClassDef):
                    if not is_identifier(node.name):
                        self.res.names_skipped += 1
                        continue
                    if len(mod.classes) >= MAX_CLASSES:
                        self.res.truncated.add("class_limit")
                        return
                    qual = f"{prefix}{node.name}"
                    if qual.count(".") >= MAX_DOTTED_PARTS:
                        self.res.names_skipped += 1
                        continue
                    bases = []
                    for b in node.bases:
                        parts = _dotted(b)
                        if parts and _dotted_ok(parts):
                            bases.append(".".join(parts))
                    k = Klass(mod.path, qual, node, tuple(bases))
                    mod.classes.setdefault(qual, k)
                    visit(node.body, f"{qual}.", k, parent)
                elif isinstance(node, ast.If | ast.Try | ast.With | ast.AsyncWith):
                    # 条件付きの定義（if TYPE_CHECKING / try: import ...）も同じ階層として扱う
                    sub: list[ast.stmt] = []
                    for name in ("body", "orelse", "finalbody"):
                        sub.extend(getattr(node, name, []) or [])
                    for h in getattr(node, "handlers", []) or []:
                        sub.extend(h.body)
                    visit(sub, prefix, cls, parent)

        visit(mod.tree.body, "", None, None)

    # --- import の解決 ----------------------------------------------------------------
    def find_module(self, name: str, importer: Module) -> Module | None:
        cands = self.by_name.get(name, [])
        exact = [m for m in cands if m.name == name]
        pool = exact or cands
        if len(pool) == 1:
            return pool[0]
        if not pool:
            return None
        here = importer.path.rpartition("/")[0]
        same_dir = [m for m in pool if m.path.rpartition("/")[0] == here]
        if len(same_dir) == 1:
            return same_dir[0]
        top = importer.path.split("/")[0]
        same_top = [m for m in pool if m.path.split("/")[0] == top]
        if len(same_top) == 1:
            return same_top[0]
        return None

    def _resolve_from(self, mod: Module, name: str | None, level: int) -> str | None:
        if level == 0:
            return name
        parts = mod.package.split(".") if mod.package else []
        up = level - 1
        if up > len(parts):
            return None
        base_parts = parts[: len(parts) - up] if up else parts
        if name:
            base_parts = [*base_parts, *name.split(".")]
        return ".".join(base_parts) if base_parts else None

    def collect_bindings(self, mod: Module) -> None:
        count = 0
        nodes = [n for n in ast.walk(mod.tree) if isinstance(n, ast.Import | ast.ImportFrom)]
        for node in sorted(nodes, key=lambda n: (n.lineno, n.col_offset)):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod.imported.add(alias.name)
                    if alias.asname:
                        b: tuple[str, ...] = ("module", alias.name)
                        local = alias.asname
                    else:
                        local = alias.name.split(".")[0]
                        b = ("module", local)
                    mod.bindings[local] = b
                    mod.alt_bindings.setdefault(local, []).append(b)
                    count += 1
            else:
                base = self._resolve_from(mod, node.module, node.level)
                if base is None:
                    continue
                mod.imported.add(base)
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    sub = f"{base}.{alias.name}"
                    if self.find_module(sub, mod) is not None:
                        b = ("module", sub)
                    else:
                        b = ("symbol", base, alias.name)
                    mod.bindings[local] = b
                    mod.alt_bindings.setdefault(local, []).append(b)
                    count += 1
            if count > MAX_IMPORTS_PER_MODULE:
                self.res.truncated.add("import_limit")
                break
        for qual in mod.funcs:
            if "." not in qual:
                mod.bindings[qual] = ("local", qual)
        for qual in mod.classes:
            if "." not in qual:
                mod.bindings[qual] = ("class", qual)

    def _full_name(
        self, mod: Module, parts: Sequence[str], binding: tuple[str, ...] | None = None
    ) -> str | None:
        """ドット名の先頭を import で解決した完全名（import されていない名前は None）。"""

        b = binding if binding is not None else mod.bindings.get(parts[0])
        if b is None:
            return None
        if b[0] == "module":
            return ".".join([b[1], *parts[1:]])
        if b[0] == "symbol":
            return ".".join([b[1], b[2], *parts[1:]])
        return None

    def _project_target(self, mod: Module, full: str) -> tuple[str, int | None]:
        """完全名 → ("func", fid) / ("class", None) / ("project", None) / ("external", None)。

        "project" はプロジェクト内のモジュールだが関数を特定できない（解決不能）。
        """

        names = full.split(".")
        for k in range(len(names) - 1, 0, -1):
            target = self.find_module(".".join(names[:k]), mod)
            if target is None:
                continue
            rest = names[k:]
            fid = self._lookup_in_module(target, rest)
            if fid is not None:
                return "func", fid
            if ".".join(rest) in target.classes:
                return "class", None
            return "project", None
        return "external", None

    def _lookup_in_module(self, target: Module, rest: Sequence[str]) -> int | None:
        dotted = ".".join(rest)
        if dotted in target.funcs and len(rest) == 1:
            return target.funcs[dotted]
        if dotted in target.classes:
            k = target.classes[dotted]
            return self.method_of(target, k, "__init__")
        if len(rest) >= 2:
            cls_name = ".".join(rest[:-1])
            if cls_name in target.classes:
                return self.method_of(target, target.classes[cls_name], rest[-1])
        return None

    def class_ref(self, mod: Module, parts: Sequence[str]) -> tuple[Module, Klass] | None:
        """ドット名がプロジェクト内のクラスを指すなら (モジュール, クラス)。"""

        dotted = ".".join(parts)
        if dotted in mod.classes and mod.bindings.get(parts[0], ("",))[0] in ("class", ""):
            return mod, mod.classes[dotted]
        full = self._full_name(mod, parts)
        if full is None:
            return None
        names = full.split(".")
        for k in range(len(names) - 1, 0, -1):
            target = self.find_module(".".join(names[:k]), mod)
            if target is None:
                continue
            cname = ".".join(names[k:])
            if cname in target.classes:
                return target, target.classes[cname]
            return None
        return None

    def method_of(self, mod: Module, k: Klass, name: str, _depth: int = 0) -> int | None:
        if name in k.methods:
            return k.methods[name]
        if _depth >= 6:
            return None
        for base in k.bases:
            ref = self.class_ref(mod, base.split("."))
            if ref is not None and ref[1] is not k:
                found = self.method_of(ref[0], ref[1], name, _depth + 1)
                if found is not None:
                    return found
        return None

    def base_names(self, mod: Module, k: Klass, _depth: int = 0) -> set[str]:
        """基底クラスの最後の名前（プロジェクト内の基底はたどる）。"""

        out: set[str] = set()
        if _depth >= 6:
            return out
        for base in k.bases:
            out.add(base.split(".")[-1])
            ref = self.class_ref(mod, base.split("."))
            if ref is not None and ref[1] is not k:
                out |= self.base_names(ref[0], ref[1], _depth + 1)
        return out

    # --- 本体の走査 -------------------------------------------------------------------
    @staticmethod
    def body_nodes(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
        """関数本体のノード（入れ子の関数・クラスの中は除く。lambda の中は含める）。"""

        stack: list[ast.AST] = [
            n
            for n in reversed(fn.body)
            if not isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
        ]
        while stack:
            node = stack.pop()
            yield node
            for child in reversed(list(ast.iter_child_nodes(node))):
                if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                    continue
                stack.append(child)

    def module_level_nodes(self, mod: Module) -> Iterator[tuple[ast.AST, ast.stmt]]:
        """モジュール直下・クラス直下の文のノード（関数の中は除く）と、それを含む最上位の文。"""

        def walk_stmt(stmt: ast.stmt, top: ast.stmt) -> Iterator[tuple[ast.AST, ast.stmt]]:
            stack: list[ast.AST] = [stmt]
            while stack:
                node = stack.pop()
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                if isinstance(node, ast.ClassDef):
                    for s in node.body:
                        yield from walk_stmt(s, s)
                    for d in node.decorator_list:
                        stack.append(d)
                    continue
                yield node, top
                stack.extend(reversed(list(ast.iter_child_nodes(node))))

        for stmt in mod.tree.body:
            if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                for d in stmt.decorator_list:
                    for sub in ast.walk(d):
                        yield sub, stmt
                continue
            yield from walk_stmt(stmt, stmt)

    def local_types(self, fn: Func, mod: Module) -> dict[str, tuple[Module, Klass]]:
        """関数内の ``x = Cls(...)`` → x の型（プロジェクト内のクラスのみ）。"""

        out: dict[str, tuple[Module, Klass]] = {}
        for node in self.body_nodes(fn.node):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
            ):
                parts = _dotted(node.value.func)
                if parts:
                    ref = self.class_ref(mod, parts)
                    if ref is not None:
                        out[node.targets[0].id] = ref
        return out

    def collect_attr_types(self, mod: Module) -> None:
        for k in mod.classes.values():
            for fid in k.methods.values():
                fn = self.funcs[fid]
                for node in self.body_nodes(fn.node):
                    if (
                        isinstance(node, ast.Assign)
                        and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Attribute)
                        and isinstance(node.targets[0].value, ast.Name)
                        and node.targets[0].value.id == "self"
                        and isinstance(node.value, ast.Call)
                    ):
                        parts = _dotted(node.value.func)
                        if parts:
                            ref = self.class_ref(mod, parts)
                            if ref is not None:
                                k.attr_types.setdefault(
                                    node.targets[0].attr, (ref[0].path, ref[1].name)
                                )

    # --- 呼び出しの解決 ---------------------------------------------------------------
    def resolve_call(
        self,
        call: ast.Call,
        mod: Module,
        fn: Func | None,
        locals_: dict[str, tuple[Module, Klass]],
        nested: dict[str, int],
    ) -> tuple[str, Any]:
        """→ ("sink", (kind, callee)) / ("func", (fid, how)) / ("unresolved", None) /
        ("external", None) / ("class", None)。"""

        func = call.func
        # super().m(...)
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Call)
            and isinstance(func.value.func, ast.Name)
            and func.value.func.id == "super"
            and fn is not None
            and fn.cls is not None
        ):
            k = mod.classes.get(fn.cls)
            if k is not None:
                for base in k.bases:
                    ref = self.class_ref(mod, base.split("."))
                    if ref is not None:
                        found = self.method_of(ref[0], ref[1], func.attr)
                        if found is not None:
                            return "func", (found, "exact")
            return "unresolved", None
        parts = _dotted(func)
        # Cls(...).m(...)（プロジェクト内のクラスをその場で作って呼ぶ）
        if parts is None and isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call):
            inner = _dotted(func.value.func)
            ref = self.class_ref(mod, inner) if inner else None
            if ref is not None:
                found = self.method_of(ref[0], ref[1], func.attr)
                if found is not None:
                    return "func", (found, "exact")
        if parts is None:
            if isinstance(func, ast.Attribute):
                return self._method_fallback(func.attr, mod, call)
            return "unresolved", None
        head, rest = parts[0], parts[1:]
        params = fn.params if fn is not None else ()
        # self.m() / cls.m() / self.attr.m()
        if head in ("self", "cls") and fn is not None and fn.cls is not None and rest:
            k = mod.classes.get(fn.cls)
            if k is not None:
                if len(rest) == 1:
                    found = self.method_of(mod, k, rest[0])
                    if found is not None:
                        return "func", (found, "exact")
                elif len(rest) == 2 and rest[0] in k.attr_types:
                    m2path, cname = k.attr_types[rest[0]]
                    m2 = self.modules[m2path]
                    k2 = m2.classes.get(cname)
                    if k2 is not None:
                        found = self.method_of(m2, k2, rest[1])
                        if found is not None:
                            return "func", (found, "exact")
            return self._method_fallback(rest[-1], mod, call)
        # 入れ子の関数
        if not rest and head in nested:
            return "func", (nested[head], "exact")
        # 型の分かるローカル変数
        if head in locals_ and len(rest) == 1:
            m2, k = locals_[head]
            found = self.method_of(m2, k, rest[0])
            if found is not None:
                return "func", (found, "exact")
            return self._method_fallback(rest[0], mod, call)
        binding = mod.bindings.get(head)
        if head in params or (binding is None and rest and head not in ("self", "cls")):
            # 引数・ローカル変数（受け手が分からない）のメソッド呼び出し
            if rest:
                return self._method_fallback(rest[-1], mod, call)
            return "unresolved", None
        if binding is None:
            if not rest and head in QUALIFIED_SINKS:
                kind = self._conditional_kind(head, call)
                if kind is not None:
                    return "sink", (kind, head)
            if rest:
                return self._method_fallback(rest[-1], mod, call)
            return "external", None  # 組み込み関数など
        if binding[0] == "local":
            if rest:
                return self._method_fallback(rest[-1], mod, call)
            return "func", (mod.funcs[binding[1]], "exact")
        if binding[0] == "class":
            k = mod.classes[binding[1]]
            target = self.method_of(mod, k, rest[-1] if rest else "__init__")
            if target is not None and len(rest) <= 1:
                return "func", (target, "exact")
            if rest:
                return self._method_fallback(rest[-1], mod, call)
            return "class", None
        full = self._full_name(mod, parts)
        if full is None:
            return "unresolved", None
        kind = self._qualified_kind(full, call)
        if kind is not None:
            return "sink", (kind, full)
        # try/except の代替 import（``from xml.etree import cElementTree as ElementTree`` の
        # 後に ``from elementtree import ElementTree``）: どれかの別名で危険な呼び出しなら数える
        for alt in mod.alt_bindings.get(head, []):
            if alt == binding:
                continue
            alt_full = self._full_name(mod, parts, alt)
            alt_kind = self._qualified_kind(alt_full, call) if alt_full else None
            if alt_full is not None and alt_kind is not None:
                return "sink", (alt_kind, alt_full)
        where, fid = self._project_target(mod, full)
        if where == "func" and fid is not None:
            return "func", (fid, "exact")
        if where == "class":
            return "class", None
        if where == "project":
            if len(rest) >= 1:
                return self._method_fallback(rest[-1], mod, call, external=False)
            return "unresolved", None
        # 外部のモジュールのメソッド（例: ``jinja_env.from_string`` を import した値経由）
        if rest:
            m = METHOD_SINKS.get(parts[-1])
            if m is not None and self._imports_any(mod, m[1]) and len(parts) > 2:
                return "sink", (m[0], parts[-1])
        return "external", None

    def _qualified_kind(self, full: str, call: ast.Call) -> str | None:
        if full in QUALIFIED_SINKS:
            return self._conditional_kind(full, call)
        # Environment(...).from_string など、修飾名の末尾一致（クラス属性経由）
        names = full.split(".")
        for i in range(1, len(names)):
            cand = ".".join(names[i:])
            if cand in QUALIFIED_SINKS and "." in cand:
                return self._conditional_kind(cand, call)
        return None

    @staticmethod
    def _conditional_kind(name: str, call: ast.Call) -> str | None:
        kind = QUALIFIED_SINKS[name]
        if name in ("yaml.load", "yaml.load_all"):
            for kw in call.keywords:
                if kw.arg == "Loader":
                    parts = _dotted(kw.value)
                    if parts and parts[-1] in ("SafeLoader", "CSafeLoader", "BaseLoader"):
                        return None
            if len(call.args) >= 2:
                parts = _dotted(call.args[1])
                if parts and parts[-1] in ("SafeLoader", "CSafeLoader", "BaseLoader"):
                    return None
        if name == "numpy.load":
            flag = [kw.value for kw in call.keywords if kw.arg == "allow_pickle"]
            if not flag or (isinstance(flag[0], ast.Constant) and flag[0].value is False):
                return None
        if name == "hashlib.new" and call.args and isinstance(call.args[0], ast.Constant):
            v = call.args[0].value
            if not (isinstance(v, str) and v.lower() in ("md5", "sha1", "md4")):
                return None
        if name in ("open", "io.open", "codecs.open", "pathlib.Path", "os.listdir", "os.scandir"):
            # 定数のパスだけの呼び出しは対象外（入力が入り得るものだけ）
            if call.args and isinstance(call.args[0], ast.Constant):
                return None
            if not call.args and not call.keywords:
                return None
        if kind == "path-join" and all(isinstance(a, ast.Constant) for a in call.args):
            return None
        return kind

    @staticmethod
    def _imports_any(mod: Module, prefixes: Sequence[str]) -> bool:
        if not prefixes:
            return True
        return any(imp == p or imp.startswith(p + ".") for imp in mod.imported for p in prefixes)

    def _method_fallback(
        self, name: str, mod: Module, call: ast.Call, *, external: bool = False
    ) -> tuple[str, Any]:
        m = METHOD_SINKS.get(name)
        if m is not None and self._imports_any(mod, m[1]):
            return "sink", (m[0], name)
        if name in _COMMON_METHOD_NAMES or name.startswith("__") or not is_identifier(name):
            return ("external", None) if external else ("unresolved", None)
        cands = self.methods_by_name.get(name, [])
        if len(cands) == 1:
            return "func", (cands[0], "name")
        return ("external", None) if external else ("unresolved", None)

    # --- 解析 -------------------------------------------------------------------------
    def analyze_function(self, fn: Func, mod: Module) -> None:
        locals_ = self.local_types(fn, mod)
        nested = {self.funcs[c].qual.rsplit(".", 1)[-1]: c for c in self.children.get(fn.fid, [])}
        for node in self.body_nodes(fn.node):
            if isinstance(node, ast.Call):
                self._record_call(node, mod, fn, locals_, nested)
            elif isinstance(node, ast.Assign | ast.AnnAssign):
                self._config_sink(node, mod, fn)

    def _record_call(
        self,
        call: ast.Call,
        mod: Module,
        fn: Func | None,
        locals_: dict[str, tuple[Module, Klass]],
        nested: dict[str, int],
        top: ast.stmt | None = None,
    ) -> None:
        kind, val = self.resolve_call(call, mod, fn, locals_, nested)
        if kind == "sink":
            sink_kind, callee = val
            self._add_sink(mod, fn, call.lineno, sink_kind, str(callee), top)
        elif kind == "func":
            fid, how = val
            if fn is not None:
                if len(self.calls) >= MAX_CALLS:
                    self.res.truncated.add("call_limit")
                    return
                self.calls.setdefault((fn.fid, call.lineno, fid), how)
        elif kind == "unresolved":
            if fn is not None:
                self.unresolved[fn.fid] = self.unresolved.get(fn.fid, 0) + 1
            else:
                self.module_unresolved += 1
        elif kind == "external":
            self.external_calls += 1
        # debug=True で起動（app.run(debug=True)）
        for kw in call.keywords:
            if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self._add_sink(mod, fn, call.lineno, "config", "debug", top)

    def _config_sink(
        self,
        node: ast.Assign | ast.AnnAssign,
        mod: Module,
        fn: Func | None,
        top: ast.stmt | None = None,
    ) -> None:
        value = node.value
        if not isinstance(value, ast.Constant):
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for t in targets:
            name: str | None = None
            if isinstance(t, ast.Name):
                name = t.id
            elif isinstance(t, ast.Attribute):
                name = t.attr
            elif isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                key = t.slice.value
                name = key if isinstance(key, str) and is_identifier(key) else None
            if name is None or not is_identifier(name):
                continue
            debug_on = name.upper() == "DEBUG" and value.value is True
            secret = (
                isinstance(value.value, str)
                and len(value.value) >= 4
                and _SECRET_NAME_RE.search(name) is not None
            )
            if debug_on or secret:
                self._add_sink(mod, fn, node.lineno, "config", name, top)

    def _add_sink(
        self,
        mod: Module,
        fn: Func | None,
        line: int,
        kind: str,
        callee: str,
        top: ast.stmt | None,
    ) -> None:
        parts = callee.split(".")
        if not _dotted_ok(parts):
            self.res.names_skipped += 1
            return
        if len(self.sinks) >= MAX_SINKS:
            self.res.truncated.add("sink_limit")
            return
        entry: dict[str, Any] = {
            "path": mod.path,
            "f": fn.fid if fn is not None else None,
            "line": line,
            "kind": kind,
            "callee": callee,
        }
        if fn is None and top is not None:
            start = min([top.lineno, *(d.lineno for d in getattr(top, "decorator_list", []))])
            entry["s"] = start
            entry["e"] = max(top.end_lineno or top.lineno, line)
        elif fn is None:
            entry["s"] = line
            entry["e"] = line
        self.sinks.append(entry)

    def analyze_module_level(self, mod: Module) -> None:
        main_calls: list[ast.Call] = []
        for node, top in self.module_level_nodes(mod):
            if isinstance(node, ast.Call):
                self._record_call(node, mod, None, {}, {}, top)
                if self._in_main_block(top):
                    main_calls.append(node)
            elif isinstance(node, ast.Assign | ast.AnnAssign):
                self._config_sink(node, mod, None, top)
        for call in main_calls:
            kind, val = self.resolve_call(call, mod, None, {}, {})
            if kind == "func":
                self.add_entry(val[0], "cli", "main-block")

    @staticmethod
    def _in_main_block(top: ast.stmt) -> bool:
        if not isinstance(top, ast.If):
            return False
        t = top.test
        return (
            isinstance(t, ast.Compare)
            and isinstance(t.left, ast.Name)
            and t.left.id == "__name__"
            and len(t.comparators) == 1
            and isinstance(t.comparators[0], ast.Constant)
            and t.comparators[0].value == "__main__"
        )

    # --- 入口 -------------------------------------------------------------------------
    def add_entry(self, fid: int, kind: str, how: str) -> None:
        if len(self.entries) >= MAX_ENTRIES:
            self.res.truncated.add("entry_limit")
            return
        self.entries.setdefault((fid, kind), how)

    def detect_entries(self, mod: Module) -> None:
        for _qual, fid in sorted(mod.funcs.items()):
            fn = self.funcs[fid]
            self._entry_by_decorators(fn, mod)
            self._entry_by_signature(fn, mod)
        for k in mod.classes.values():
            bases = self.base_names(mod, k)
            for name, fid in k.methods.items():
                if bases & _VIEW_BASES and (name in _HTTP_METHOD_NAMES):
                    self.add_entry(fid, "class-view", "view-base")
                if name.startswith("do_") and name[3:].isupper():
                    self.add_entry(fid, "http-handler", "do-method")
                if name.startswith("resolve_") or (
                    name == "mutate" and (bases & _GRAPHQL_BASES or "Mutation" in k.name)
                ):
                    self.add_entry(fid, "graphql-resolver", "graphene-name")
            if bases & _HTTP_HANDLER_BASES:
                for name, fid in k.methods.items():
                    if name.startswith("do_"):
                        self.add_entry(fid, "http-handler", "handler-base")
        # 登録呼び出し（URL・ツール）
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Call):
                self._entry_by_registration(node, mod)

    def _decorator_names(self, fn: Func) -> list[tuple[list[str], ast.expr]]:
        out = []
        for d in fn.node.decorator_list:
            target = d.func if isinstance(d, ast.Call) else d
            parts = _dotted(target)
            if parts:
                out.append((parts, d))
        return out

    def _entry_by_decorators(self, fn: Func, mod: Module) -> None:
        for parts, d in self._decorator_names(fn):
            last = parts[-1]
            is_call = isinstance(d, ast.Call)
            full = self._full_name(mod, parts) or ".".join(parts)
            if last in _ROUTE_DECORATORS and len(parts) >= 2 and is_call:
                self.add_entry(fn.fid, "http-route", "route-decorator")
            elif last == "action" and is_call:  # DRF @action
                self.add_entry(fn.fid, "class-view", "drf-action")
            elif last in _TASK_DECORATORS:
                self.add_entry(fn.fid, "task", "task-decorator")
            elif last in _CLI_DECORATORS and (
                full.startswith(("click.", "typer.")) or (len(parts) >= 2 and is_call)
            ):
                self.add_entry(fn.fid, "cli", "cli-decorator")
            elif last in _TOOL_DECORATORS and (
                last in ("tool", "function_tool", "kernel_function", "ai_function", "llm_tool")
                or len(parts) >= 2
            ):
                self.add_entry(fn.fid, "llm-tool", "tool-decorator")
            elif last == "field" and len(parts) >= 2 and is_call and parts[0] != "dataclasses":
                # ariadne @query.field("x") / strawberry.field
                self.add_entry(fn.fid, "graphql-resolver", "field-decorator")
            elif full.startswith("strawberry.") and last in ("field", "mutation", "subscription"):
                self.add_entry(fn.fid, "graphql-resolver", "strawberry")

    def _entry_by_signature(self, fn: Func, mod: Module) -> None:
        params = list(fn.params)
        if fn.cls is not None and params and params[0] in ("self", "cls"):
            params = params[1:]
        if params[:1] in (["request"], ["req"]) and fn.cls is None:
            self.add_entry(fn.fid, "request-handler", "request-param")
        if params[:2] == ["environ", "start_response"]:
            self.add_entry(fn.fid, "wsgi-asgi", "wsgi-signature")
        if params[:3] == ["scope", "receive", "send"]:
            self.add_entry(fn.fid, "wsgi-asgi", "asgi-signature")
        if fn.cls is None and fn.parent is None:
            for node in self.body_nodes(fn.node):
                if isinstance(node, ast.Call):
                    parts = _dotted(node.func)
                    if parts and parts[-1] == "ArgumentParser":
                        self.add_entry(fn.fid, "cli", "argparse")
                        break
            if fn.qual == "main":
                self.add_entry(fn.fid, "cli", "main-name")

    def resolve_ref(self, expr: ast.expr, mod: Module) -> list[int]:
        """関数を指す式（``views.index`` / ``index`` / ``Cls.as_view()``）→ 関数 id。"""

        if isinstance(expr, ast.Call):
            parts = _dotted(expr.func)
            if parts and parts[-1] in ("as_view", "as_asgi", "as_wsgi") and len(parts) >= 2:
                ref = self.class_ref(mod, parts[:-1])
                if ref is not None:
                    return [
                        fid for name, fid in ref[1].methods.items() if name in _HTTP_METHOD_NAMES
                    ]
            return []
        parts = _dotted(expr)
        if not parts:
            return []
        ref = self.class_ref(mod, parts)
        if ref is not None:
            return [fid for name, fid in ref[1].methods.items() if name in _HTTP_METHOD_NAMES]
        if len(parts) == 1:
            b = mod.bindings.get(parts[0])
            if b is not None and b[0] == "local":
                return [mod.funcs[b[1]]]
            if parts[0] in mod.funcs:
                return [mod.funcs[parts[0]]]
        full = self._full_name(mod, parts)
        if full is None:
            return []
        where, fid = self._project_target(mod, full)
        if where == "func" and fid is not None:
            return [fid]
        return []

    def _entry_by_registration(self, call: ast.Call, mod: Module) -> None:
        parts = _dotted(call.func)
        if not parts:
            return
        last = parts[-1]
        if last in _URL_REGISTER_CALLS:
            cands = list(call.args[1:3]) + [
                kw.value for kw in call.keywords if kw.arg in _URL_REGISTER_KEYWORDS
            ]
            for expr in cands:
                for fid in self.resolve_ref(expr, mod):
                    self.add_entry(fid, "url-pattern", "url-register")
        if last in _TOOL_REGISTER_CALLS:
            cands = list(call.args[:1]) + [
                kw.value for kw in call.keywords if kw.arg in _TOOL_REGISTER_KEYWORDS
            ]
            for expr in cands:
                for fid in self.resolve_ref(expr, mod):
                    self.add_entry(fid, "llm-tool", "tool-register")
        if last in ("tool", "function_tool") and call.args:
            # mcp.tool()(fn) / tool(fn)
            for fid in self.resolve_ref(call.args[0], mod):
                self.add_entry(fid, "llm-tool", "tool-register")

    # --- 全体 -------------------------------------------------------------------------
    def run(self) -> dict[str, Any]:
        self.load()
        mods = [self.modules[p] for p in sorted(self.modules)]
        for mod in mods:
            self.collect_bindings(mod)
        for mod in mods:
            self.collect_attr_types(mod)
        for mod in mods:
            if self.out_of_time():
                break
            for fid in self.funcs_by_path.get(mod.path, []):
                self.analyze_function(self.funcs[fid], mod)
            self.analyze_module_level(mod)
            self.detect_entries(mod)
        return self.to_json()

    def to_json(self) -> dict[str, Any]:
        modules_out = []
        for path in sorted(self.modules):
            mod = self.modules[path]
            imports = []
            for local, b in sorted(mod.bindings.items()):
                if b[0] == "module":
                    target = b[1]
                elif b[0] == "symbol":
                    target = f"{b[1]}.{b[2]}"
                else:
                    continue
                if is_identifier(local) and _dotted_ok(target.split(".")):
                    imports.append([local, target, b[0]])
            classes = [
                {
                    "name": k.name,
                    "s": min([k.node.lineno, *(d.lineno for d in k.node.decorator_list)]),
                    "e": k.node.end_lineno or k.node.lineno,
                    "bases": list(k.bases),
                }
                for k in sorted(mod.classes.values(), key=lambda k: k.name)
            ]
            modules_out.append(
                {
                    "path": path,
                    "module": mod.name,
                    "lines": mod.lines,
                    "chars": sum(mod.line_chars),
                    "imports": imports,
                    "classes": classes,
                }
            )
        functions_out = [
            {
                "path": f.path,
                "q": f.qual,
                "s": f.start,
                "e": f.end,
                "c": f.chars,
                "cls": f.cls,
                "parent": f.parent,
                "unresolved": self.unresolved.get(f.fid, 0),
            }
            for f in self.funcs
        ]
        return {
            "format": FORMAT_VERSION,
            "catalog": CATALOG_VERSION,
            "files_parsed": self.res.files_parsed,
            "files_skipped": self.res.files_skipped,
            "skipped_reasons": dict(sorted(self.res.skipped_reasons.items())),
            "names_skipped": self.res.names_skipped,
            "truncated": sorted(self.res.truncated),
            "modules": modules_out,
            "functions": functions_out,
            "entries": [
                {"f": fid, "kind": kind, "how": how}
                for (fid, kind), how in sorted(self.entries.items())
            ],
            "sinks": sorted(
                self.sinks, key=lambda s: (s["path"], s["line"], s["kind"], s["callee"])
            ),
            "calls": [
                {"f": a, "line": line, "t": b, "how": how}
                for (a, line, b), how in sorted(self.calls.items())
            ],
            "module_unresolved": self.module_unresolved,
            "external_calls": self.external_calls,
        }


def analyze(root: Path, time_limit: float = TIME_LIMIT_SECONDS) -> dict[str, Any]:
    """スナップショット root を解析して、コードの地図（JSON にできる dict）を返す。"""

    return Analyzer(root, time.monotonic() + time_limit).run()


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: analyzer.py SNAPSHOT_DIR", file=sys.stderr)
        return 2
    root = Path(args[0])
    if not root.is_dir():
        print("snapshot directory not found", file=sys.stderr)
        return 2
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 3000))
    json.dump(analyze(root), sys.stdout, sort_keys=True, separators=(",", ":"))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
