"""Opengrep の固定ローカルルール（関数・ファイルをまたぐ taint 追跡）の定義と生成（ADR-019）。

Opengrep 2.1.0 は YAML のアンカー・エイリアス（``&x`` / ``*x``）を解決しない
（実測: ``Expected a list for pattern-sources``）。全ルールで同じ入口（ソース）定義を共有するため、
ルールはここで Python のデータとして定義し、``rules/opengrep-interfile-v1.yml`` に展開して固定する。
固定ファイルとこの定義の一致は単体テストで
検証する（``python -m aegis_adapters.opengrep_rules`` で再生成）。

設計（ADR-019 §ルール設計）:
- 第三者のルール集は使わない。一般的な Web フレームワークの入口と危険な呼び出しから一から書く。
  ベンチマークの対象コードを見て調整しない。
- 入口: 要求オブジェクト（Flask / Django / DRF / aiohttp / Starlette）、
  標準ライブラリの HTTP サーバー、
  ルート関数の引数（Flask の URL 変数、FastAPI のクエリ・パス引数）、GraphQL リゾルバーの引数
  （graphene の ``resolve_*`` / ``mutate``、ariadne の ``@x.field``、strawberry）。
- 数値・真偽値は安全とみなす（``int()`` 等を通した値は追わない）。クラスごとの無害化
  （``shlex.quote``、``os.path.basename``、``secure_filename``、
  ``url_has_allowed_host_and_scheme`` の分岐内）。
- ルール id は ``aegis.interfile.<class>``。分類・固定要約はここで持ち、アダプターが使う。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from aegis_core.scanning import Category

RULES_FILE = Path(__file__).resolve().parent / "rules" / "opengrep-interfile-v1.yml"
RULE_PREFIX = "aegis.interfile."

_HEADER = """\
# AEGIS Loop 固定ローカル Opengrep ルール v1（ADR-019）。関数・ファイルをまたぐ taint 追跡用。
#
# このファイルは aegis_adapters/opengrep_rules.py から生成する（手で編集しない）。
#   uv run python -m aegis_adapters.opengrep_rules \\
#     > packages/adapters/src/aegis_adapters/rules/opengrep-interfile-v1.yml
# Opengrep 2.1.0 は YAML のアンカーを解決しないため、共通の入口定義を各ルールへ展開している。
# 第三者のルール集（Semgrep Registry、opengrep-rules）は使っていない（ADR-017）。
"""

_OPTIONS: dict[str, object] = {
    "taint_intrafile": True,
    "interfile": True,
    "taint_assume_safe_numbers": True,
    "taint_assume_safe_booleans": True,
}

_REQUEST_ATTRS = (
    "GET",
    "POST",
    "COOKIES",
    "FILES",
    "META",
    "body",
    "data",
    "query_params",
    "query",
    "rel_url",
    "match_info",
    "path_params",
    "headers",
    "cookies",
)
_REQUEST_AWAITS = ("post", "json", "text", "read", "form", "body")


def _either(*patterns: str) -> dict[str, object]:
    return {"pattern-either": [{"pattern": p} for p in patterns]}


# 引数を入口とみなすとき、入口でない慣用の引数名は外す
_NOT_ROUTE_PARAMS = r"^(?!(self|cls|request|req|db|session|background_tasks|response)$)"
_NOT_RESOLVER_PARAMS = r"^(?!(self|cls|info|root|parent|obj|_)$)"

WEB_SOURCES: list[dict[str, object]] = [
    # Flask の要求オブジェクト（import の別名も Opengrep が解決する）
    _either("flask.request.$ATTR", "flask.request.$M(...)"),
    # 要求オブジェクト（Django / DRF / aiohttp / Starlette）。名前で判定する
    {
        "patterns": [
            _either(
                *(f"$REQ.{a}" for a in _REQUEST_ATTRS),
                *(f"await $REQ.{a}()" for a in _REQUEST_AWAITS),
            ),
            {
                "metavariable-regex": {
                    "metavariable": "$REQ",
                    "regex": r"^(request|req|self\.request)$",
                }
            },
        ]
    },
    # 標準ライブラリの HTTP サーバー（BaseHTTPRequestHandler.do_GET 等）
    {
        "patterns": [
            {"pattern-inside": "def $DO(self, ...):\n  ...\n"},
            {
                "metavariable-regex": {
                    "metavariable": "$DO",
                    "regex": "^do_(GET|POST|PUT|PATCH|DELETE|HEAD)$",
                }
            },
            _either("self.path", "self.headers", "self.rfile.read(...)"),
        ]
    },
    # ルート関数の引数（Flask の URL 変数、FastAPI のクエリ・パス引数）
    {
        "patterns": [
            {
                "pattern-either": [
                    {"pattern-inside": "@$APP.$ROUTE(...)\ndef $F(..., $P, ...):\n  ...\n"},
                    {"pattern-inside": "@$APP.$ROUTE(...)\nasync def $F(..., $P, ...):\n  ...\n"},
                ]
            },
            {
                "metavariable-regex": {
                    "metavariable": "$ROUTE",
                    "regex": "^(route|get|post|put|patch|delete|api_route|websocket)$",
                }
            },
            {"metavariable-regex": {"metavariable": "$P", "regex": _NOT_ROUTE_PARAMS}},
            {"pattern": "$P"},
        ]
    },
    # GraphQL リゾルバーの引数（graphene の resolve_* / mutate、ariadne の @x.field、strawberry）
    {
        "patterns": [
            {
                "pattern-either": [
                    {
                        "patterns": [
                            {"pattern-inside": "def $F(..., info, ..., $P, ...):\n  ...\n"},
                            {
                                "metavariable-regex": {
                                    "metavariable": "$F",
                                    "regex": r"^(resolve_\w+|mutate|mutate_and_get_payload)$",
                                }
                            },
                        ]
                    },
                    {
                        "pattern-inside": (
                            "@$OBJ.field(...)\ndef $F(..., info, ..., $P, ...):\n  ...\n"
                        )
                    },
                    {
                        "pattern-inside": (
                            "@$OBJ.field(...)\nasync def $F(..., info, ..., $P, ...):\n  ...\n"
                        )
                    },
                    {"pattern-inside": "@strawberry.$KIND\ndef $F(..., $P, ...):\n  ...\n"},
                    {"pattern-inside": "@strawberry.$KIND(...)\ndef $F(..., $P, ...):\n  ...\n"},
                ]
            },
            {"metavariable-regex": {"metavariable": "$P", "regex": _NOT_RESOLVER_PARAMS}},
            {"pattern": "$P"},
        ]
    },
]


# 全ルール共通の無害化: 数値・真偽値への変換（型推論に頼らず明示する）
_COMMON_SANITIZERS: list[dict[str, object]] = [
    {"pattern": "int(...)"},
    {"pattern": "float(...)"},
    {"pattern": "bool(...)"},
    {"pattern": "len(...)"},
]


def _sink(
    *patterns: str, focus: str, extra: list[dict[str, object]] | None = None
) -> dict[str, object]:
    return {"patterns": [_either(*patterns), *(extra or []), {"focus-metavariable": focus}]}


# (クラス, Category, 固定要約, 重大度, メッセージ, 無害化, シンク)
_RULES: tuple[
    tuple[str, Category, str, str, str, list[dict[str, object]], list[dict[str, object]]], ...
] = (
    (
        "command",
        Category.INPUT,
        "user input reaches a shell command across functions",
        "ERROR",
        "User input reaches a shell command through function calls.",
        [{"pattern": "shlex.quote(...)"}, {"pattern": "pipes.quote(...)"}],
        [
            _sink(
                "os.system($CMD)",
                "os.popen($CMD, ...)",
                "subprocess.getoutput($CMD)",
                "subprocess.getstatusoutput($CMD)",
                "commands.getoutput($CMD)",
                "subprocess.$FN($CMD, ..., shell=True, ...)",
                focus="$CMD",
            )
        ],
    ),
    (
        "code-eval",
        Category.INPUT,
        "user input reaches eval or exec across functions",
        "ERROR",
        "User input reaches eval/exec through function calls.",
        [],
        [_sink("eval($CODE, ...)", "exec($CODE, ...)", focus="$CODE")],
    ),
    (
        "sql",
        Category.INPUT,
        "user input reaches SQL text across functions",
        "ERROR",
        "User input reaches SQL text through function calls.",
        [],
        # SQL 文（第 1 引数）だけを見る。値をパラメーターで渡す書き方（第 2 引数）は対象外。
        [
            _sink(
                "$C.execute($Q, ...)",
                "$C.executemany($Q, ...)",
                "$C.executescript($Q, ...)",
                "$M.objects.raw($Q, ...)",
                "django.db.models.expressions.RawSQL($Q, ...)",
                "sqlalchemy.text($Q)",
                focus="$Q",
            )
        ],
    ),
    (
        "path",
        Category.INPUT,
        "user input reaches a file path across functions",
        "WARNING",
        "User input reaches a file path through function calls.",
        [
            {"pattern": "os.path.basename(...)"},
            {"pattern": "werkzeug.utils.secure_filename(...)"},
            {"pattern": "werkzeug.utils.safe_join(...)"},
            {"pattern": "flask.safe_join(...)"},
        ],
        [
            _sink(
                "open($PATH, ...)",
                "io.open($PATH, ...)",
                "codecs.open($PATH, ...)",
                "flask.send_file($PATH, ...)",
                focus="$PATH",
            )
        ],
    ),
    (
        "ssrf",
        Category.INPUT,
        "user input reaches a request URL across functions",
        "ERROR",
        "User input reaches a request URL through function calls.",
        [],
        [
            _sink(
                "requests.$FN($URL, ...)",
                "httpx.$FN($URL, ...)",
                focus="$URL",
                extra=[
                    {
                        "metavariable-regex": {
                            "metavariable": "$FN",
                            "regex": "^(get|post|put|patch|delete|head|options|stream)$",
                        }
                    }
                ],
            ),
            _sink(
                "requests.request($METHOD, $URL, ...)",
                "urllib.request.urlopen($URL, ...)",
                "urllib.request.Request($URL, ...)",
                focus="$URL",
            ),
        ],
    ),
    (
        "redirect",
        Category.INPUT,
        "user input reaches a redirect target across functions",
        "WARNING",
        "User input reaches a redirect target through function calls.",
        [
            # 自サイト内の URL を組み立てる関数（引数が利用者の値でも行き先は自サイト内）
            {"pattern": "flask.url_for(...)"},
            {"pattern": "django.urls.reverse(...)"},
            {
                "patterns": [
                    {
                        "pattern-either": [
                            {
                                "pattern-inside": (
                                    "if url_has_allowed_host_and_scheme($U, ...):\n  ...\n"
                                )
                            },
                            {
                                "pattern-inside": (
                                    "if django.utils.http."
                                    "url_has_allowed_host_and_scheme($U, ...):\n"
                                    "  ...\n"
                                )
                            },
                            {"pattern-inside": "if is_safe_url($U, ...):\n  ...\n"},
                        ]
                    },
                    {"pattern": "$U"},
                ]
            },
        ],
        [
            _sink(
                "flask.redirect($URL, ...)",
                "django.shortcuts.redirect($URL, ...)",
                "django.http.HttpResponseRedirect($URL, ...)",
                "django.http.HttpResponsePermanentRedirect($URL, ...)",
                "aiohttp.web.HTTPFound($URL, ...)",
                focus="$URL",
            )
        ],
    ),
    (
        "template",
        Category.INPUT,
        "user input used as a template across functions",
        "ERROR",
        "User input is used as a template through function calls.",
        [],
        [
            _sink(
                "flask.render_template_string($T, ...)",
                "jinja2.Template($T, ...)",
                "$ENV.from_string($T, ...)",
                "django.template.Template($T, ...)",
                focus="$T",
            )
        ],
    ),
    (
        "deserialization",
        Category.INPUT,
        "user input deserialized with pickle across functions",
        "ERROR",
        "User input is deserialized with pickle through function calls.",
        [],
        [
            _sink(
                "pickle.loads($D, ...)",
                "pickle.load($D, ...)",
                "_pickle.loads($D, ...)",
                "dill.loads($D, ...)",
                "jsonpickle.decode($D, ...)",
                "marshal.loads($D, ...)",
                focus="$D",
            )
        ],
    ),
    (
        "yaml-load",
        Category.INPUT,
        "user input parsed with an unsafe YAML loader across functions",
        "WARNING",
        "User input is parsed with an unsafe YAML loader through function calls.",
        [],
        [
            _sink(
                "yaml.load($D, ...)",
                "yaml.load_all($D, ...)",
                "yaml.unsafe_load($D, ...)",
                "yaml.unsafe_load_all($D, ...)",
                focus="$D",
                extra=[
                    {"pattern-not": "yaml.$LOAD(..., Loader=yaml.SafeLoader, ...)"},
                    {"pattern-not": "yaml.$LOAD(..., Loader=yaml.CSafeLoader, ...)"},
                    {"pattern-not": "yaml.$LOAD(..., Loader=SafeLoader, ...)"},
                    {"pattern-not": "yaml.$LOAD(..., Loader=CSafeLoader, ...)"},
                ],
            )
        ],
    ),
)

CATEGORIES: dict[str, Category] = {RULE_PREFIX + r[0]: r[1] for r in _RULES}
SUMMARIES: dict[str, str] = {RULE_PREFIX + r[0]: r[2] for r in _RULES}
RULE_IDS: tuple[str, ...] = tuple(RULE_PREFIX + r[0] for r in _RULES)


def rules() -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for cls, category, _summary, severity, message, sanitizers, sinks in _RULES:
        rule: dict[str, object] = {
            "id": RULE_PREFIX + cls,
            "languages": ["python"],
            "severity": severity,
            "message": message,
            "metadata": {"category": category.value, "confidence": "MEDIUM"},
            "mode": "taint",
            "options": dict(_OPTIONS),
            "pattern-sources": WEB_SOURCES,
        }
        rule["pattern-sanitizers"] = [*_COMMON_SANITIZERS, *sanitizers]
        rule["pattern-sinks"] = sinks
        out.append(rule)
    return out


# --- 最小の YAML 出力（ブロック形式。文字列は JSON の二重引用符、複数行は |） -------------


def _scalar(v: object) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    raise TypeError(f"unsupported scalar {type(v).__name__}")


def _emit(obj: object, indent: int, out: list[str], *, first_prefix: str | None = None) -> None:
    pad = " " * indent
    if isinstance(obj, dict):
        for i, (k, v) in enumerate(obj.items()):
            lead = first_prefix if (i == 0 and first_prefix is not None) else pad
            if isinstance(v, str) and "\n" in v:
                out.append(f"{lead}{k}: |")
                out.extend(f"{pad}  {line}" if line else "" for line in v.rstrip("\n").split("\n"))
            elif isinstance(v, dict | list):
                out.append(f"{lead}{k}:")
                _emit(v, indent + 2, out)
            else:
                out.append(f"{lead}{k}: {_scalar(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                _emit(item, indent + 2, out, first_prefix=f"{pad}- ")
            else:
                out.append(f"{pad}- {_scalar(item)}")
    else:
        raise TypeError("top level must be a mapping or a list")


def render() -> str:
    out: list[str] = []
    _emit({"rules": rules()}, 0, out)
    return _HEADER + "\n".join(out) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render())
