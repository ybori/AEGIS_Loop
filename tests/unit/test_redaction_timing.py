"""AL-118 再々レビュー N2: マスクの規則がどれも入力長に線形の時間で終わる（T06 / NFR06）。

再々レビューで、R3 の回帰試験（短い断片の繰り返し）に含まれない「前置き + 長い連なり +
区切り」の形で、2 つの規則（``_ATTR``・``_USER_FLAG``）が 2 乗の時間だった（20 万文字で
209 秒・91 秒）。規則を足すたびに試験の一覧を手で足す方式では漏れるため、この試験は規則を
**モジュールから列挙**して入力を作る:

- 正規表現の規則: ``aegis_core.redaction`` の中のすべての
  ``re.Pattern``（モジュールの変数・タプル・辞書の中）。
  正規表現の構文木から一致する見本の文字列を作り、その先頭の断片（すべての長さ）の繰り返しと、
  繰り返しの節ごとの「前置き + 長い連なり」を 20 万文字にして、(1) 規則そのものの走査
  （``finditer``）、(2) ``contains_secret``・``redact_text``・``diff_contains_secret`` の
  時間を測る。
- 手続きの規則: ``_mask_*``・``*_spans``・``_diff_*`` の関数。下の ``_PROCEDURE_FRAGMENTS`` に
  断片が無い手続きがあれば試験は落ちる（新しい手続きは断片を足すまで通らない）。
- 再々レビューの調査（dos.py）の組み立てた最悪の形 47 種。

時間は CPU 時間（``time.process_time``）。上限は 1 回の呼び出しにつき 2 秒（この機械で、
線形の規則は 20 万文字で 0.3 秒未満。2 乗の規則は 20 万文字で 90 秒を超える）。
"""

from __future__ import annotations

import inspect
import re
import time
from collections.abc import Callable, Iterator

import pytest

from aegis_core import redaction
from aegis_core.redaction import contains_secret, redact_text

pytestmark = pytest.mark.safety

_N = 200_000
_LIMIT_S = 2.0
_diff_gate: Callable[[str], bool] = getattr(redaction, "diff_contains_secret", contains_secret)

try:  # Python 3.11 以降
    import re._constants as _c  # type: ignore[import-not-found]
    import re._parser as _p  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    import sre_constants as _c  # type: ignore[no-redef]
    import sre_parse as _p  # type: ignore[no-redef]


# -- 規則の列挙 ---------------------------------------------------------------------------


def _patterns() -> dict[str, re.Pattern[str]]:
    """モジュールの中のすべての正規表現（名前 → パターン）。タプル・辞書の中も含める。"""

    found: dict[str, re.Pattern[str]] = {}

    def visit(name: str, obj: object, depth: int = 0) -> None:
        if isinstance(obj, re.Pattern):
            found[name] = obj
        elif depth < 3 and isinstance(obj, (tuple, list)):
            for i, item in enumerate(obj):
                visit(f"{name}[{i}]", item, depth + 1)
        elif depth < 3 and isinstance(obj, dict):
            for k, item in obj.items():
                visit(f"{name}[{k!r}]", item, depth + 1)

    for name, obj in vars(redaction).items():
        if not name.startswith("__"):
            visit(name, obj)
    return found


def _procedures() -> set[str]:
    return {
        name
        for name, obj in vars(redaction).items()
        if inspect.isfunction(obj)
        and obj.__module__ == redaction.__name__
        and (name.startswith(("_mask_", "_diff_")) or name.endswith("_spans"))
        and name not in _NOT_RULES
    }


# 規則ではない手続き（伏せる範囲の一覧を受けて置き換えるだけ。どの規則の試験でも通る）
_NOT_RULES = frozenset({"_apply_spans"})


# 固定の長さの入力にだけ fullmatch で使う規則（走査には使わない）。上限はモジュールの呼び出し元が
# 守る（`_unquoted_exempt` は 256 文字・`_value_spans` の行頭は 256 文字）。この一覧の規則は、
# 上限の長さの入力で fullmatch の時間を測り、走査で使われていないことをソースで確かめる。
_FULLMATCH_ONLY = {"_UNQUOTED_EXEMPT": 256, "_LEAD": 256, "_LOG_LEAD": 256}


# -- 正規表現の構文木から見本の文字列を作る -------------------------------------------------

_CANDIDATES = "aZ0_ .-:=,;\"'<>/()[]{}\t\n#@$%&*+!?|\\~`x9"


def _cat_ok(cat: object, ch: str) -> bool:
    name = str(cat)
    neg = "NOT_" in name
    if "DIGIT" in name:
        r = ch.isdigit()
    elif "SPACE" in name:
        r = ch.isspace()
    elif "WORD" in name:
        r = ch.isalnum() or ch == "_"
    elif "LINEBREAK" in name:
        r = ch == "\n"
    else:  # pragma: no cover
        r = False
    return r != neg


def _in_set(items: list[tuple[object, object]], ch: str) -> bool:
    neg = False
    hit = False
    for op, av in items:
        if op is _c.NEGATE:
            neg = True
        elif op is _c.LITERAL:
            hit |= ord(ch) == av
        elif op is _c.RANGE:
            lo, hi = av  # type: ignore[misc]
            hit |= lo <= ord(ch) <= hi
        elif op is _c.CATEGORY:
            hit |= _cat_ok(av, ch)
    return hit != neg


def _pick(items: list[tuple[object, object]]) -> str:
    for ch in _CANDIDATES:
        if _in_set(items, ch):
            return ch
    for code in range(32, 0x3100):
        if _in_set(items, chr(code)):
            return chr(code)
    return ""


class _Gen:
    """見本の文字列と、繰り返しの節ごとの（前置き, 繰り返す 1 個分）を作る。"""

    def __init__(self) -> None:
        self.groups: dict[int, str] = {}
        self.repeats: list[tuple[str, str]] = []

    def seq(self, items: object, prefix: str) -> str:
        out = ""
        for op, av in items:  # type: ignore[attr-defined]
            out += self.one(op, av, prefix + out)
        return out

    def one(self, op: object, av: object, prefix: str) -> str:
        if op is _c.LITERAL:
            return chr(av)  # type: ignore[arg-type]
        if op is _c.NOT_LITERAL:
            return "a" if av != ord("a") else "b"
        if op is _c.ANY:
            return "a"
        if op is _c.IN:
            return _pick(av)  # type: ignore[arg-type]
        if op is _c.BRANCH:
            return self.seq(av[1][0], prefix)  # type: ignore[index]
        if op is _c.SUBPATTERN:
            gid, _add, _del, sub = av  # type: ignore[misc]
            s = self.seq(sub, prefix)
            if gid:
                self.groups[gid] = s
            return s
        if op is _c.ATOMIC_GROUP:
            return self.seq(av, prefix)
        if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, getattr(_c, "POSSESSIVE_REPEAT", None)):
            lo, _hi, sub = av  # type: ignore[misc]
            unit = self.seq(sub, prefix)
            if unit:
                self.repeats.append((prefix, unit))
            return unit * max(lo, 1)
        if op is _c.GROUPREF:
            return self.groups.get(av, "")  # type: ignore[call-overload]
        if op is _c.GROUPREF_EXISTS:
            _gid, yes, no = av  # type: ignore[misc]
            return self.seq(no or yes, prefix)
        return ""  # 位置の条件（AT・前後読み）は文字を作らない


def _fragments(pat: re.Pattern[str]) -> tuple[list[str], list[tuple[str, str]]]:
    gen = _Gen()
    sample = gen.seq(_p.parse(pat.pattern, pat.flags), "")
    prefixes = sorted({sample[:k] for k in range(1, len(sample) + 1)})
    return prefixes, gen.repeats


def _repeat(frag: str, n: int = _N) -> str:
    return (frag * (n // max(len(frag), 1) + 1))[:n]


def _texts(pat: re.Pattern[str]) -> Iterator[str]:
    prefixes, repeats = _fragments(pat)
    for frag in prefixes:
        yield _repeat(frag)
    for head, unit in repeats:
        yield head + _repeat(unit, _N - len(head))
        yield _repeat(head + unit * 64)


# -- 手続きの規則の断片（新しい手続きは、ここに足すまで試験が落ちる） -------------------------

_PROCEDURE_FRAGMENTS: dict[str, list[str]] = {
    "_mask_pem": ["-----BEGIN a-----", "-----BEGIN a-----x-----END a", "-----END a-----"],
    "_mask_jwt_run": ["eyJ.", "eyJa.", "a.eyJ", "eyJ-a."],
    "_mask_jwt": ["eyJ", "eyJa.b"],
    "_mask_url_token": ["a://", "://a@", "a://b/@", "a://b:c"],
    "_mask_url": ["://", "x://a"],
    "_mask_named": ["password：", "api_key\u00a0=\u3000", "pass\u0301word = '"],
    "_assignment_spans": ["password: ", "a=", "token=f(", "password: |\n", "password = (\n"],
    "_structural_spans": ["<a ", "-u=", "mysql -p", "machine password ", "ENV a "],
    "_mask_short_b64": ["aGk=", "aGVsbG8="],
    "_quoted_spans": ['password="', "password='a' + ", 'password="""'],
    "_block_spans": ["password:\n  ", " password: |\n  x\n"],
    "_value_spans": ["password: x\n  y\n", "password = <<E\n"],
    "_value_group_spans": ["fromhex('", "IDENTIFIED BY '"],
    "_command_spans": ["-u ", "-u=.", "--user:", "docker login -p", "mongo -p "],
    "_htpasswd_spans": ["htpasswd -b ", "htpasswd ", "htpasswd -C -b a b "],
    "_netrc_spans": ["machine h login u password ", "password "],
    "_env_spans": ["ENV PASSWORD ", "set -x TOKEN "],
    "_markup_spans": ["<a ", "<password>", '<a name="password" ', "<x a=", "<p><value>"],
    "_pair_spans": ["name: password\n", '{"name": "token", ', "value: "],
    "_fallback_spans": ["password || '", "?? '", " or '", "token ?? "],
    "_call_spans": [".password(", "setToken('", ".with", "PASSWORD('"],
    "_hcl_spans": ['variable "token" {\n', 'variable "a" {'],
    "_heredoc_spans": ["password = <<E\n", "<<"],
    "_pydantic_spans": ["password\n  input_value=", "input_value="],
    "_cut_tail_spans": ["<password>", '<a name="password" value="'],
    "_diff_lines_suspect": ["+password = '", "+a: b\n", "@@ password\n", "+++ b/a.py\n"],
    "_diff_line_facts": ["+password: ", "+(a: ", '+"password', "+<password>", "+<![CDATA["],
    "_diff_line_opens": ["+password:\n", "+password // ", "+password <<E\n", "+token)"],
    "_diff_has_name": ["+password_ref ", "+a.b-c "],
    "_diff_secret_name": ["+password_name "],
    "_diff_is_reference_name": ["+token_ttl "],
    "_diff_quoted_is_value": ['+"password required" ', "+'${a}' "],
    "_diff_word_is_value": ["+a=$", "+a=*&!~", "+a=1234 "],
}

# 再々レビューの dos.py の組み立てた最悪の形（「前置き + 長い連なり + 区切り」を含む）


def _dos_cases(n: int) -> dict[str, str]:
    a = "a" * n
    return {
        "attr_run_eq": "<x " + "a" * (n - 6) + "=>",
        "attr_dots_eq": "<x " + ("a." * n)[: n - 6] + "=>",
        "attr_many_tags": ("<x " + "a" * 2000 + "=>") * (n // 2006),
        "user_flag_dot": ("-u." * n)[:n],
        "user_flag_comma": ("-u," * n)[:n],
        "user_flag_long": ("--user." * n)[:n],
        "user_flag_eq": ("-u=." * n)[:n],
        "exempt_parens": ("password=a(" + ")" * 240 + "x\n") * (n // 253),
        "exempt_brackets": ("token=a[" + "]" * 240 + "x\n") * (n // 250),
        "exempt_dollar": ("token=$" + "{" * 240 + "x\n") * (n // 249),
        "hi_ent_sym": "x" + "+" * (n - 1),
        "xoxb_dash": "xoxb-" + "-" * (n - 5),
        "pem_begin_name": "-----BEGIN " + a[: n - 11],
        "pem_many_begin": ("-----BEGIN a-----") * (n // 17),
        "pem_many_end_partial": "-----BEGIN a-----" + ("-----END a") * (n // 10),
        "url_many": ("a://" * (n // 4 - 1)) + "b@c",
        "url_slash": "x://" + ("/a" * (n // 2 - 3)) + "@h",
        "jwt_lazy": "eyJ" + ".a" * (n // 2 - 2),
        "jwt_noeyj_then": ("a." * (n // 2 - 2)) + "eyJ",
        "yaml_nested_blocks": "".join(" " * i + "password:\n" for i in range(1400)),
        "yaml_block_long": "password: |\n" + ("  x\n" * (n // 4)),
        "keys_on_long_line": ("password: [ " * (n // 12)),
        "colon_keys_many": "x" + ("password: a " * (n // 12)),
        "eq_keys_ext": "password=a " + ("b " * (n // 2 - 6)),
        "eq_lookahead": "password=a " + ("b.b.b.b.b " * (n // 10 - 2)),
        "esc_quote_unclosed": ('token=\\"' + "a" * 100 + " ") * (n // 109),
        "esc8_quote": ("token=" + "\\" * 8 + '"x ') * (n // 18),
        "triple_unclosed_many": ('password="""a\n') * (n // 14),
        "comma_sep": ("'password', " * (n // 12)),
        "is_sep": ("password is " * (n // 12)),
        "dash_sep": ("--password " * (n // 11)),
        "ann": ("token: Optional[" + "a" * 120 + "] = ") * (n // 140),
        "concat64": "password = " + ('"a" + ' * (n // 7)),
        "mysql_line": "mysql " + ("-p." * (n // 3)),
        "netrc": "machine " + ("password " * (n // 9)),
        "env_line": ("ENV PASSWORD " + "a " * 5000 + "\n") * (n // 10014),
        "sql_ident": ("IDENTIFIED BY '" + "\\a" * 1000 + "\n") * (n // 2016),
        "tag_body": ("<password>" + "a" * 1000) * (n // 1010),
        "tags_open": ("<password " * (n // 10)),
        "hexcall": ("fromhex('" + "a" * 1000 + "x") * (n // 1010),
        "conn_str_ws": ("password" + " " * 1000 + "=") * (n // 1009),
        "authz_ws": ("token" + " " * 1000) * (n // 1005),
        "netrc_line": ("login " + "x" * 100 + "\n") * (n // 107),
        "name_long": "a" * (n - 2) + "=1",
        "name_unicode": ("\u0430" * (n - 2)) + "=1",
        "lines_many_bol": ("x" * 5000 + " password:\n") * (n // 5011),
        # 再々レビューで足した規則の最悪の形（前置き + 長い連なり + 区切り）
        "pair_names": ("name: password\n" * (n // 15)),
        "pair_value_far": "name: password\n" + "x" * (n - 30) + "\nvalue: a",
        "fallback_ops": ("password || " * (n // 12)),
        "fallback_no_quote": "password " + "|| a " * (n // 5),
        "call_open": (".password(" * (n // 10)),
        "call_unclosed": '.password("' + "a" * (n - 12),
        "heredoc_many": ("password = <<E" + "\n") * (n // 15),
        "heredoc_distinct": "".join(f"password = <<E{i}\n" for i in range(n // 20)),
        "hcl_unclosed": ('variable "token" {\n' * (n // 19)),
        "pydantic_many": ("password\n  input_value=" * (n // 24)),
        "cut_tail_lt": "<" * n,
        "unicode_seps": ("api_key\u00a0=\u3000" * (n // 10)),
        "diff_lines": ("+password_hint = x\n" * (n // 19)),
        "log_prefix_lines": ("WARNING:root:password:\n" * (n // 23)),
        # この試験で見つけた既存の規則の 2 乗（_SPLIT_TOKEN。8d15287 で 8 万文字 46.7 秒）
        "split_token_ws": '"gho_"' + " " * (n - 6),
        "diff_block_kw_ws": "+" + " " * (n - 8) + "if a:\n",
    }


# -- 試験 --------------------------------------------------------------------------------


def _cpu(fn: Callable[[str], object], text: str) -> float:
    start = time.process_time()
    fn(text)
    return time.process_time() - start


def test_rules_are_enumerated() -> None:
    """列挙が空・極端に少ない（列挙の仕組みが壊れた）ときに気付く。"""

    pats = _patterns()
    assert len(pats) >= 40, sorted(pats)
    assert {"_KEY", "_ATTR", "_USER_FLAG", "_TAG", "_NETRC_LINE"} <= set(pats)


def test_every_procedure_has_fragments() -> None:
    """新しい手続きの規則は、断片を _PROCEDURE_FRAGMENTS に足すまでこの試験が落ちる。"""

    missing = _procedures() - set(_PROCEDURE_FRAGMENTS)
    assert not missing, missing


def test_fullmatch_only_rules_are_not_used_for_scanning() -> None:
    src = inspect.getsource(redaction)
    for name in _FULLMATCH_ONLY:
        if name not in vars(redaction):
            continue
        uses = set(re.findall(rf"\b{name}\.(\w+)\(", src))
        assert uses <= {"fullmatch"}, (name, uses)


@pytest.mark.parametrize("name", sorted(_patterns()))
def test_every_regex_rule_scans_in_linear_time(name: str) -> None:
    pat = _patterns()[name]
    bound = _FULLMATCH_ONLY.get(name.split("[")[0])
    for text in _texts(pat):
        start = time.process_time()
        if bound is not None:
            pat.fullmatch(text[:bound])
        else:
            for _ in pat.finditer(text):
                pass
        elapsed = time.process_time() - start
        assert elapsed < _LIMIT_S, (name, text[:40], elapsed)


def _public_texts() -> Iterator[tuple[str, str]]:
    seen: set[str] = set()
    for name, pat in sorted(_patterns().items()):
        if name.split("[")[0] in _FULLMATCH_ONLY:
            continue
        prefixes, repeats = _fragments(pat)
        frags = [*prefixes[-1:], *(h + u for h, u in repeats[:4]), *(u for _h, u in repeats[:4])]
        for frag in frags:
            if frag and frag not in seen:
                seen.add(frag)
                yield name, _repeat(frag)
    for name, frags in sorted(_PROCEDURE_FRAGMENTS.items()):
        for frag in frags:
            if frag not in seen:
                seen.add(frag)
                yield name, _repeat(frag)


@pytest.mark.parametrize(
    "fn", [contains_secret, redact_text, _diff_gate], ids=["contains", "redact", "diff_gate"]
)
def test_every_rule_public_functions_finish_on_200k(fn: Callable[[str], object]) -> None:
    worst = (0.0, "")
    for name, text in _public_texts():
        elapsed = _cpu(fn, text)
        worst = max(worst, (elapsed, name))
        assert elapsed < _LIMIT_S, (name, text[:40], elapsed)


@pytest.mark.parametrize("case", sorted(_dos_cases(_N)))
@pytest.mark.parametrize(
    "fn", [contains_secret, redact_text, _diff_gate], ids=["contains", "redact", "diff_gate"]
)
def test_constructed_worst_cases_finish_on_200k(fn: Callable[[str], object], case: str) -> None:
    text = _dos_cases(_N)[case]
    assert _cpu(fn, text) < _LIMIT_S, case


def test_quadratic_regressions_reported_by_the_review() -> None:
    """再々レビュー N2 の 2 形式（旧コードで 20 万文字 209 秒・91 秒）。

    19,990 文字の redact_text も確かめる。
    """

    for text in ("<x " + "a" * (_N - 5) + "=>", ("-u=." * _N)[:_N]):
        assert _cpu(contains_secret, text) < _LIMIT_S
        assert _cpu(redact_text, text[:19990]) < 0.5
