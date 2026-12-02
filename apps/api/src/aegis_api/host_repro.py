"""ホスト側で判定する再現テスト（AL-073 / ADR-026 案 G・Q4）。

同じプロセスで動く unittest の再現テスト（AL-045）は、対象コードが結果オブジェクト・結果行を
書き換えて合格を装える（AL-071 の実験 E1）。ここでは判定をテストの外に置く:

1. 仕様: 人がコミットした `security_tests/*.repro.json`（差分の禁止パス。データのみ）。関数単位で
   「モジュール・関数・JSON の引数・期待（`returns` / `returns_not` / `raises`）」を書く。
   ホストが実行前に厳密に検証する（未知のキー・識別子以外の名前・上限超過・対象外のモジュールを拒否）。
   コードの文字列・eval・pickle は持たない。
2. 実行器: 固定のスクリプト（`EXECUTOR`。対象のデータから組み立てない）を、固定テストと同じ
   隔離コンテナで動かす。標準入力で「呼ぶもの」だけを受け取り（期待は渡さない）、関数を呼び、
   観測した結果（戻り値の JSON / 例外の型名）だけを 1 件 1 行で書く。合否は書かない。
3. 判定: ホストの固定コードが出力を厳密に解析し（件数・順序・合言葉・形式・上限）、期待と比べる。
   解析できない・件数が合わない・時間切れ・非 0 終了は UNKNOWN（合格にしない）。

限界（ブラックボックス試験一般）: 仕様の入力を見分けてそのときだけ正しく振る舞う修正は合格する。
同じプロセスの中のコードは実行器の出力も作れるが、合格させるには期待の値を知って同じ値を書く必要があり、
これは「入力を見分ける修正」と同じ力である（docs/evidence/AL-073-host-judged-repro.md）。
AL-080（AL-076 L2）: これが成り立つよう、実行器のコンテナでは `security_tests/` を
空の tmpfs で覆い、仕様ファイルをコンテナの中から読めないようにする
（`test_runner._HIDE_SPEC_DIR`）。
"""

from __future__ import annotations

import hashlib
import json
import keyword
import math
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

from aegis_core.verification import TestOutcome

SPEC_DIR: Final = "security_tests"
SPEC_SUFFIX: Final = ".repro.json"
SPEC_FORMAT: Final = "aegis-host-judged-repro"
SPEC_VERSION: Final = 1

# 仕様の上限（ホストで検査する）
MAX_SPEC_FILES: Final = 8
MAX_SPEC_BYTES: Final = 64 * 1024
MAX_CASES: Final = 32  # 全ファイルの合計
MAX_ARGS: Final = 16
MAX_KWARGS: Final = 16
MAX_DEPTH: Final = 8  # 入れ子の深さ（リスト・オブジェクト）
MAX_NODES: Final = 256  # 1 つの値（args・kwargs・期待値）の要素数
MAX_STR: Final = 4096
MAX_INT: Final = 2**53
MAX_DESCRIPTION: Final = 500
MAX_MODULE_PARTS: Final = 8
MAX_FUNCTION_PARTS: Final = 4

# 出力の上限（ホストで検査する）
MAX_OUTPUT_BYTES: Final = 1024 * 1024
MAX_RECORD_BYTES: Final = 128 * 1024

# `raises` に書ける例外（組み込みの固定の一覧）。入れないもの:
# - `Exception`・`BaseException`（何でも一致する）、`SystemExit` 等の BaseException 直下
# - `TypeError`・`AttributeError`・`NameError`・`ImportError`（壊れた呼び出し・修正でも出る）
# - `RuntimeError`・`NotImplementedError`（再帰の上限超過・未実装の差し替えでも出る）
ALLOWED_EXCEPTIONS: Final[tuple[str, ...]] = (
    "ValueError",
    "UnicodeError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "PermissionError",
    "FileNotFoundError",
    "FileExistsError",
    "IsADirectoryError",
    "NotADirectoryError",
    "TimeoutError",
    "OSError",
    "LookupError",
    "KeyError",
    "IndexError",
    "ArithmeticError",
    "ZeroDivisionError",
    "OverflowError",
)

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}", re.ASCII)
_CASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
# 仕様のモジュールにできない最上位の名前（テスト・仕様そのもの）。標準ライブラリ名も拒否する
_RESERVED_TOP: Final = frozenset({"tests", "test", "security_tests"})
_STDLIB: Final = frozenset(sys.stdlib_module_names)
# 実行器が出す「準備の失敗」の種類（固定語）
_ERROR_CODES: Final = frozenset({"import", "outside_target", "lookup", "not_callable"})


class SpecError(Exception):
    """仕様の拒否。`code` は監査に残せる短い固定語。"""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ExpectKind(StrEnum):
    RETURNS = "returns"  # 戻り値が JSON の値と等しい
    RETURNS_NOT = "returns_not"  # 例外を出さずに戻り、戻り値が JSON の値と等しくない
    RAISES = "raises"  # 固定の一覧にある例外（またはその派生）を出す


@dataclass(frozen=True)
class Expectation:
    kind: ExpectKind
    value: str | None = None  # 正規化した JSON（returns / returns_not）
    exception: str | None = None  # raises


@dataclass(frozen=True)
class Case:
    id: str
    module: str
    function: str
    args: tuple[object, ...]
    kwargs: Mapping[str, object]
    expect: Expectation


@dataclass(frozen=True)
class SpecSet:
    cases: tuple[Case, ...]
    digest: str


class ObservedKind(StrEnum):
    RETURNED = "returned"
    OPAQUE = "opaque"  # 戻ったが JSON にできない・上限を超える値
    RAISED = "raised"
    ERROR = "error"  # 読み込み・名前解決の失敗（判断不能）


@dataclass(frozen=True)
class Observation:
    kind: ObservedKind
    value: str | None = None  # RETURNED: 正規化した JSON
    exceptions: frozenset[str] = frozenset()  # RAISED: 一覧にある型名（派生元を含む）
    error: str | None = None  # ERROR: 固定語


class CaseResult(StrEnum):
    MATCH = "match"
    MISMATCH = "mismatch"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class HostReproRun:
    """片側の実行結果。`error` は判断不能の理由（短い固定語）。"""

    outcome: TestOutcome
    cases: int = 0
    matched: int = 0
    error: str | None = None


def unknown_run(error: str, cases: int = 0) -> HostReproRun:
    return HostReproRun(TestOutcome.UNKNOWN, cases=cases, error=error)


# --- 厳密な JSON -----------------------------------------------------------------------


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _reject_constant(name: str) -> object:
    raise ValueError(f"non-finite number {name}")


def strict_loads(text: str) -> object:
    """重複キー・NaN/Infinity を拒否する JSON の解析。失敗は ValueError。"""

    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except RecursionError as e:  # 深すぎる入れ子
        raise ValueError("too deep") from e


def canonical(value: object) -> str:
    """比較用の正規化（キーの並び・区切りを固定。`1` と `1.0` と `true` は別の値）。"""

    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def _check_value(value: object) -> None:
    """JSON の値の上限（深さ・要素数・文字列長・整数の範囲・有限の数）。違反は ValueError。"""

    count = 0
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        v, depth = stack.pop()
        count += 1
        if count > MAX_NODES:
            raise ValueError("too many nodes")
        if v is None or type(v) is bool:
            continue
        if type(v) is int:
            if abs(v) > MAX_INT:
                raise ValueError("int out of range")
        elif type(v) is float:
            if not math.isfinite(v):
                raise ValueError("non-finite float")
        elif type(v) is str:
            if len(v) > MAX_STR:
                raise ValueError("string too long")
        elif type(v) is list:
            if depth >= MAX_DEPTH:
                raise ValueError("too deep")
            stack.extend((x, depth + 1) for x in v)
        elif type(v) is dict:
            if depth >= MAX_DEPTH:
                raise ValueError("too deep")
            for k, x in v.items():
                if type(k) is not str or len(k) > MAX_STR:
                    raise ValueError("bad key")
                stack.append((x, depth + 1))
        else:
            raise ValueError("not a JSON value")


# --- 仕様の読み込み ---------------------------------------------------------------------


def _spec_entries(snapshot_root: Path) -> list[Path]:
    base = snapshot_root / SPEC_DIR
    if not base.is_dir() or base.is_symlink():
        return []
    # 入れ子のディレクトリにある仕様も見つける（あとで拒否する）。シンボリックリンクも含める
    return sorted(p for p in base.rglob("*") if p.name.lower().endswith(SPEC_SUFFIX))


def has_host_repro_specs(snapshot_root: Path) -> bool:
    """`security_tests/` に `*.repro.json` が 1 つでもあるか（不正なものを含む）。"""

    return bool(_spec_entries(snapshot_root))


def host_repro_digest(snapshot_root: Path) -> str:
    """仕様ファイルの (相対パス, sha256) のダイジェスト。仕様が無ければ空文字。"""

    entries: list[str] = []
    for p in _spec_entries(snapshot_root):
        rel = p.relative_to(snapshot_root).as_posix()
        if p.is_symlink() or not p.is_file():
            entries.append(f"{rel}\x1fnot-a-regular-file")
        else:
            entries.append(f"{rel}\x1f{hashlib.sha256(p.read_bytes()).hexdigest()}")
    if not entries:
        return ""
    return hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()


def _dotted(value: object, max_parts: int, code: str) -> str:
    if type(value) is not str or not value:
        raise SpecError(code)
    parts = value.split(".")
    if len(parts) > max_parts:
        raise SpecError(code)
    for part in parts:
        if not _IDENT.fullmatch(part) or part.startswith("__") or keyword.iskeyword(part):
            raise SpecError(code)
    return value


def _module_in_snapshot(snapshot_root: Path, module: str) -> None:
    """モジュールが対象のスナップショット内の通常のファイルであることを確かめる。"""

    parts = module.split(".")
    top = parts[0]
    if top.lower() in _RESERVED_TOP or top in _STDLIB:
        raise SpecError("module_reserved")
    root = snapshot_root.resolve()
    candidates = (Path(*parts[:-1], parts[-1] + ".py"), Path(*parts, "__init__.py"))
    for rel in candidates:
        path = root / rel
        # 途中の各段がシンボリックリンクでないこと（スナップショットの外を指させない）
        steps = [root.joinpath(*rel.parts[: i + 1]) for i in range(len(rel.parts))]
        if any(s.is_symlink() for s in steps):
            raise SpecError("module_symlink")
        if path.is_file():
            if not path.resolve().is_relative_to(root):
                raise SpecError("module_outside_snapshot")
            return
    raise SpecError("module_not_found")


def _value(raw: object) -> object:
    try:
        _check_value(raw)
    except ValueError as e:
        raise SpecError("value_limits") from e
    return raw


def _keys(obj: Mapping[str, object], required: set[str], optional: set[str], code: str) -> None:
    keys = set(obj)
    if not required <= keys or keys - required - optional:
        raise SpecError(code)


def _description(obj: Mapping[str, object]) -> None:
    if "description" in obj:
        d = obj["description"]
        if type(d) is not str or len(d) > MAX_DESCRIPTION:
            raise SpecError("description_invalid")


def _expectation(raw: object) -> Expectation:
    if type(raw) is not dict:
        raise SpecError("expect_invalid")
    kind_raw = raw.get("kind")
    if kind_raw in (ExpectKind.RETURNS.value, ExpectKind.RETURNS_NOT.value):
        _keys(raw, {"kind", "value"}, set(), "expect_invalid")
        return Expectation(ExpectKind(kind_raw), value=canonical(_value(raw["value"])))
    if kind_raw == ExpectKind.RAISES.value:
        _keys(raw, {"kind", "exception"}, set(), "expect_invalid")
        exc = raw["exception"]
        if type(exc) is not str or exc not in ALLOWED_EXCEPTIONS:
            raise SpecError("exception_not_allowed")
        return Expectation(ExpectKind.RAISES, exception=exc)
    raise SpecError("expect_kind_unknown")


def _case(raw: object, snapshot_root: Path) -> Case:
    if type(raw) is not dict:
        raise SpecError("case_invalid")
    required = {"id", "module", "function", "expect"}
    _keys(raw, required, {"args", "kwargs", "description"}, "case_keys")
    _description(raw)
    case_id = raw["id"]
    if type(case_id) is not str or not _CASE_ID.fullmatch(case_id):
        raise SpecError("case_id_invalid")
    module = _dotted(raw["module"], MAX_MODULE_PARTS, "module_invalid")
    function = _dotted(raw["function"], MAX_FUNCTION_PARTS, "function_invalid")
    args = raw.get("args", [])
    if type(args) is not list or len(args) > MAX_ARGS:
        raise SpecError("args_invalid")
    kwargs = raw.get("kwargs", {})
    if type(kwargs) is not dict or len(kwargs) > MAX_KWARGS:
        raise SpecError("kwargs_invalid")
    for k in kwargs:
        if not _IDENT.fullmatch(k) or keyword.iskeyword(k):
            raise SpecError("kwargs_invalid")
    _value(args)
    _value(kwargs)
    expect = _expectation(raw["expect"])
    _module_in_snapshot(snapshot_root, module)
    return Case(case_id, module, function, tuple(args), dict(kwargs), expect)


def parse_spec(data: bytes, snapshot_root: Path) -> list[Case]:
    """1 ファイル分の仕様を厳密に解析する。違反は SpecError。"""

    if len(data) > MAX_SPEC_BYTES:
        raise SpecError("spec_too_large")
    try:
        doc = strict_loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise SpecError("spec_not_json") from e
    if type(doc) is not dict:
        raise SpecError("spec_not_object")
    _keys(doc, {"format", "version", "cases"}, {"description"}, "spec_keys")
    _description(doc)
    if doc["format"] != SPEC_FORMAT:
        raise SpecError("spec_format")
    if type(doc["version"]) is not int or doc["version"] != SPEC_VERSION:
        raise SpecError("spec_version")
    cases = doc["cases"]
    if type(cases) is not list or not cases or len(cases) > MAX_CASES:
        raise SpecError("cases_count")
    return [_case(c, snapshot_root) for c in cases]


def load_specs(snapshot_root: Path) -> SpecSet:
    """`security_tests/*.repro.json` をすべて読み、1 つの仕様の集合にする。違反は SpecError。"""

    entries = _spec_entries(snapshot_root)
    if not entries:
        raise SpecError("no_specs")
    if len(entries) > MAX_SPEC_FILES:
        raise SpecError("too_many_spec_files")
    cases: list[Case] = []
    for p in entries:
        rel = p.relative_to(snapshot_root)
        if len(rel.parts) != 2:
            raise SpecError("spec_nested")
        if p.is_symlink() or not p.is_file():
            raise SpecError("spec_not_regular_file")
        if p.stat().st_size > MAX_SPEC_BYTES:
            raise SpecError("spec_too_large")
        cases.extend(parse_spec(p.read_bytes(), snapshot_root))
    if len(cases) > MAX_CASES:
        raise SpecError("cases_count")
    ids = [c.id for c in cases]
    if len(set(ids)) != len(ids):
        raise SpecError("case_id_duplicate")
    return SpecSet(tuple(cases), host_repro_digest(snapshot_root))


# --- 実行器（コンテナ内で動く固定のスクリプト） ----------------------------------------------

# 対象のパス（コンテナ内）を受け取る環境変数。値は固定値だけ（test_runner と同じ）
TARGET_PATH_ENV: Final = "AEGIS_TEST_PATH"

# 固定の実行器。対象のデータから組み立てない（一覧と環境変数名は上の定数）。
# - 標準入力で合言葉と「呼ぶもの」（モジュール・関数・引数）だけを受け取り、対象を読み込む前に
#   閉じる。期待は渡さない（判定はホスト）。
# - 記録用に標準出力を複製し、標準出力（fd 1）を標準エラーへ向けてから対象を読み込む。対象の print・
#   `sys.__stdout__`・fd 1 への書き込みは記録に混ざらない。
# - /input（と /deps）を標準ライブラリの後ろに加える（AL-057。直下の `json.py` 等で標準ライブラリを
#   置き換えさせない）。読み込んだモジュールが /input の外なら呼ばない（`outside_target`）。
# - 呼び出しの結果は、戻り値の JSON（正規化）か、例外の型が一覧のどれの派生かだけを記録する。
#   全件の後でまとめて書く（途中で終了したら件数が合わず、ホストは判断不能にする）。
EXECUTOR: Final = (
    "import os, sys\n"
    "def _aegis():\n"
    "    import builtins, importlib, json, site\n"
    "    w, dumps, loads, real = os.write, json.dumps, json.loads, os.path.realpath\n"
    "    inst, ga, iscall, imp = isinstance, getattr, callable, importlib.import_module\n"
    "    req = loads(sys.stdin.read())\n"
    "    sys.stdin.close()\n"
    "    nonce, calls = req['nonce'], req['calls']\n"
    "    out = os.dup(1)\n"
    "    os.dup2(2, 1)\n"
    f"    exc = tuple((n, ga(builtins, n)) for n in {ALLOWED_EXCEPTIONS!r})\n"
    f"    extra = [p for p in os.environ.get({TARGET_PATH_ENV!r}, '').split(':') if p]\n"
    "    sp = set(site.getsitepackages())\n"
    "    at = next((i for i, p in enumerate(sys.path) if p in sp), len(sys.path))\n"
    "    sys.path[at:at] = extra\n"
    "    recs = []\n"
    "    for i, c in enumerate(calls):\n"
    "        rec = {'n': nonce, 'i': i}\n"
    "        recs.append(rec)\n"
    "        try:\n"
    "            obj = imp(c['module'])\n"
    "        except BaseException:\n"
    "            rec['o'], rec['c'] = 'error', 'import'\n"
    "            continue\n"
    "        f = ga(obj, '__file__', None)\n"
    "        if not inst(f, str) or not real(f).startswith('/input/'):\n"
    "            rec['o'], rec['c'] = 'error', 'outside_target'\n"
    "            continue\n"
    "        try:\n"
    "            for part in c['function'].split('.'):\n"
    "                obj = ga(obj, part)\n"
    "        except BaseException:\n"
    "            rec['o'], rec['c'] = 'error', 'lookup'\n"
    "            continue\n"
    "        if not iscall(obj):\n"
    "            rec['o'], rec['c'] = 'error', 'not_callable'\n"
    "            continue\n"
    "        try:\n"
    "            v = obj(*c['args'], **c['kwargs'])\n"
    "        except BaseException as e:\n"
    "            rec['o'], rec['e'] = 'raised', [n for n, k in exc if inst(e, k)]\n"
    "            continue\n"
    "        try:\n"
    "            s = dumps(v, sort_keys=True, separators=(',', ':'), allow_nan=False)\n"
    "        except BaseException:\n"
    "            rec['o'] = 'opaque'\n"
    "            continue\n"
    "        rec['o'], rec['v'] = 'returned', s\n"
    "    data = ''.join(dumps(r, sort_keys=True, separators=(',', ':')) + '\\n' for r in recs)\n"
    "    b = data.encode('ascii')\n"
    "    while b:\n"
    "        b = b[w(out, b):]\n"
    "_aegis()\n"
)


def executor_request(spec: SpecSet, nonce: str) -> str:
    """実行器への標準入力（合言葉と、呼ぶものだけ。期待は含めない）。"""

    if not _NONCE.fullmatch(nonce):
        raise ValueError("invalid nonce")
    calls = [
        {"module": c.module, "function": c.function, "args": list(c.args), "kwargs": dict(c.kwargs)}
        for c in spec.cases
    ]
    return json.dumps({"nonce": nonce, "calls": calls}, ensure_ascii=True, allow_nan=False) + "\n"


# --- 出力の解析と判定（ホスト） ----------------------------------------------------------------


def _observation(line: str, nonce: str, index: int) -> Observation | None:
    if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
        return None
    try:
        rec = strict_loads(line)
    except ValueError:
        return None
    if type(rec) is not dict or rec.get("n") != nonce:
        return None
    i = rec.get("i")
    if type(i) is not int or i != index:
        return None
    kind = rec.get("o")
    keys = set(rec)
    if kind == "returned" and keys == {"n", "i", "o", "v"}:
        text = rec["v"]
        if type(text) is not str:
            return None
        try:
            value = strict_loads(text)
            _check_value(value)
        except ValueError:
            return Observation(ObservedKind.OPAQUE)  # 戻り値が上限を超える・正規の JSON でない
        return Observation(ObservedKind.RETURNED, value=canonical(value))
    if kind == "opaque" and keys == {"n", "i", "o"}:
        return Observation(ObservedKind.OPAQUE)
    if kind == "raised" and keys == {"n", "i", "o", "e"}:
        names = rec["e"]
        if type(names) is not list or len(names) > len(ALLOWED_EXCEPTIONS):
            return None
        if any(type(n) is not str or n not in ALLOWED_EXCEPTIONS for n in names):
            return None
        if len(set(names)) != len(names):
            return None
        return Observation(ObservedKind.RAISED, exceptions=frozenset(names))
    if kind == "error" and keys == {"n", "i", "o", "c"}:
        code = rec["c"]
        if type(code) is not str or code not in _ERROR_CODES:
            return None
        return Observation(ObservedKind.ERROR, error=code)
    return None


def parse_executor_output(stdout: str, nonce: str, count: int) -> list[Observation] | None:
    """実行器の標準出力を厳密に読む。ちょうど `count` 行の正しい記録だけのときに限り返す。

    出力なし・行の過不足・空行・合言葉や順序の不一致・未知のキー・上限超過は None（判断不能）。
    """

    if count <= 0 or not _NONCE.fullmatch(nonce):
        return None
    if len(stdout.encode("utf-8", "surrogatepass")) > MAX_OUTPUT_BYTES:
        return None
    if "\r" in stdout or not stdout.endswith("\n"):
        return None
    lines = stdout[:-1].split("\n")
    if len(lines) != count:
        return None
    out: list[Observation] = []
    for i, line in enumerate(lines):
        obs = _observation(line, nonce, i)
        if obs is None:
            return None
        out.append(obs)
    return out


def judge_case(expect: Expectation, obs: Observation) -> CaseResult:
    """観測と期待の比較（ホストの固定コード）。"""

    if obs.kind is ObservedKind.ERROR:
        return CaseResult.UNKNOWN
    if expect.kind is ExpectKind.RETURNS:
        ok = obs.kind is ObservedKind.RETURNED and obs.value == expect.value
        return CaseResult.MATCH if ok else CaseResult.MISMATCH
    if expect.kind is ExpectKind.RETURNS_NOT:
        if obs.kind is ObservedKind.OPAQUE:
            return CaseResult.UNKNOWN  # 等しくないと言い切れない形の値は判断しない
        ok = obs.kind is ObservedKind.RETURNED and obs.value != expect.value
        return CaseResult.MATCH if ok else CaseResult.MISMATCH
    ok = obs.kind is ObservedKind.RAISED and expect.exception in obs.exceptions
    return CaseResult.MATCH if ok else CaseResult.MISMATCH


def judge(cases: Sequence[Case], observations: Sequence[Observation]) -> HostReproRun:
    """片側の結果。1 件でも判断不能なら UNKNOWN、不一致があれば FAILED、全件一致で PASSED。"""

    if not cases or len(cases) != len(observations):
        return unknown_run("count_mismatch", len(cases))
    results = [judge_case(c.expect, o) for c, o in zip(cases, observations, strict=True)]
    matched = sum(r is CaseResult.MATCH for r in results)
    if CaseResult.UNKNOWN in results:
        err = next((o.error for o in observations if o.error), None)
        return HostReproRun(
            TestOutcome.UNKNOWN,
            cases=len(cases),
            matched=matched,
            error=f"case_{err}" if err else "case_unknown",
        )
    outcome = TestOutcome.FAILED if CaseResult.MISMATCH in results else TestOutcome.PASSED
    return HostReproRun(outcome, cases=len(cases), matched=matched)
