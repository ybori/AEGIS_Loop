"""Trivy が版と照合しない依存の指定（AL-121 再レビュー R4-N2 / FR05 NFR12）。

Trivy は依存を「名前と固定の版」で脆弱性 DB と照合する。版を固定していない指定は、ファイルが
Results に出ても照合されない。中身を構文解析だけで読み（実行しない）、照合されない依存を数える。

- ``requirements.txt``（Trivy が読んだもの）の依存の行のうち、Trivy が照合すると実測した形
  （``名前==版``。docs/evidence/AL-121-scanner-gaps.md §9）に厳密に当たらないもの
  （``>=``・範囲・``===``・ワイルドカード・URL・VCS・``-e``・パス・タブ・知らないオプション等）を数える
  （``unpinned_dependency``）。判定は実ツールより狭い側に倒す（照合されたかもしれない行を数えすぎる
  ことはあっても、照合されない行を照合済みにしない）。
- 依存の定義（pyproject.toml 等）の依存の名前を取り出し、同じディレクトリの同じ生態系の
  ロックファイルの中に全てあるかを照合する（``no_lockfile``）。名前を取り出せない定義・読めないロックファイルは
  照合できないので欠け（検査不能を合格にしない）。

対象由来の文字列は件数の判定にだけ使い、結果（理由と件数）に含めない。
"""

from __future__ import annotations

import ast
import configparser
import json
import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass

# --- requirements（pip の書式） ----------------------------------------------------------

_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
# Trivy 0.76.2 が照合すると固定イメージで実測した版の書き方（の一部。v 付き・大文字・- 区切り等は
# 照合されたが、ここでは数える側に倒す）
_PIN_VERSION = (
    r"(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?"
    r"(?:\+[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?"
)
# 1 つの物理行で Trivy が照合する形: 先頭の空白（タブは不可）・extras・== の前後の空白・
# 環境マーカー（; 以降）・--hash・空白の後のコメント
_PINNED_LINE = re.compile(
    rf" *{_NAME}(?:\[[A-Za-z0-9._, -]*\])? *== *{_PIN_VERSION}"
    r"(?: *;[^#\\]*)?(?: +--hash=[A-Za-z0-9:]+)*(?:[ \t]+#.*)? *"
)
# 続きの行のうち、照合に関係しないもの（--hash だけ）
_HASH_ONLY = re.compile(r"[ \t]*(?:--hash=[A-Za-z0-9:]+[ \t]*)+\\?")
# pip のコメント（行頭か空白の後の # から行末）
_PIP_COMMENT = re.compile(r"(?:^|\s)#.*")
# pip: 空白と # だけの行は続きの行にしない（pip の join_lines と同じ）
_COMMENT_ONLY = re.compile(r"\s*#")
_REQ_NAME = re.compile(rf"\s*({_NAME})\s*(?=\Z|[\[;=<>!~@(,\s])")
_INCLUDE_OPTIONS = frozenset({"-r", "-c", "--requirement", "--constraint"})
_INCLUDE_LONG_PREFIXES = ("--requirement=", "--constraint=")
# 依存を足さない pip の全体のオプション（Trivy も読まない）
_GLOBAL_OPTIONS = frozenset(
    {
        "-i",
        "--index-url",
        "--extra-index-url",
        "--no-index",
        "-f",
        "--find-links",
        "--pre",
        "--trusted-host",
        "--prefer-binary",
        "--require-hashes",
        "--only-binary",
        "--no-binary",
        "--use-feature",
    }
)


@dataclass(frozen=True)
class RequirementsInfo:
    """requirements の解析の結果。"""

    unmatched: int  # Trivy が版と照合しない依存の指定の数（-r・-c は含めない）
    names: frozenset[str]  # 名前を取り出せた依存（正規化済み。版の固定の有無を問わない）
    unnamed: int  # 名前を取り出せない依存の指定（URL・パス・-e・知らないオプション等）
    includes: int  # -r・-c の数（先のファイルは trivy._include_gaps が数える）


def py_name(name: str) -> str:
    """PEP 503 の正規化。"""

    return re.sub(r"[-_.]+", "-", name).lower()


def _physical_lines(text: str) -> list[str]:
    # Trivy（Go の bufio.ScanLines）と同じく \n で区切り、行末の \r を 1 つ除く。\x0b・\x0c 等で
    # 区切らない（区切ると Trivy が 1 行として照合しない行を照合済みとみなしうる）
    return [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]


def _logical_groups(text: str) -> list[list[str]]:
    """行末の \\ で続く物理行をまとめる（pip と同じ。コメントだけの行は続けない）。"""

    groups: list[list[str]] = []
    current: list[str] = []
    for line in _physical_lines(text):
        continues = line.endswith("\\") and not _COMMENT_ONLY.match(line)
        if current:
            current.append(line)
            if not continues:
                groups.append(current)
                current = []
        elif continues:
            current = [line]
        else:
            groups.append([line])
    if current:
        groups.append(current)
    return groups


def _is_include(tok: str) -> bool:
    return (
        tok in _INCLUDE_OPTIONS
        or tok.startswith(_INCLUDE_LONG_PREFIXES)
        or (tok[:2] in ("-r", "-c") and not tok.startswith("--"))
    )


def _is_global_option(tok: str) -> bool:
    return tok.split("=", 1)[0] in _GLOBAL_OPTIONS or (
        tok[:2] in ("-i", "-f") and not tok.startswith("--")
    )


def analyze_requirements(text: str) -> RequirementsInfo:
    """requirements の各指定を、Trivy が照合するか・名前を取り出せるかで分ける。"""

    unmatched = unnamed = includes = 0
    names: set[str] = set()
    for group in _logical_groups(text):
        joined = "".join(p[:-1] if p.endswith("\\") else p for p in group)
        spec = _PIP_COMMENT.sub("", joined).strip()
        if not spec:
            continue
        first = spec.split()[0]
        if first.startswith("-"):
            if _is_include(first):
                includes += 1
            elif not _is_global_option(first):
                unmatched += 1  # -e・--editable・知らないオプション（数える側）
                unnamed += 1
            continue
        head = group[0][:-1] if group[0].endswith("\\") else group[0]
        pinned = _PINNED_LINE.fullmatch(head) is not None and all(
            _HASH_ONLY.fullmatch(p) for p in group[1:]
        )
        if not pinned:
            unmatched += 1
        m = _REQ_NAME.match(spec)
        if m is None:
            unnamed += 1
        else:
            names.add(py_name(m.group(1)))
    return RequirementsInfo(unmatched, frozenset(names), unnamed, includes)


# --- 依存の定義から名前を取り出す ------------------------------------------------------
#
# 戻り値: Declared（names が空なら依存を定義していない）、None なら取り出せない（照合できないので
# 欠け）。
#
# Trivy 0.76.2 は固定の引数（--include-dev-deps なし）で、ロックファイルの中の開発用等の依存を
# 照合しない（固定イメージで実測。docs/evidence/AL-121-scanner-gaps.md §9.3）: package.json の
# devDependencies（npm・yarn・pnpm・bun）、composer.json の require-dev、Pipfile の packages 以外の
# 表、Poetry の dev-dependencies とグループ、[dependency-groups]・uv の dev-dependencies、Cargo の
# dev-dependencies・build-dependencies。これらにだけ書いた依存は dev_only に入れる。requirements.txt
# は全ての行を照合するので、requirements.txt にある名前は照合される。


@dataclass(frozen=True)
class Declared:
    """定義の依存の名前（正規化済み）。"""

    names: frozenset[str]  # 全ての依存
    dev_only: frozenset[str]  # Trivy がロックファイルの中でも照合しない節にだけある依存


Names = set[str] | None


def _toml(data: bytes) -> dict[str, object] | None:
    try:
        return tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError):
        return None  # 読めなければ照合できない（欠け）


def _json(data: bytes) -> object:
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def _dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


class _Collector:
    """名前を集める。取り出せないものが 1 つでもあれば None を返す。

    ``dev`` を真にしている間に集めた名前は、Trivy が照合しない節の依存として分けて持つ。
    """

    def __init__(self, norm: Callable[[str], str]) -> None:
        self.norm = norm
        self.runtime: set[str] = set()
        self.dev_names: set[str] = set()
        self.dev = False
        self.unknown = False

    @property
    def names(self) -> set[str]:
        return self.dev_names if self.dev else self.runtime

    def pep508(self, items: object) -> None:
        if not isinstance(items, list):
            self.unknown = True
            return
        for item in items:
            m = _REQ_NAME.match(item) if isinstance(item, str) else None
            if m is None:
                self.unknown = True
            else:
                self.names.add(self.norm(m.group(1)))

    def keys(self, table: object, skip: Iterable[str] = ()) -> None:
        if not isinstance(table, dict):
            self.unknown = True
            return
        self.names.update(self.norm(k) for k in table if k not in skip)

    def result(self) -> Declared | None:
        if self.unknown:
            return None
        return Declared(
            frozenset(self.runtime | self.dev_names), frozenset(self.dev_names - self.runtime)
        )


def _file_directive(value: object, manifest_rel: str, requirements: frozenset[str]) -> bool:
    """setuptools の ``file`` の指定が、全て Trivy が読む名前の requirements.txt を指すか。

    その場合、依存は requirements.txt の側で照合する（未固定の行はそちらで数える）。
    """

    files = value if isinstance(value, list) else [value]
    paths = [f.strip() for f in files if isinstance(f, str) and f.strip()]
    if not paths or len(paths) != len(files):
        return False
    base = posixpath.dirname(manifest_rel)
    return all(posixpath.normpath(posixpath.join(base, f)) in requirements for f in paths)


def pyproject_names(data: bytes, rel: str, requirements: frozenset[str]) -> Declared | None:
    doc = _toml(data)
    if doc is None:
        return None
    c = _Collector(py_name)
    project = _dict(doc.get("project"))
    tool = _dict(doc.get("tool"))
    if "dependencies" in project:
        c.pep508(project["dependencies"])
    if "optional-dependencies" in project:
        extras = project["optional-dependencies"]
        if isinstance(extras, dict):
            for v in extras.values():
                c.pep508(v)
        else:
            c.unknown = True
    dynamic = project.get("dynamic")
    if isinstance(dynamic, list):
        st_dynamic = _dict(_dict(tool.get("setuptools")).get("dynamic"))
        if "dependencies" in dynamic:
            spec = _dict(st_dynamic.get("dependencies"))
            if not _file_directive(spec.get("file"), rel, requirements):
                c.unknown = True  # setup.py 等で別に定義する（中身は分からない）
        if "optional-dependencies" in dynamic:
            opt = st_dynamic.get("optional-dependencies")
            if not isinstance(opt, dict) or not all(
                _file_directive(_dict(v).get("file"), rel, requirements) for v in opt.values()
            ):
                c.unknown = True
    poetry = _dict(tool.get("poetry"))
    if "dependencies" in poetry:
        c.keys(poetry["dependencies"], skip=("python",))
    # ここから下は Trivy がロックファイル（poetry.lock・uv.lock）の中でも照合しない節
    c.dev = True
    for group in _dict(doc.get("dependency-groups")).values():
        if not isinstance(group, list):
            c.unknown = True
            continue
        # {include-group = "..."} は別のグループを指す（そのグループ自身を数える）
        c.pep508([g for g in group if not isinstance(g, dict)])
    if "dev-dependencies" in poetry:
        c.keys(poetry["dev-dependencies"])
    for g in _dict(poetry.get("group")).values():
        if "dependencies" in _dict(g):
            c.keys(_dict(g)["dependencies"])
    uv = _dict(tool.get("uv"))
    if "dev-dependencies" in uv:
        c.pep508(uv["dev-dependencies"])
    for v in _dict(_dict(tool.get("pdm")).get("dev-dependencies")).values():
        c.pep508(v)
    for env in _dict(_dict(tool.get("hatch")).get("envs")).values():
        for key in ("dependencies", "extra-dependencies"):
            if key in _dict(env):
                c.pep508(_dict(env)[key])
    return c.result()


_SETUP_KEYS = frozenset({"install_requires", "extras_require", "tests_require", "setup_requires"})


def _setuptools_requirements(value: object, c: _Collector) -> None:
    if isinstance(value, str):
        c.pep508([s for s in (_PIP_COMMENT.sub("", ln).strip() for ln in value.splitlines()) if s])
    elif isinstance(value, (list, tuple)):
        for v in value:
            if isinstance(v, str):
                _setuptools_requirements(v, c)
            else:
                c.unknown = True
    elif isinstance(value, dict):
        for v in value.values():
            _setuptools_requirements(v, c)
    else:
        c.unknown = True


def _is_setup_call(func: ast.expr) -> bool:
    return (isinstance(func, ast.Name) and func.id == "setup") or (
        isinstance(func, ast.Attribute) and func.attr == "setup"
    )


def setup_py_names(data: bytes) -> Declared | None:
    """setup.py は実行しない。setup(...) の引数がリテラルのときだけ名前を取り出す。"""

    try:
        tree = ast.parse(data)
    except Exception:
        return None
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and _is_setup_call(n.func)]
    if not calls:
        return None  # 別名での呼び出し等（中身は分からない）
    c = _Collector(py_name)
    seen = False
    for call in calls:
        if call.args:
            c.unknown = True
        for kw in call.keywords:
            if kw.arg is None:  # setup(**kwargs)
                c.unknown = True
            elif kw.arg in _SETUP_KEYS:
                seen = True
                try:
                    value = ast.literal_eval(kw.value)
                except Exception:
                    c.unknown = True
                    continue
                _setuptools_requirements(value, c)
    if b"requires" in data and not seen:
        c.unknown = True  # 依存の語はあるが setup の引数として読めない
    return c.result()


def setup_cfg_names(data: bytes, rel: str, requirements: frozenset[str]) -> Declared | None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(data.decode("utf-8"))
    except (UnicodeDecodeError, configparser.Error):
        return None
    c = _Collector(py_name)
    values = [parser.get("options", "install_requires", fallback="")]
    if parser.has_section("options.extras_require"):
        values += [v for _, v in parser.items("options.extras_require")]
    for value in values:
        text = value.strip()
        if text.startswith("file:"):
            files = [f.strip() for f in text[5:].split(",")]
            if not _file_directive(files, rel, requirements):
                c.unknown = True
        elif text.startswith("attr:"):
            c.unknown = True
        else:
            _setuptools_requirements(text, c)
    return c.result()


_PIPFILE_NON_PACKAGE_TABLES = frozenset({"source", "requires", "pipenv", "scripts"})


def pipfile_names(data: bytes) -> Declared | None:
    doc = _toml(data)
    if doc is None:
        return None
    c = _Collector(py_name)
    for key, value in doc.items():
        if key in _PIPFILE_NON_PACKAGE_TABLES:
            continue
        c.dev = key != "packages"  # dev-packages・独自の表は Pipfile.lock の中でも照合しない
        if isinstance(value, dict):
            c.keys(value)
        elif value:
            c.unknown = True
    return c.result()


def requirements_in_names(data: bytes) -> Declared | None:
    info = analyze_requirements(data.decode("utf-8", "replace"))
    if info.unnamed or info.includes:
        return None  # -r の先・URL・-e 等は名前が分からない
    return Declared(info.names, frozenset())


_NODE_DEP_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def package_json_names(data: bytes) -> Declared | None:
    doc = _json(data)
    if not isinstance(doc, dict):
        return None
    c = _Collector(str)
    for key in _NODE_DEP_KEYS:
        c.dev = key == "devDependencies"
        if key in doc and doc[key] is not None:
            c.keys(doc[key])
    return c.result()


def cargo_name(name: str) -> str:
    return name.lower().replace("_", "-")


_CARGO_DEP_KEYS = frozenset({"dependencies", "dev-dependencies", "build-dependencies"})


def cargo_toml_names(data: bytes) -> Declared | None:
    doc = _toml(data)
    if doc is None:
        return None
    c = _Collector(cargo_name)

    def walk(table: dict[str, object]) -> None:
        for key, value in table.items():
            if key in _CARGO_DEP_KEYS:
                if not isinstance(value, dict):
                    c.unknown = True
                    continue
                c.dev = key != "dependencies"  # Cargo.lock の中でも照合しない
                for dep, spec in value.items():
                    renamed = _dict(spec).get("package")  # 別名で使う（ロックは本当の名前）
                    c.names.add(cargo_name(renamed if isinstance(renamed, str) else dep))
            elif isinstance(value, dict):  # [target.*]・[workspace] の中も
                walk(value)

    walk(doc)
    return c.result()


_GEMFILE_DECL = re.compile(r"^[ \t]*(?:gem|gemspec|eval_gemfile)\b")
_GEM_LITERAL = re.compile(r"^[ \t]*gem[ \t(]+(['\"])([A-Za-z0-9._-]+)\1")


def gemfile_names(data: bytes) -> Declared | None:
    c = _Collector(str.lower)
    for line in data.decode("utf-8", "replace").splitlines():
        if not _GEMFILE_DECL.match(line):
            continue
        m = _GEM_LITERAL.match(line)
        if m is None:
            c.unknown = True  # gemspec・eval_gemfile・変数での指定（中身は分からない）
        else:
            c.names.add(m.group(2).lower())
    return c.result()


def _composer_platform(name: str) -> bool:
    # プラットフォームの要件（php・ext-*・lib-*）はパッケージではない
    return name == "php" or name.startswith(("ext-", "lib-"))


def composer_json_names(data: bytes) -> Declared | None:
    doc = _json(data)
    if not isinstance(doc, dict):
        return None
    c = _Collector(str.lower)
    for key in ("require", "require-dev"):
        c.dev = key == "require-dev"  # composer.lock の中でも照合しない
        if key in doc:
            table = doc[key]
            if isinstance(table, dict):
                c.keys({k: v for k, v in table.items() if not _composer_platform(k)})
            elif table:
                c.unknown = True
    return c.result()


# --- ロックファイルの中の名前 ------------------------------------------------------------
#
# 戻り値: (全ての名前, Trivy が照合する実行時の名前)、None なら読めない（その場所の定義は照合
# できないので欠け）。開発用の印（package-lock.json の dev・Pipfile.lock の default 以外の表・
# composer.lock の packages-dev・poetry.lock の main 以外のグループ）のある項目は、Trivy が固定の
# 引数では照合しない（実測。§9.3）ので実行時の名前に入れない。印の無い形式は全てを実行時に入れる。

LockNames = tuple[set[str], set[str]] | None


def _same(names: Names) -> LockNames:
    return None if names is None else (names, names)


def _toml_packages(data: bytes, key: str, norm: Callable[[str], str]) -> Names:
    doc = _toml(data)
    if doc is None:
        return None
    packages = doc.get(key, [])
    if not isinstance(packages, list):
        return None
    return {
        norm(p["name"])
        for p in packages
        if isinstance(p, dict)
        and isinstance(p.get("name"), str)
        and isinstance(p.get("version"), str)
    }


def _requirements_lock(data: bytes) -> Names:
    return set(analyze_requirements(data.decode("utf-8", "replace")).names)


def _poetry_lock(data: bytes) -> LockNames:
    doc = _toml(data)
    if doc is None:
        return None
    packages = doc.get("package", [])
    if not isinstance(packages, list):
        return None
    names: set[str] = set()
    runtime: set[str] = set()
    for p in packages:
        if not (isinstance(p, dict) and isinstance(p.get("name"), str)):
            continue
        if not isinstance(p.get("version"), str):
            continue
        name = py_name(p["name"])
        names.add(name)
        groups, category = p.get("groups"), p.get("category")
        if isinstance(groups, list):
            dev = "main" not in groups
        else:
            dev = isinstance(category, str) and category != "main"
        if not dev:
            runtime.add(name)
    return names, runtime


def _pipfile_lock(data: bytes) -> LockNames:
    doc = _json(data)
    if not isinstance(doc, dict):
        return None
    names: set[str] = set()
    runtime: set[str] = set()
    for key, section in doc.items():
        if key == "_meta":
            continue
        if not isinstance(section, dict):
            return None
        for name, entry in section.items():
            version = _dict(entry).get("version")
            if isinstance(version, str) and version.startswith("=="):
                names.add(py_name(name))
                if key == "default":
                    runtime.add(py_name(name))
    return names, runtime


def _package_lock(data: bytes) -> LockNames:
    doc = _json(data)
    if not isinstance(doc, dict):
        return None
    names: set[str] = set()
    runtime: set[str] = set()

    def add(name: str, entry: dict[str, object]) -> None:
        names.add(name)
        if entry.get("dev") is not True:
            runtime.add(name)

    for key, entry in _dict(doc.get("packages")).items():
        if "node_modules/" not in key:
            continue
        e = _dict(entry)
        if isinstance(e.get("version"), str) or e.get("link") is True:
            add(key.rsplit("node_modules/", 1)[1], e)

    def walk(deps: dict[str, object]) -> None:  # lockfileVersion 1
        for name, entry in deps.items():
            if isinstance(_dict(entry).get("version"), str):
                add(name, _dict(entry))
            walk(_dict(_dict(entry).get("dependencies")))

    walk(_dict(doc.get("dependencies")))
    return names, runtime


def _spec_name(spec: str) -> str | None:
    """``name@range``・``@scope/name@range``・``alias@npm:real@range`` の name。"""

    at = spec.find("@", 1)
    return spec[:at] if at > 0 else None


def _yarn_lock(data: bytes) -> Names:
    names: set[str] = set()
    for line in data.decode("utf-8", "replace").splitlines():
        if not line or line[0] in " \t#" or not line.rstrip().endswith(":"):
            continue
        for part in line.rstrip()[:-1].split(","):
            name = _spec_name(part.strip().strip('"'))
            if name:
                names.add(name)
    return names


_YAML_TOP_KEY = re.compile(r"[^\s#][^:]*:")
_PNPM_ENTRY = re.compile(r"  (?! )(['\"]?)(/?[^'\"\s][^'\"]*?)\1:(?:\s.*)?")


def _pnpm_lock(data: bytes) -> Names:
    """pnpm-lock.yaml の packages: の項目の名前。

    v5 の ``/name/1.0.0``、v6 の ``/name@1.0.0``、v9 の ``name@1.0.0``。
    """

    names: set[str] = set()
    section = ""
    for line in data.decode("utf-8", "replace").splitlines():
        if _YAML_TOP_KEY.match(line):
            section = line.split(":", 1)[0].strip()
            continue
        m = _PNPM_ENTRY.fullmatch(line)
        if section != "packages" or m is None:
            continue
        key = m.group(2).lstrip("/")
        name = _spec_name(key)
        if name is None and "/" in key:
            name = key.rsplit("/", 1)[0]
        if name:
            names.add(name)
    return names


_TRAILING_COMMA = re.compile(rb",(\s*[}\]])")


def _bun_lock(data: bytes) -> Names:
    doc = _json(_TRAILING_COMMA.sub(rb"\1", data))  # bun.lock は末尾のコンマを許す
    if not isinstance(doc, dict):
        return None
    names: set[str] = set()
    for entry in _dict(doc.get("packages")).values():
        if isinstance(entry, list) and entry and isinstance(entry[0], str):
            name = _spec_name(entry[0])
            if name:
                names.add(name)
    return names


_GEM_SPEC = re.compile(r"^    ([^\s(]+) \(", re.MULTILINE)


def _gemfile_lock(data: bytes) -> Names:
    return {m.lower() for m in _GEM_SPEC.findall(data.decode("utf-8", "replace"))}


def _composer_lock(data: bytes) -> LockNames:
    doc = _json(data)
    if not isinstance(doc, dict):
        return None
    names: set[str] = set()
    runtime: set[str] = set()
    for key in ("packages", "packages-dev"):
        packages = doc.get(key) or []
        if not isinstance(packages, list):
            return None
        for p in packages:
            if isinstance(p, dict) and isinstance(p.get("name"), str) and p.get("version"):
                names.add(p["name"].lower())
                if key == "packages":
                    runtime.add(p["name"].lower())
    # プラットフォームの要件（composer-plugin-api 等）は照合の対象ではないので、あれば照合済み
    for key in ("platform", "platform-dev"):
        platform = {k.lower() for k in _dict(doc.get(key))}
        names |= platform
        runtime |= platform
    return names, runtime


_PYLOCK_NAMED = re.compile(r"pylock\.[^./]+\.toml")


def lock_names(name: str, data: bytes) -> LockNames:
    """ロックファイルの名前と中身から、(全ての依存の名前, 実行時の依存の名前)（正規化済み）。"""

    if name == "requirements.txt":
        return _same(_requirements_lock(data))
    if name == "poetry.lock":
        return _poetry_lock(data)
    if name == "uv.lock":
        return _same(_toml_packages(data, "package", py_name))
    if name == "pylock.toml" or _PYLOCK_NAMED.fullmatch(name):
        return _same(_toml_packages(data, "packages", py_name))
    if name == "Pipfile.lock":
        return _pipfile_lock(data)
    if name == "package-lock.json":
        return _package_lock(data)
    if name == "yarn.lock":
        return _same(_yarn_lock(data))
    if name == "pnpm-lock.yaml":
        return _same(_pnpm_lock(data))
    if name == "bun.lock":
        return _same(_bun_lock(data))
    if name == "Cargo.lock":
        return _same(_toml_packages(data, "package", cargo_name))
    if name == "Gemfile.lock":
        return _same(_gemfile_lock(data))
    if name == "composer.lock":
        return _composer_lock(data)
    return None
