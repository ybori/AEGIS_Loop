"""固定テスト用の依存パッケージ導入（AL-042 / ADR-014）。

対象リポジトリの requirements.txt は「対象が制御する入力」なので、次を守る:

- 自前の厳密な解析器で「パッケージ名・extras・バージョン指定・環境マーカー」だけを受け付ける。
  オプション行（-e / -r / -c / --index-url / --extra-index-url / --trusted-host / -f / --hash 等）、
  URL・VCS・パス・直接参照（``name @ url``）、行継続、環境変数展開は拒否する。
- 解析結果を正規化して書き直したファイルだけを導入器に渡す（元ファイルをそのまま渡さない）。
- 取得先は既定の PyPI だけ。対象は取得先を選べない。
- wheel のみ（``--only-binary :all:``）。sdist のビルド・setup.py は実行しない。導入は展開だけで、
  対象・パッケージのコードは隔離外で一切実行しない。
- 導入器は利用者設定を読まない（``--no-config``、空に近い環境変数）。時間・容量に上限。

どこかで失敗したら DependencyError を送出し、呼び出し側はテスト結果を unknown にする。
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from aegis_adapters.containers import current_scope

REQUIREMENTS_FILE = "requirements.txt"
MAX_REQUIREMENTS_BYTES = 64 * 1024
MAX_REQUIREMENTS = 200
MAX_DEPS_BYTES = 500 * 1024 * 1024
MAX_DEPS_FILES = 50_000
DEFAULT_INDEX = "https://pypi.org/simple"
TARGET_PYTHON_VERSION = "3.13"  # TEST_IMAGE（python:3.13-slim）に合わせる
TARGET_PYTHON_PLATFORM = "x86_64-manylinux_2_28"

_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_EXTRAS = rf"\[\s*{_NAME}(?:\s*,\s*{_NAME})*\s*\]"
_VERSION = r"[A-Za-z0-9.*+!_-]+"
_SPEC = rf"(?:===|==|!=|<=|>=|~=|<|>)\s*{_VERSION}"
# fullmatch で照合する（AL-083。照合前に strip するので到達しないが、`$` に頼らない）
_REQUIREMENT = re.compile(
    rf"(?P<name>{_NAME})\s*(?P<extras>{_EXTRAS})?\s*"
    rf"(?P<specs>{_SPEC}(?:\s*,\s*{_SPEC})*)?\s*(?:;(?P<marker>.*))?"
)
_MARKER_TOKEN = re.compile(
    r"""\s*(?:(?P<str>'[A-Za-z0-9._ *+!<>=~-]*'|"[A-Za-z0-9._ *+!<>=~-]*")"""
    r"""|(?P<op>===|==|!=|<=|>=|~=|<|>|\(|\))|(?P<word>[a-z_]+))"""
)
_MARKER_WORDS = frozenset(
    {
        "python_version",
        "python_full_version",
        "os_name",
        "sys_platform",
        "platform_release",
        "platform_system",
        "platform_version",
        "platform_machine",
        "platform_python_implementation",
        "implementation_name",
        "implementation_version",
        "extra",
        "and",
        "or",
        "in",
        "not",
    }
)
_COMMENT = re.compile(r"(^|\s)#.*$")
_OPTION = re.compile(r"(^|\s)-")
_DIRECT = ("://", "git+", "hg+", "svn+", "bzr+", "file:", "@", "\\", "/")

# 導入器へ引き継ぐ環境変数（運用者の環境のみ。対象リポジトリは関与できない）
_PASS_ENV = (
    "PATH",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "UV_NATIVE_TLS",
    "UV_SYSTEM_CERTS",
)


class DependencyError(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


@dataclass(frozen=True)
class Requirement:
    """正規化済みの 1 要件。導入器へは `line()` の出力だけを渡す。"""

    name: str
    extras: tuple[str, ...] = ()
    specifiers: tuple[str, ...] = ()
    marker: str | None = None

    def line(self) -> str:
        out = self.name
        if self.extras:
            out += "[" + ",".join(self.extras) + "]"
        out += ",".join(self.specifiers)
        if self.marker:
            out += " ; " + self.marker
        return out


def _parse_marker(raw: str, lineno: int) -> str:
    text = raw.strip()
    if not text:
        raise DependencyError("invalid_marker", f"line {lineno}: empty marker")
    tokens: list[str] = []
    pos = 0
    while pos < len(text):
        m = _MARKER_TOKEN.match(text, pos)
        if m is None or m.end() == pos:
            raise DependencyError("invalid_marker", f"line {lineno}: marker not allowed")
        if m.group("word") is not None and m.group("word") not in _MARKER_WORDS:
            raise DependencyError("invalid_marker", f"line {lineno}: unknown marker name")
        tokens.append(m.group(m.lastgroup or 0))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return " ".join(tokens)


def parse_requirement_line(line: str, lineno: int = 1) -> Requirement | None:
    """1 行を解析する。空行・コメントは None。受け付けない行は DependencyError。"""

    if line.rstrip().endswith("\\"):
        raise DependencyError("line_continuation", f"line {lineno}: continuation not allowed")
    text = _COMMENT.sub("", line).strip()
    if not text:
        return None
    if "$" in text or "%" in text:
        raise DependencyError("env_var_not_allowed", f"line {lineno}: variables not allowed")
    if _OPTION.search(text):
        raise DependencyError("option_not_allowed", f"line {lineno}: options not allowed")
    lowered = text.lower()
    if any(d in lowered for d in _DIRECT) or (lowered.startswith(("http", "file")) and ":" in text):
        raise DependencyError("direct_reference", f"line {lineno}: URL/path/VCS requirement")
    m = _REQUIREMENT.fullmatch(text)
    if m is None:
        raise DependencyError("invalid_requirement", f"line {lineno}: not a plain requirement")
    extras: tuple[str, ...] = ()
    if m.group("extras"):
        extras = tuple(e.strip() for e in m.group("extras").strip("[] ").split(","))
    specs: tuple[str, ...] = ()
    if m.group("specs"):
        specs = tuple(re.sub(r"\s+", "", s) for s in m.group("specs").split(","))
    marker = _parse_marker(m.group("marker"), lineno) if m.group("marker") is not None else None
    return Requirement(m.group("name"), extras, specs, marker)


def parse_requirements(text: str) -> tuple[Requirement, ...]:
    if len(text.encode("utf-8")) > MAX_REQUIREMENTS_BYTES:
        raise DependencyError("requirements_too_large")
    reqs: list[Requirement] = []
    for i, line in enumerate(text.splitlines(), start=1):
        req = parse_requirement_line(line, i)
        if req is not None:
            reqs.append(req)
    if len(reqs) > MAX_REQUIREMENTS:
        raise DependencyError("too_many_requirements")
    return tuple(reqs)


def read_requirements(snapshot_root: Path) -> tuple[Requirement, ...]:
    """スナップショット直下の requirements.txt を読む。無ければ依存なし（空）。"""

    path = snapshot_root / REQUIREMENTS_FILE
    try:
        st = path.lstat()
    except FileNotFoundError:
        return ()
    if not stat.S_ISREG(st.st_mode):
        raise DependencyError("not_regular_file")
    if st.st_size > MAX_REQUIREMENTS_BYTES:
        raise DependencyError("requirements_too_large")
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as e:
        raise DependencyError("requirements_not_utf8") from e
    return parse_requirements(text.removeprefix("﻿"))


class DependencyInstaller(Protocol):
    def install(self, requirements: Sequence[Requirement], target: Path, work: Path) -> None:
        """requirements を target へ導入する。work は一時領域。失敗は DependencyError。"""
        ...


@dataclass(frozen=True)
class UvInstaller:
    """uv で wheel のみを導入する。取得先は既定の PyPI に固定。"""

    binary: str = "uv"
    timeout: int = 600
    index_url: str = DEFAULT_INDEX

    def command(self, requirements_file: Path, target: Path, cache: Path) -> list[str]:
        return [
            self.binary,
            "pip",
            "install",
            "--no-config",
            "--no-python-downloads",
            "--no-sources",
            "--only-binary",
            ":all:",
            "--python-version",
            TARGET_PYTHON_VERSION,
            "--python-platform",
            TARGET_PYTHON_PLATFORM,
            "--default-index",
            self.index_url,
            "--link-mode",
            "copy",
            "--cache-dir",
            str(cache),
            "--color",
            "never",
            "--no-progress",
            "--target",
            str(target),
            "-r",
            str(requirements_file),
        ]

    def install(self, requirements: Sequence[Requirement], target: Path, work: Path) -> None:
        binary = shutil.which(self.binary)
        if binary is None:
            raise DependencyError("installer_missing")
        timeout = self._timeout()
        work.mkdir(parents=True, exist_ok=True)
        home = work / "home"
        home.mkdir(exist_ok=True)
        req_file = work / "requirements.normalized.txt"
        req_file.write_text("".join(r.line() + "\n" for r in requirements), encoding="utf-8")
        env = {k: os.environ[k] for k in _PASS_ENV if k in os.environ}
        env.update(
            {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_CACHE_HOME": str(home / ".cache"),
                "UV_NO_CONFIG": "1",
                "UV_PYTHON_DOWNLOADS": "never",
            }
        )
        cmd = self.command(req_file, target, work / "cache")
        cmd[0] = binary
        try:
            proc = subprocess.run(  # noqa: S603 - 固定テンプレート。要件は正規化済みファイル経由
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                cwd=work,  # 対象スナップショットの設定ファイルを拾わない
                env=env,
            )
        except subprocess.TimeoutExpired as e:
            raise DependencyError("install_timeout") from e
        except OSError as e:
            raise DependencyError("installer_error") from e
        finally:
            shutil.rmtree(work / "cache", ignore_errors=True)
        if proc.returncode != 0:
            raise DependencyError("install_failed", proc.stderr[-2000:])

    def _timeout(self) -> float:
        """導入の時間切れ。run の範囲（AL-117 ``containers.scope``）の中なら残り時間まで縮める。

        再検証の依存の導入はホストの ``uv`` でコンテナの外で動くため、以前は固定の上限
        （既定 600 秒）のままで、run の実行時間の上限を超えることがあった（AL-101 再レビュー
        R2-N7）。残り時間が尽きていれば起動せずに ``install_timeout``（呼び出し側はテストを
        unknown にする）。
        """

        timeout = float(self.timeout)
        sc = current_scope()
        left = sc.remaining() if sc is not None else None
        if left is None:
            return timeout
        if left <= 0:
            raise DependencyError("install_timeout")
        return min(timeout, left)


@dataclass(frozen=True)
class InstalledDependencies:
    digest: str
    distributions: tuple[str, ...]
    total_bytes: int
    file_count: int


def inspect_dependencies(
    deps_dir: Path,
    *,
    max_bytes: int = MAX_DEPS_BYTES,
    max_files: int = MAX_DEPS_FILES,
    normalize_permissions: bool = False,
) -> InstalledDependencies:
    """導入結果を検査する: 通常ファイルとディレクトリのみ・容量上限・ダイジェスト。

    ダイジェスト = 全ファイルの (相対パス, sha256) を並べたもの。元と候補で同じ依存を使った
    ことの記録と、実行直前の改変検出に使う。
    """

    entries: list[str] = []
    total = 0
    count = 0
    dists: list[str] = []
    for dirpath, dirnames, filenames in os.walk(deps_dir, followlinks=False):
        here = Path(dirpath)
        if normalize_permissions:
            here.chmod(0o755)
        for name in [*dirnames, *filenames]:
            p = here / name
            mode = p.lstat().st_mode
            if stat.S_ISDIR(mode):
                if name.endswith(".dist-info") and here == deps_dir:
                    dists.append(name.removesuffix(".dist-info"))
                continue
            if not stat.S_ISREG(mode):
                raise DependencyError("unexpected_file_type", p.relative_to(deps_dir).as_posix())
            count += 1
            total += p.lstat().st_size
            if count > max_files:
                raise DependencyError("too_many_files")
            if total > max_bytes:
                raise DependencyError("too_large")
            if normalize_permissions:
                p.chmod(0o644)
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            entries.append(f"{p.relative_to(deps_dir).as_posix()}\x1f{digest}")
    entries.sort()
    return InstalledDependencies(
        digest=hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest(),
        distributions=tuple(sorted(dists)),
        total_bytes=total,
        file_count=count,
    )


def install_dependencies(
    base_root: Path,
    deps_dir: Path,
    installer: DependencyInstaller,
    *,
    max_bytes: int = MAX_DEPS_BYTES,
    max_files: int = MAX_DEPS_FILES,
) -> InstalledDependencies:
    """元（base）スナップショットの requirements.txt から deps_dir へ導入し、検査する。"""

    requirements = read_requirements(base_root)
    deps_dir.mkdir(parents=True, exist_ok=False)
    if requirements:
        installer.install(requirements, deps_dir, deps_dir.parent / (deps_dir.name + "-work"))
    return inspect_dependencies(
        deps_dir, max_bytes=max_bytes, max_files=max_files, normalize_permissions=True
    )
