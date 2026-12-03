"""静的解析アダプター / Semgrep（AL-012 / FR04, T04）。

承認済み不変スナップショットを、隔離された使い捨てコンテナ内の Semgrep で検査し、
共通契約 ScannerResult に正規化して返す。方針（ADR-007 / 02-design §11）:

- イメージは config/scanners.lock.json の固定版をダイジェストで実行する。
- ルールはリポジトリ内に固定したローカルルールのみ（Semgrep Registry は使わない）。
- docker 引数は固定テンプレート。対象パスはシェル文字列へ展開せず argv とマウント元に渡す。
- `extra.lines`（ソース行）は保存しない。safe_summary はルール由来の短い一文に限る。
- 出力は必ず validate_result を通し、秘密値・コード片の混入を多重防御で拒否する。
- 対象側の設定で検査範囲を狭めさせない（ADR-030 案 C）: ``--x-ignore-semgrepignore-files`` で
  対象の .semgrepignore と組み込みの既定の除外（tests/ vendor/ build/ 等）を使わない。上限は
  ``--max-target-bytes=1000000`` を明示する（Opengrep と同じ）。
- 検査不能を合格にしない（AL-085）: スナップショット内の検査すべきファイル（.py・.pyi・
  テンプレート）のうち ``paths.scanned`` に無いもの（1 MB 超など）があれば partial にし、
  理由ごとの件数を ``coverage_gaps`` に返す。
- Python のコードなのに Python の対象と見なされない名前（``.pyw``・``.py3``・``.PY`` 等の大文字・
  シバンだけで示す実行ファイル）も、``paths.scanned`` に無ければ欠け
  （``nonstandard_python_name``）に数える（AL-099 / AL-094 I6）。Semgrep が自分で読むもの
  （実行権限のある ``python``・``python3`` のシバン）は検査された分として数えない。対象の
  ファイル名を引数に足して読ませることはしない（固定の引数）。
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from subprocess import CompletedProcess
from typing import Protocol, runtime_checkable

from aegis_core.scanning import (
    Category,
    Observation,
    ScannerKind,
    ScannerResult,
    normalize_path,
)
from aegis_core.states import Confidence, ScannerRunStatus, Severity

from . import coverage, wrapper_sinks
from .base import ScanRequest, validate_result
from .containers import container_name, run_container

# --- 固定版（config/scanners.lock.json を正とする。契約テストで同期を検証） ----------
_IMAGE_REPO = "semgrep/semgrep"
_IMAGE_DIGEST = "sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062"
_IMAGE_REF = f"{_IMAGE_REPO}@{_IMAGE_DIGEST}"
_VERSION = "1.187.0"

_RULES_FILE = Path(__file__).resolve().parent / "rules" / "semgrep-python-v1.yml"
_RULES_IN_CONTAINER = "/rules/semgrep-python-v1.yml"
_INPUT_MOUNT = "/input"
_RULE_NAMESPACE = "aegis"

# ADR-018: ラッパー関数の推定（関数をまたぐ追跡の近似）。解析は同じ固定イメージの python3 で、
# 同じ隔離条件のコンテナ内で行う（対象コードを import・実行しない。ast の構文解析のみ）。
_WRAPPER_MODULE = Path(wrapper_sinks.__file__).resolve()
_WRAPPER_IN_CONTAINER = "/aegis/wrapper_sinks.py"
_GENERATED_IN_CONTAINER = "/rules/generated-wrapped-sinks.yml"
_ANALYZER_ARGS: tuple[str, ...] = ("python3", "-I", "-B", _WRAPPER_IN_CONTAINER, _INPUT_MOUNT)
# 既定で有効にするか（ADR-018 の実測に基づく）。
WRAPPER_SINKS_DEFAULT = True

# 検査すべきファイル（AL-085）: 固定ルールの対象言語。python（.py・.pyi。実測で .pyw は対象外）と、
# generic ルール（aegis.html.*）の paths.include のテンプレート。
_TARGET_SUFFIXES: tuple[str, ...] = (".py", ".pyi", ".html", ".htm", ".jinja", ".jinja2", ".j2")

# AL-099（AL-094 I6）: Python のコードだが、Semgrep 1.187.0 が Python の対象と見なさない名前（実測:
# docs/evidence/AL-099-snapshot-collisions.md）。大文字小文字だけが違う .PY・.Pyi 等も見なさない
_NONSTANDARD_PY_SUFFIXES: tuple[str, ...] = (".pyw", ".py3")
_SHEBANG_HEAD_BYTES = 256

# AL-121（G6-F6）: 正常とみなす Semgrep の終了コード。Semgrep の文書の定義では、0 = 正常
# （--error を付けなければ指摘があっても 0。1.187.0 の固定イメージで、指摘 1 件・構文エラー 1 件
# でも 0 を実測）、1 = --error 指定時の指摘あり。2 以上（2 = 失敗、4 = 不正なパターン、7 = 全ルール
# 不正 等）とシグナルでの終了は、JSON が読めても検査不能として扱う。
_OK_EXIT_CODES = frozenset({0, 1})

# 固定の semgrep 引数テンプレート（ADR-007 の必須フラグを含む）。対象パスは含めない。
_SEMGREP_ARGS: tuple[str, ...] = (
    "semgrep",
    "scan",
    "--config",
    _RULES_IN_CONTAINER,
    "--json",
    # 対象コード内の `# nosemgrep` で指摘を消せないようにする（赤チーム検証で判明）
    "--disable-nosem",
    "--metrics=off",
    "--disable-version-check",
    "--quiet",
    # ADR-030 案 C（採用）: 対象の .semgrepignore と組み込みの既定の除外（tests/ vendor/
    # build/ dist/ node_modules/ .venv/ 等）を使わない（Opengrep と同じ。1.187.0 で動作を実測）。
    # スナップショットも .semgrepignore を書き出さない（AL-039）。
    "--x-ignore-semgrepignore-files",
    # 1 ファイルの上限（既定と同じ値を明示）。超えるファイルは検査されず too_large の欠けになる
    f"--max-target-bytes={coverage.SEMGREP_MAX_TARGET_BYTES}",
    _INPUT_MOUNT,
)

# コンテナ隔離条件（apps/api boundary_check の _HARDENING と同じ安全境界）。
# network none / read-only / cap-drop ALL / no-new-privileges / 非 root は緩めない。
# 資源上限のみ実スキャナー向けに設定する（境界そのものではない）。
_HARDENING: tuple[str, ...] = (
    "--pull",
    "never",  # AL-074 / ADR-027 Q5: イメージを取得しない（無ければ起動せずに失敗する）
    "--network",
    "none",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=256m",  # noqa: S108 - container tmpfs spec, not host path
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--user",
    "65534:65534",
    "--env",
    "HOME=/tmp",
    "--pids-limit",
    "256",
    "--memory",
    "2g",
    "--cpus",
    "2",
)

_SEVERITY: dict[str, Severity] = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}

_CONFIDENCE: dict[str, Confidence] = {
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
}

# ルール分類（02-design §11.1）。未登録ルールは Category.OTHER。
_CATEGORIES: dict[str, Category] = {
    "aegis.python.subprocess-shell-true": Category.INPUT,
    "aegis.python.yaml-unsafe-load": Category.INPUT,
    "aegis.python.pickle-load": Category.INPUT,
    "aegis.python.eval-dynamic": Category.INPUT,
    "aegis.python.sql-string-build": Category.INPUT,
    "aegis.python.weak-password-hash": Category.SECRETS,
    "aegis.python.template-injection": Category.INPUT,
    "aegis.python.ssrf-request-url": Category.INPUT,
    "aegis.python.jwt-signature-not-verified": Category.ACCESS,
    "aegis.python.debug-enabled": Category.CONFIG,
    "aegis.python.hardcoded-secret-key": Category.SECRETS,
    "aegis.python.template-autoescape-off": Category.INPUT,
    "aegis.python.path-from-parameter": Category.INPUT,
    "aegis.python.dynamic-import": Category.OTHER,
    "aegis.html.template-safe-filter": Category.INPUT,
    "aegis.python.insecure-random-secret": Category.SECRETS,
    "aegis.python.xxe-external-entities": Category.INPUT,
    "aegis.python.cookie-httponly-off": Category.CONFIG,
    # rules v2（docs/evidence/rules-v2.md）
    "aegis.python.open-redirect": Category.INPUT,
    "aegis.python.xss-response-from-input": Category.INPUT,
    "aegis.python.path-traversal-from-input": Category.INPUT,
    "aegis.python.format-string-from-input": Category.INPUT,
    "aegis.python.xpath-from-input": Category.INPUT,
    "aegis.python.header-injection": Category.INPUT,
    "aegis.python.ldap-injection": Category.INPUT,
    "aegis.python.reflection-from-input": Category.INPUT,
    "aegis.python.html-marked-safe-interpolated": Category.INPUT,
    "aegis.html.template-autoescape-block-off": Category.INPUT,
    "aegis.python.weak-cipher": Category.SECRETS,
    "aegis.python.wrapped-sink.command": Category.INPUT,
    "aegis.python.wrapped-sink.code-eval": Category.INPUT,
}

# 固定の安全要約。既知ルールはスキャナー出力文を使わず、この一文を使う。
_SUMMARIES: dict[str, str] = {
    "aegis.python.subprocess-shell-true": "subprocess called with shell=True",
    "aegis.python.yaml-unsafe-load": "yaml.load used without SafeLoader",
    "aegis.python.pickle-load": "pickle-like format used to load data",
    "aegis.python.eval-dynamic": "eval or exec called on a non-literal value",
    "aegis.python.sql-string-build": "SQL built from strings",
    "aegis.python.weak-password-hash": "password hashed with MD5/SHA-1",
    "aegis.python.template-injection": "template built from a non-literal string",
    "aegis.python.ssrf-request-url": "request URL taken from user input",
    "aegis.python.jwt-signature-not-verified": "JWT decoded without signature verification",
    "aegis.python.debug-enabled": "debug mode enabled",
    "aegis.python.hardcoded-secret-key": "application secret key hard-coded",
    "aegis.python.template-autoescape-off": "HTML auto-escaping disabled",
    "aegis.python.path-from-parameter": "file path built from a function parameter",
    "aegis.python.dynamic-import": "module imported dynamically by name",
    "aegis.html.template-safe-filter": "template output marked safe (escaping disabled)",
    "aegis.python.insecure-random-secret": "secret value generated with non-cryptographic random",
    "aegis.python.xxe-external-entities": "XML parser resolves external entities",
    "aegis.python.cookie-httponly-off": "cookie without HttpOnly",
    # rules v2（docs/evidence/rules-v2.md）
    "aegis.python.open-redirect": "redirect target taken from user input",
    "aegis.python.xss-response-from-input": "user input written into an HTML response unescaped",
    "aegis.python.path-traversal-from-input": "file path taken from user input",
    "aegis.python.format-string-from-input": "user input used as a format template",
    "aegis.python.xpath-from-input": "XPath query built from user input",
    "aegis.python.header-injection": "response header value taken from user input",
    "aegis.python.ldap-injection": "LDAP filter built from user input",
    "aegis.python.reflection-from-input": "function looked up by a name from user input",
    "aegis.python.html-marked-safe-interpolated": "formatted HTML marked safe (escaping bypassed)",
    "aegis.html.template-autoescape-block-off": "template block with auto-escaping off",
    "aegis.python.weak-cipher": "weak cipher or ECB mode used",
    "aegis.python.wrapped-sink.command": "value passed to a function that runs it in a shell",
    "aegis.python.wrapped-sink.code-eval": "value passed to a function that evaluates it as code",
}


@runtime_checkable
class ScannerRunner(Protocol):
    """使い捨て隔離コンテナを実行する差し替え可能なランナ。"""

    def run(
        self,
        image: str,
        args: Sequence[str],
        *,
        mounts: Sequence[tuple[Path, str]],
    ) -> CompletedProcess[str]: ...


@dataclass(frozen=True)
class DockerRunner:
    """docker run を実行する薄いラッパ（固定テンプレート）。テストで差し替え可能。

    マウント元（ホストパス）は argv として渡し、シェル文字列には展開しない。
    """

    binary: str = "docker"
    timeout: int = 300

    def run(
        self,
        image: str,
        args: Sequence[str],
        *,
        mounts: Sequence[tuple[Path, str]],
    ) -> CompletedProcess[str]:
        # AL-066: 時間切れ・例外ならコンテナを名前で止めて消す（推測できない一意の名前）。
        name = container_name("semgrep")
        cmd = [self.binary, "run", "--rm", "--name", name, *_HARDENING]
        for src, dst in mounts:
            cmd += ["-v", f"{src}:{dst}:ro"]
        cmd += [image, *args]
        # 固定テンプレート、対象やAI出力をシェルに渡さない
        return run_container(cmd, name, timeout=self.timeout)


def _strip_mount_prefix(path: str) -> str:
    """コンテナ内の /input/... をスナップショット相対パスへ戻す。"""

    prefix = _INPUT_MOUNT + "/"
    rel = path[len(prefix) :] if path.startswith(prefix) else path.lstrip("/")
    return normalize_path(rel)


def _normalize_rule_id(check_id: str) -> str:
    """semgrep は config パス由来の接頭辞を check_id に付ける（例 ``rules.aegis.…``）。

    リポジトリ固定ルールは aegis 名前空間なので、その名前空間から始まるよう接頭辞を畳む。
    マウント先のパスに依存せず rule_id と指紋を安定させる。
    """

    marker = _RULE_NAMESPACE + "."
    idx = check_id.find(marker)
    return check_id[idx:] if idx != -1 else check_id


def _fallback_summary(message: str) -> str:
    """未登録ルールの要約。1行に畳むのみ（秘密混入は validate_result が backstop）。"""

    collapsed = " ".join(message.split())
    return collapsed[:300] if collapsed else "static analysis finding"


def _evidence_digest(rule_id: str, rel: str, line: int | None, severity: Severity) -> str:
    """安定・非秘密の記述子の sha256。原文・コード片は含めない。"""

    material = "\x1f".join([rule_id, rel, "" if line is None else str(line), severity.value])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _rules_digest(with_wrappers: bool = False) -> str:
    """固定ルールの sha256。ラッパー推定を使うときは生成器（固定コード）も含める。

    生成規則は対象ごとに変わるため digest には含めず、生成器の版で同一性を表す。
    """

    h = hashlib.sha256(_RULES_FILE.read_bytes())
    if with_wrappers:
        h.update(b"\x00wrapper_sinks\x00")
        h.update(_WRAPPER_MODULE.read_bytes())
    return h.hexdigest()


def _scanned_paths(data: object) -> set[str] | None:
    """``paths.scanned``（Semgrep が検査したファイル）をスナップショット相対パスにする。

    一覧が無い・形が不正なら None（何を検査したか分からない）。正規化できない項目は捨てる
    （照合に使えないので、その分は欠けとして数えられる）。
    """

    paths = data.get("paths") if isinstance(data, dict) else None
    scanned = paths.get("scanned") if isinstance(paths, dict) else None
    if not isinstance(scanned, list) or not all(isinstance(p, str) for p in scanned):
        return None
    out: set[str] = set()
    for p in scanned:
        try:
            out.add(_strip_mount_prefix(p))
        except ValueError:
            continue
    return out


def _coverage_gaps(data: object, snapshot_dir: Path) -> tuple[dict[str, int], tuple[str, ...]]:
    """検査すべきファイルと paths.scanned を突き合わせる（AL-085）。

    戻り値: (理由ごとの件数, 注記)。
    """

    expected = coverage.target_files(snapshot_dir, _TARGET_SUFFIXES)
    python_like = _nonstandard_python_files(snapshot_dir, expected)
    if not expected and not python_like:
        return {}, ()
    scanned = _scanned_paths(data)
    notes: tuple[str, ...] = ()
    if scanned is None:
        counts = {coverage.REASON_OTHER: len(expected)} if expected else {}
        notes = ("semgrep output did not list scanned files",)
    else:
        # 既定の除外は引数で無効にしている（ADR-030）。上限超え以外は理由不明（other）として数える
        counts = coverage.classify_unscanned(
            coverage.unscanned(expected, scanned),
            ignored_dirs=frozenset(),
            max_bytes=coverage.SEMGREP_MAX_TARGET_BYTES,
        )
    # AL-099: Python の対象と見なされない名前の Python のコード（Semgrep が読んだものは数えない）
    missed_python = [rel for rel in python_like if scanned is None or rel not in scanned]
    if missed_python:
        counts[coverage.REASON_NONSTANDARD_PYTHON_NAME] = len(missed_python)
    if not counts:
        return {}, ()
    return counts, (*notes, coverage.gap_note("semgrep", counts))


def _nonstandard_python_files(root: Path, expected: dict[str, int]) -> list[str]:
    """検査すべきファイル（expected）以外で、Python のコードと見なせるファイル（AL-099）。

    名前が .pyw・.py3、大文字小文字だけが違う .py・.pyi、または先頭の行が ``#!`` で ``python`` を
    含む（シバン）もの。シバンは先頭の _SHEBANG_HEAD_BYTES バイトだけを読む。
    """

    found: list[str] = []
    for rel in sorted(coverage.snapshot_files(root)):
        if rel in expected:
            continue
        name = rel.rsplit("/", 1)[-1]
        lower = name.lower()
        if lower.endswith(_NONSTANDARD_PY_SUFFIXES) or lower.endswith((".py", ".pyi")):
            found.append(rel)
            continue
        with (root / rel).open("rb") as f:
            head = f.read(_SHEBANG_HEAD_BYTES)
        first = head.split(b"\n", 1)[0]
        if first.startswith(b"#!") and b"python" in first.lower():
            found.append(rel)
    return found


def _semgrep_args(extra_config: str | None) -> tuple[str, ...]:
    """固定テンプレートに、生成規則の --config を（あれば）足す。対象パスは含めない。"""

    if extra_config is None:
        return _SEMGREP_ARGS
    head = _SEMGREP_ARGS[:4]  # semgrep scan --config <fixed>
    return (*head, "--config", extra_config, *_SEMGREP_ARGS[4:])


def _to_observation(entry: dict[str, object]) -> Observation:
    rule_id = _normalize_rule_id(str(entry.get("check_id", "")))
    rel = _strip_mount_prefix(str(entry.get("path", "")))

    start = entry.get("start")
    line = None
    if isinstance(start, dict):
        raw_line = start.get("line")
        line = int(raw_line) if isinstance(raw_line, int) else None

    extra = entry.get("extra")
    extra_map: dict[str, object] = extra if isinstance(extra, dict) else {}
    severity = _SEVERITY.get(str(extra_map.get("severity", "")).upper(), Severity.UNKNOWN)

    metadata = extra_map.get("metadata")
    metadata_map: dict[str, object] = metadata if isinstance(metadata, dict) else {}
    confidence = _CONFIDENCE.get(str(metadata_map.get("confidence", "")).upper(), Confidence.MEDIUM)

    category = _CATEGORIES.get(rule_id, Category.OTHER)
    # extra.lines はソース行の可能性があるため参照しない。
    summary = _SUMMARIES.get(rule_id) or _fallback_summary(str(extra_map.get("message", "")))

    return Observation(
        rule_id=rule_id,
        relative_path=rel,
        line=line,
        severity=severity,
        confidence=confidence,
        category=category,
        safe_summary=summary,
        evidence_digest=_evidence_digest(rule_id, rel, line, severity),
    )


class SemgrepScanner:
    """固定版 Semgrep の静的解析アダプター。

    ``wrapper_sinks=True`` のとき、先に隔離コンテナ内でラッパー関数を推定し（ADR-018）、
    その呼び出し箇所を指摘する生成規則を固定ルールと一緒に実行する。推定が実行できない・
    検証に通らない・上限で打ち切られた場合は、固定ルールの結果は返すが status を PARTIAL にする
    （検査不能を合格にしない）。
    """

    name = "semgrep"

    def __init__(
        self, runner: ScannerRunner | None = None, *, wrapper_sinks: bool | None = None
    ) -> None:
        self._runner: ScannerRunner = runner if runner is not None else DockerRunner()
        self._wrapper_sinks = WRAPPER_SINKS_DEFAULT if wrapper_sinks is None else wrapper_sinks

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return _VERSION

    def _result(
        self,
        status: ScannerRunStatus,
        observations: tuple[Observation, ...],
        *,
        duration_ms: int | None = None,
        error_code: str | None = None,
        notes: tuple[str, ...] = (),
        coverage_gaps: tuple[tuple[str, int], ...] = (),
    ) -> ScannerResult:
        scope = "Python files in the snapshot (local rules semgrep-python-v1)"
        if self._wrapper_sinks:
            scope += " + wrapper-function call sites (ADR-018, approximate)"
        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.STATIC,
                version=_VERSION,
                rule_namespace=_RULE_NAMESPACE,
                status=status,
                observations=observations,
                coverage=scope,
                duration_ms=duration_ms,
                rules_digest=_rules_digest(self._wrapper_sinks),
                error_code=error_code,
                notes=notes,
                coverage_gaps=coverage_gaps,
            )
        )

    def _analyze_wrappers(
        self, request: ScanRequest
    ) -> tuple[str | None, tuple[str, ...], tuple[str, ...]]:
        """ラッパー推定を隔離コンテナで実行する。

        戻り値: (生成規則の文字列 or None, PARTIAL にすべき問題の注記, 参考の注記)。
        """

        mounts = [
            (request.snapshot_dir, _INPUT_MOUNT),
            (_WRAPPER_MODULE, _WRAPPER_IN_CONTAINER),
        ]
        try:
            proc = self._runner.run(_IMAGE_REF, _ANALYZER_ARGS, mounts=mounts)
        except (OSError, subprocess.SubprocessError):
            return None, ("wrapper pre-pass could not be executed",), ()
        if proc.returncode != 0:
            return None, (f"wrapper pre-pass exited with code {proc.returncode}",), ()
        try:
            analysis = wrapper_sinks.parse_analysis(proc.stdout or "")
        except wrapper_sinks.InvalidAnalysis:
            return None, ("wrapper pre-pass output rejected",), ()
        problems: tuple[str, ...] = ()
        if analysis.truncated:
            problems = ("wrapper pre-pass stopped at a limit: " + ",".join(analysis.truncated),)
        info: tuple[str, ...] = ()
        if analysis.files_skipped:
            # 構文解析できない・大きすぎるファイル。固定ルールの検査は Semgrep 側で別に行われる。
            info = (f"wrapper pre-pass skipped {analysis.files_skipped} files",)
        if not analysis.call_sites:
            return None, problems, info
        return wrapper_sinks.rules_text(analysis), problems, info

    def scan(self, request: ScanRequest) -> ScannerResult:
        started = time.monotonic()
        generated: str | None = None
        problems: tuple[str, ...] = ()
        info: tuple[str, ...] = ()
        if self._wrapper_sinks:
            generated, problems, info = self._analyze_wrappers(request)
        with tempfile.TemporaryDirectory(prefix="aegis-semgrep-") as tmp:
            mounts = [
                (request.snapshot_dir, _INPUT_MOUNT),
                (_RULES_FILE, _RULES_IN_CONTAINER),
            ]
            extra_config: str | None = None
            if generated is not None:
                # コンテナの非 root 利用者が読めるよう権限を明示する（umask 077 下でも）。
                tmp_dir = Path(tmp)
                tmp_dir.chmod(0o755)
                gen_file = tmp_dir / "generated-wrapped-sinks.yml"
                gen_file.write_text(generated, encoding="utf-8")
                gen_file.chmod(0o644)
                mounts.append((gen_file, _GENERATED_IN_CONTAINER))
                extra_config = _GENERATED_IN_CONTAINER
            try:
                proc = self._runner.run(_IMAGE_REF, _semgrep_args(extra_config), mounts=mounts)
            except (OSError, subprocess.SubprocessError):
                return self._result(
                    ScannerRunStatus.ERROR,
                    (),
                    error_code="runner_failed",
                    notes=("scanner container could not be executed", *problems),
                )
        duration_ms = int((time.monotonic() - started) * 1000)

        try:
            data = json.loads(proc.stdout or "")
        except json.JSONDecodeError:
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                duration_ms=duration_ms,
                error_code="unparseable_output",
                notes=(f"semgrep exited with code {proc.returncode}", *problems),
            )
        if proc.returncode not in _OK_EXIT_CODES:
            # AL-121（G6-F6）: JSON が読めても、想定外の終了コードは検査不能（合格にしない）
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                duration_ms=duration_ms,
                error_code=f"nonzero_exit:{proc.returncode}",
                notes=(f"semgrep exited with code {proc.returncode}", *problems),
            )

        results = data.get("results") if isinstance(data, dict) else None
        raw_results = results if isinstance(results, list) else []
        observations = tuple(
            _to_observation(entry) for entry in raw_results if isinstance(entry, dict)
        )
        # 決定的な順序に整える。
        observations = tuple(
            sorted(observations, key=lambda o: (o.relative_path, o.line or -1, o.rule_id))
        )

        errors = data.get("errors") if isinstance(data, dict) else None
        error_count = len(errors) if isinstance(errors, list) else 0
        # AL-085: 既定の除外・大きさの上限で黙って飛ばされたファイルを欠けとして数える
        gap_counts, gap_notes = _coverage_gaps(data, request.snapshot_dir)
        notes = (
            ((f"{error_count} scanner errors",) if error_count else ())
            + gap_notes
            + problems
            + info
        )
        incomplete = bool(error_count or problems or gap_counts)
        status = ScannerRunStatus.PARTIAL if incomplete else ScannerRunStatus.SUCCESS

        return self._result(
            status,
            observations,
            duration_ms=duration_ms,
            notes=notes,
            coverage_gaps=coverage.as_gaps(gap_counts),
        )


@dataclass(frozen=True)
class _ImagePin:
    """契約テストが lock と突き合わせるための公開ピン情報。"""

    image_ref: str = _IMAGE_REF
    image_digest: str = _IMAGE_DIGEST
    version: str = _VERSION
    required_flags: tuple[str, ...] = field(
        default_factory=lambda: (
            "--metrics=off",
            "--disable-version-check",
            "--x-ignore-semgrepignore-files",  # ADR-030 案 C
        )
    )


IMAGE_PIN = _ImagePin()
