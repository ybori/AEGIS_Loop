"""静的解析アダプター / Opengrep（関数・ファイルをまたぐ taint 追跡。ADR-019 / FR04, T04）。

Semgrep CE では Pro 機能である関数間・ファイル間の taint 追跡を、LGPL-2.1 のフォーク
Opengrep で行う。方針:

- イメージは infra/scanners/opengrep/build.sh が管理工程で作ったもの（公式リリースのバイナリを
  sha256 と cosign 署名で検証し、scratch に入れただけ）を、config/scanners.lock.json に記録した
  ダイジェストで実行する（``--pull never``。検査ごとに取得・作成しない）。
- ルールはリポジトリ固定の ``rules/opengrep-interfile-v1.yml`` だけを ``--config`` で読む。
  対象側の抑制・設定を使わない: ``--disable-nosem``（``# nosemgrep`` / ``# noopengrep``
  を無視）、``--x-ignore-semgrepignore-files``（対象の ``.semgrepignore`` と既定の除外
  tests/ build/ vendor/ 等を使わない）。スナップショットの書き出しでも ``.semgrepignore``
  等は除かれる。
- 指摘の位置は「入口側」にする: ``dataflow_trace`` の最上位の ``sink_in_call``（入口の関数の中で、
  値を危険な関数へ渡している呼び出し）。無ければ（関数内で完結する流れ）シンクの位置。
  シンク側の行は Semgrep 固定ルールが別に指摘するため、ここでは入口を指摘する
  （ADR-019 §報告位置）。
- JSON の ``extra.lines`` / ``message`` / ``metavars`` / トレースの ``content``
  （いずれもソースコード片）は読まない。safe_summary はルール id ごとの固定の英文 1 行。
- 検査不能を合格にしない: 終了コード 0 以外・JSON 不正・版の不一致は error。``errors``、
  スキップされたルール、スナップショット内の .py のうち ``paths.scanned`` に無いもの
  （サイズ上限等）、ファイル間解析が動かなかった場合は partial。
- 出力は必ず validate_result を通す（秘密値・コード片の混入を多重防御で拒否）。
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from subprocess import CompletedProcess

from aegis_core.scanning import (
    Observation,
    ScannerKind,
    ScannerResult,
    normalize_path,
)
from aegis_core.states import Confidence, ScannerRunStatus, Severity

from . import coverage, opengrep_rules
from .base import ScanRequest, validate_result
from .containers import container_name, run_container
from .semgrep import ScannerRunner

# --- 固定版（config/scanners.lock.json を正とする。契約テストで同期を検証） ----------
_IMAGE_REPO = "aegis-local/opengrep"
_IMAGE_DIGEST = "sha256:9a4208a201cb8e9ed1118000a7f0b48c2588593655ede8fbb397049f2e8e51f7"
_IMAGE_REF = f"{_IMAGE_REPO}@{_IMAGE_DIGEST}"
_VERSION = "2.1.0"

_RULES_FILE = opengrep_rules.RULES_FILE
_RULES_IN_CONTAINER = "/rules/opengrep-interfile-v1.yml"
_INPUT_MOUNT = "/input"
RULE_NAMESPACE = "aegis-interfile"
_RULE_MARKER = opengrep_rules.RULE_PREFIX

# 1 ファイルの大きさの上限（--max-target-bytes）。超えるファイルは検査されない（partial・too_large）
_MAX_TARGET_BYTES = 1_000_000

# 既定で有効にするか（ADR-019 の実測に基づく。管理工程でイメージを作る必要があるため既定無効）
ENABLE_OPENGREP_DEFAULT = False

# 固定の opengrep 引数テンプレート。対象パスはマウント先の固定値だけ。
_OPENGREP_ARGS: tuple[str, ...] = (
    "scan",
    "--config",
    _RULES_IN_CONTAINER,
    "--json",
    "--quiet",
    # 対象コード内の `# nosemgrep` / `# noopengrep` で指摘を消せないようにする
    "--disable-nosem",
    # ファイル間 taint（ルールの options.interfile と組で有効）。入口ごとに 1 件にする
    # （既定の sink 単位だと
    # 同じシンクへの別の入口がまとめられ、呼び出し元が 1 か所しか分からない）
    "--enable-interfile",
    "--interfile-dedup-by=source-sink",
    "--interfile-depth=3",
    # 対象の .semgrepignore と既定の除外（tests/ build/ vendor/ node_modules/ .venv/ 等）を使わない
    "--x-ignore-semgrepignore-files",
    f"--max-target-bytes={_MAX_TARGET_BYTES}",
    # コンテナの上限（2 GiB）より小さい解析の上限。超えると Opengrep 自身が "Out of memory" を
    # errors に出して続行する（→ partial）。指定しないと大きな対象でコンテナごと OOM で
    # 終了した（実測）
    "--max-memory=1536",
    "--jobs=2",
    _INPUT_MOUNT,
)

# コンテナ隔離条件（semgrep と同じ安全境界）。--pull never で取得を試みない。
_HARDENING: tuple[str, ...] = (
    "--pull",
    "never",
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

# Semgrep 固定ルールのうち、同じ種類の問題を指すもの
# （同じパス・行なら重複として Opengrep 側を落とす）
SEMGREP_EQUIVALENTS: dict[str, frozenset[str]] = {
    "aegis.interfile.command": frozenset(
        {"aegis.python.subprocess-shell-true", "aegis.python.wrapped-sink.command"}
    ),
    "aegis.interfile.code-eval": frozenset(
        {"aegis.python.eval-dynamic", "aegis.python.wrapped-sink.code-eval"}
    ),
    "aegis.interfile.sql": frozenset({"aegis.python.sql-string-build"}),
    "aegis.interfile.path": frozenset(
        {"aegis.python.path-from-parameter", "aegis.python.path-traversal-from-input"}
    ),
    "aegis.interfile.ssrf": frozenset({"aegis.python.ssrf-request-url"}),
    "aegis.interfile.redirect": frozenset({"aegis.python.open-redirect"}),
    "aegis.interfile.template": frozenset({"aegis.python.template-injection"}),
    "aegis.interfile.deserialization": frozenset({"aegis.python.pickle-load"}),
    "aegis.interfile.yaml-load": frozenset({"aegis.python.yaml-unsafe-load"}),
}

# 上限（信頼しない出力を処理する量を抑える）
MAX_RESULTS = 20000
MAX_TRACE_STEPS = 64


class InvalidOutput(ValueError):
    """Opengrep の出力が想定の形でない。"""


@dataclass(frozen=True)
class OpengrepDockerRunner:
    """docker run を実行する薄いラッパ（固定テンプレート）。テストで差し替え可能。"""

    binary: str = "docker"
    timeout: int = 900

    def run(
        self,
        image: str,
        args: Sequence[str],
        *,
        mounts: Sequence[tuple[Path, str]],
    ) -> CompletedProcess[str]:
        # AL-066: 時間切れ・例外ならコンテナを名前で止めて消す（推測できない一意の名前）。
        name = container_name("opengrep")
        cmd = [self.binary, "run", "--rm", "--name", name, *_HARDENING]
        for src, dst in mounts:
            cmd += ["-v", f"{src}:{dst}:ro"]
        cmd += [image, *args]
        # 固定テンプレート、対象やAI出力をシェルに渡さない
        return run_container(cmd, name, timeout=self.timeout)


def _strip_mount_prefix(path: str) -> str:
    prefix = _INPUT_MOUNT + "/"
    if not path.startswith(prefix):
        raise InvalidOutput("path outside the input mount")
    return normalize_path(path[len(prefix) :])


def _location(raw: object) -> tuple[str, int]:
    """{"path": "/input/...", "start": {"line": N}} → (相対パス, 行)。不正なら InvalidOutput。"""

    if not isinstance(raw, dict):
        raise InvalidOutput("location is not an object")
    path = raw.get("path")
    start = raw.get("start")
    line = start.get("line") if isinstance(start, dict) else None
    if not isinstance(path, str) or not isinstance(line, int) or isinstance(line, bool):
        raise InvalidOutput("location without path/line")
    if line < 1:
        raise InvalidOutput("line out of range")
    try:
        return _strip_mount_prefix(path), line
    except ValueError as exc:
        raise InvalidOutput(str(exc)) from exc


def normalize_rule_id(check_id: str) -> str | None:
    """``rules.aegis.interfile.command`` 等 → ``aegis.interfile.command``。

    固定ルール以外は None。
    """

    idx = check_id.find(_RULE_MARKER)
    if idx == -1:
        return None
    rid = check_id[idx:]
    return rid if rid in opengrep_rules.CATEGORIES else None


@dataclass(frozen=True)
class Flow:
    """1 件の結果から取り出した、コード片を含まない位置情報。"""

    rule_id: str
    report: tuple[str, int]  # 指摘の位置（入口側の呼び出し、無ければシンク）
    source: tuple[str, int] | None
    sink: tuple[str, int]
    severity: Severity


def parse_flow(entry: object) -> Flow | None:
    """結果 1 件を Flow にする。固定ルール以外は None。形が不正なら InvalidOutput。

    読むのは check_id / path / start.line / extra.severity と、
    dataflow_trace の各段の kind と位置だけ。
    """

    if not isinstance(entry, dict):
        raise InvalidOutput("result is not an object")
    check_id = entry.get("check_id")
    if not isinstance(check_id, str):
        raise InvalidOutput("result without check_id")
    rule_id = normalize_rule_id(check_id)
    if rule_id is None:
        return None
    sink = _location(entry)
    extra = entry.get("extra")
    extra_map: dict[str, object] = extra if isinstance(extra, dict) else {}
    severity = _SEVERITY.get(str(extra_map.get("severity", "")).upper(), Severity.UNKNOWN)
    trace = extra_map.get("dataflow_trace")
    source: tuple[str, int] | None = None
    call: tuple[str, int] | None = None
    if trace is not None:
        if not isinstance(trace, list) or len(trace) > MAX_TRACE_STEPS:
            raise InvalidOutput("dataflow_trace is not a bounded list")
        for step in trace:
            if not isinstance(step, dict):
                raise InvalidOutput("trace step is not an object")
            kind = step.get("kind")
            if kind == "source" and source is None:
                source = _location(step.get("location"))
            elif kind == "sink_in_call" and call is None:
                call = _location(step.get("location"))
    report = call if call is not None else sink
    return Flow(rule_id=rule_id, report=report, source=source, sink=sink, severity=severity)


def _evidence_digest(rule_id: str, report: tuple[str, int], flows: Sequence[Flow]) -> str:
    """安定・非秘密の記述子（ルール・位置・各流れの入口とシンクの位置）の sha256。

    コード片は含めない。
    """

    parts = [rule_id, report[0], str(report[1])]
    for f in sorted({(f.source or ("", 0), f.sink) for f in flows}, key=lambda p: (p[0], p[1])):
        parts += [f[0][0], str(f[0][1]), f[1][0], str(f[1][1])]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def observations_from(flows: Sequence[Flow]) -> tuple[Observation, ...]:
    """同じ (ルール, 位置) の流れを 1 件にまとめ、決定的な順に並べる。"""

    groups: dict[tuple[str, str, int], list[Flow]] = {}
    for f in flows:
        groups.setdefault((f.rule_id, *f.report), []).append(f)
    out: list[Observation] = []
    for (rule_id, path, line), fs in groups.items():
        severity = min((f.severity for f in fs), key=_severity_rank)
        out.append(
            Observation(
                rule_id=rule_id,
                relative_path=path,
                line=line,
                severity=severity,
                confidence=Confidence.MEDIUM,
                category=opengrep_rules.CATEGORIES[rule_id],
                safe_summary=opengrep_rules.SUMMARIES[rule_id],
                evidence_digest=_evidence_digest(rule_id, (path, line), fs),
            )
        )
    return tuple(sorted(out, key=lambda o: (o.relative_path, o.line or -1, o.rule_id)))


_RANK = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN)


def _severity_rank(s: Severity) -> int:
    return _RANK.index(s) if s in _RANK else len(_RANK)


def _rules_digest() -> str:
    """固定ルールと引数テンプレートの digest（設定の変化を追跡する）。"""

    h = hashlib.sha256(_RULES_FILE.read_bytes())
    h.update("\n".join(["", _VERSION, _IMAGE_DIGEST, *_OPENGREP_ARGS]).encode("utf-8"))
    return h.hexdigest()


def _scanned_files(paths: object) -> set[str]:
    if not isinstance(paths, dict):
        raise InvalidOutput("paths is not an object")
    scanned = paths.get("scanned", [])
    if not isinstance(scanned, list) or not all(isinstance(p, str) for p in scanned):
        raise InvalidOutput("paths.scanned is not a list of strings")
    out: set[str] = set()
    for p in scanned:
        try:
            out.add(_strip_mount_prefix(p))
        except (InvalidOutput, ValueError) as exc:
            raise InvalidOutput("scanned path outside the input mount") from exc
    return out


class OpengrepScanner:
    """固定版 Opengrep の関数・ファイル間 taint 追跡アダプター。"""

    name = "opengrep"

    def __init__(self, runner: ScannerRunner | None = None) -> None:
        self._runner: ScannerRunner = runner if runner is not None else OpengrepDockerRunner()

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
        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.STATIC,
                version=_VERSION,
                rule_namespace=RULE_NAMESPACE,
                status=status,
                observations=observations,
                coverage=(
                    "Python files in the snapshot: cross-function and cross-file taint flows"
                    " from web inputs (local rules opengrep-interfile-v1)"
                )
                if status is not ScannerRunStatus.ERROR
                else "",
                duration_ms=duration_ms,
                rules_digest=_rules_digest(),
                error_code=error_code,
                notes=notes,
                coverage_gaps=coverage_gaps,
            )
        )

    def scan(self, request: ScanRequest) -> ScannerResult:
        mounts = [
            (request.snapshot_dir, _INPUT_MOUNT),
            (_RULES_FILE, _RULES_IN_CONTAINER),
        ]
        started = time.monotonic()
        try:
            proc = self._runner.run(_IMAGE_REF, _OPENGREP_ARGS, mounts=mounts)
        except (OSError, subprocess.SubprocessError):
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                error_code="runner_failed",
                notes=("scanner container could not be executed",),
            )
        duration_ms = int((time.monotonic() - started) * 1000)
        if proc.returncode != 0:
            # 125 = イメージ欠落（--pull never）等。検査不能。
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                duration_ms=duration_ms,
                error_code="nonzero_exit",
                notes=(f"opengrep exited with code {proc.returncode}",),
            )
        try:
            data = json.loads(proc.stdout or "")
        except json.JSONDecodeError:
            data = None
        try:
            return self._from_output(data, request, duration_ms)
        except InvalidOutput:
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                duration_ms=duration_ms,
                error_code="unparseable_output",
            )

    def _from_output(self, data: object, request: ScanRequest, duration_ms: int) -> ScannerResult:
        if not isinstance(data, dict):
            raise InvalidOutput("output is not an object")
        results = data.get("results")
        errors = data.get("errors")
        if not isinstance(results, list) or not isinstance(errors, list):
            raise InvalidOutput("results/errors missing")
        if len(results) > MAX_RESULTS:
            raise InvalidOutput("too many results")
        if data.get("version") != _VERSION:
            # 固定版でないバイナリの出力（イメージのすり替え等）は使わない
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                duration_ms=duration_ms,
                error_code="version_mismatch",
            )
        flows: list[Flow] = []
        foreign = 0
        for entry in results:
            flow = parse_flow(entry)
            if flow is None:
                foreign += 1
            else:
                flows.append(flow)
        observations = observations_from(flows)

        notes: list[str] = []
        problems = False
        if errors:
            notes.append(f"{len(errors)} scanner errors")
            problems = True
        skipped_rules = data.get("skipped_rules", [])
        if not isinstance(skipped_rules, list):
            raise InvalidOutput("skipped_rules is not a list")
        if skipped_rules:
            notes.append(f"{len(skipped_rules)} rules skipped")
            problems = True
        # スナップショット内の .py（シンボリックリンクは辿らない）と paths.scanned の突き合わせ
        # （共通の補助 coverage。AL-085 で Semgrep と共通化し、理由ごとの件数も返す）
        expected = coverage.target_files(request.snapshot_dir, (".py",))
        missing = coverage.unscanned(expected, _scanned_files(data.get("paths", {})))
        unscanned = len(missing)
        gap_counts = coverage.classify_unscanned(
            missing, ignored_dirs=frozenset(), max_bytes=_MAX_TARGET_BYTES
        )
        if unscanned:
            # サイズ上限（1 MB）等で検査されなかったファイルがある
            notes.append(f"{unscanned} Python files were not reported as scanned")
            problems = True
        languages = data.get("interfile_languages_used", [])
        if expected and (not isinstance(languages, list) or "Python" not in languages):
            notes.append("cross-file analysis did not run for Python")
            problems = True
        if foreign:
            # 固定ルール以外の結果（設定のすり替え等）。数えて捨て、完了扱いにしない
            notes.append(f"{foreign} results from unknown rules ignored")
            problems = True
        if len(flows) != len(observations):
            notes.append(f"{len(flows)} flows reported at {len(observations)} locations")
        status = ScannerRunStatus.PARTIAL if problems else ScannerRunStatus.SUCCESS
        return self._result(
            status,
            observations,
            duration_ms=duration_ms,
            notes=tuple(notes),
            coverage_gaps=coverage.as_gaps(gap_counts),
        )


def drop_semgrep_duplicates(
    result: ScannerResult, others: Sequence[ScannerResult]
) -> ScannerResult:
    """Semgrep の同じ種類の指摘と同じパス・行にある Opengrep の指摘を落とす。

    同じ問題の二重表示を避ける。

    Opengrep 以外の結果はそのまま返す。落とした件数は注記に残す。
    """

    if result.scanner != OpengrepScanner.name or not result.observations:
        return result
    taken: set[tuple[str, str, int | None]] = set()
    for other in others:
        if other.scanner != "semgrep":
            continue
        for o in other.observations:
            taken.add((o.rule_id, o.relative_path, o.line))
    kept: list[Observation] = []
    dropped = 0
    for o in result.observations:
        equivalents = SEMGREP_EQUIVALENTS.get(o.rule_id, frozenset())
        if any((rid, o.relative_path, o.line) in taken for rid in equivalents):
            dropped += 1
        else:
            kept.append(o)
    if not dropped:
        return result
    note = f"{dropped} findings already reported by semgrep at the same line"
    return replace(result, observations=tuple(kept), notes=(*result.notes, note))


def dedupe_results(results: Sequence[ScannerResult]) -> list[ScannerResult]:
    """結果一覧の Opengrep 分に drop_semgrep_duplicates を適用する。"""

    return [drop_semgrep_duplicates(r, results) for r in results]


@dataclass(frozen=True)
class _ImagePin:
    """契約テストが lock と突き合わせるための公開ピン情報。"""

    image_ref: str = _IMAGE_REF
    image_digest: str = _IMAGE_DIGEST
    version: str = _VERSION
    required_flags: tuple[str, ...] = field(
        default_factory=lambda: (
            "--config <repo-pinned local rules>",
            "--disable-nosem",
            "--enable-interfile",
            "--interfile-dedup-by=source-sink",
            "--x-ignore-semgrepignore-files",
        )
    )


IMAGE_PIN = _ImagePin()
