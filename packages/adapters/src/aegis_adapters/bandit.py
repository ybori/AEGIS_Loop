"""静的解析アダプター / Bandit（ADR-017 / FR04, T04）。

Semgrep とは独立に開発された OSS の Python 静的解析器 Bandit（PyCQA、Apache-2.0）を、
隔離された使い捨てコンテナで実行し、共通契約 ScannerResult に正規化する。方針:

- イメージは infra/scanners/bandit の Dockerfile から管理工程で作ったものを、
  config/scanners.lock.json に記録したダイジェストで実行する
  （``--pull never``。検査ごとに作らない）。
- 実行するテスト id は固定の許可リスト（``KEPT_TESTS``）だけ。精度の低い id は外す（ADR-017）。
- 対象側の抑制・設定を読まない: ``--ignore-nosec``（``# nosec`` を無視）、``--ini /dev/null``
  （対象内の ``.bandit`` を探さない）、``-x``（既定の除外名を無効化）。``-c`` は渡さない
  （pyproject.toml は明示指定時しか読まれない）。
- Bandit が処理したと報告したファイルとスナップショットの .py を突き合わせ、欠けがあれば partial。
- JSON の ``code``（ソース行）・``issue_text``（B105 等では文字列リテラルを含む）・``more_info`` は
  読まない。safe_summary は test id ごとの固定の一文に限る。
- 出力は必ず validate_result を通す（秘密値・コード片の混入を多重防御で拒否）。
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from subprocess import CompletedProcess

from aegis_core.scanning import (
    Category,
    Observation,
    ScannerKind,
    ScannerResult,
    normalize_path,
)
from aegis_core.states import Confidence, ScannerRunStatus, Severity

from . import coverage
from .base import ScanRequest, validate_result
from .containers import container_name, run_container
from .semgrep import ScannerRunner

# --- 固定版（config/scanners.lock.json を正とする。契約テストで同期を検証） ----------
_IMAGE_REPO = "aegis-local/bandit"
_IMAGE_DIGEST = "sha256:8dc4516364f5f669b573974d15cec956830cdb8c2fd5d79d2709fb9fb9a84bcf"
_IMAGE_REF = f"{_IMAGE_REPO}@{_IMAGE_DIGEST}"
_VERSION = "1.9.4"

_INPUT_MOUNT = "/input"
RULE_NAMESPACE = "bandit"
_RULE_PREFIX = RULE_NAMESPACE + "."

# 採用する Bandit テスト id と、AEGIS の分類・固定の安全要約。
# 採用基準（ADR-017 §4）: 開発セットで適合率が低い id、単なる import の検出、入力経路を問わない
# 汎用呼び出しの検出は採用しない（B101 assert、B104/B108、B110/B112/B113、B311 random、
# B310 urlopen、B4xx import、B601 paramiko、B603/B606/B607、B702 mako、B308 は B703 と重複）。
_TESTS: dict[str, tuple[Category, str]] = {
    "B102": (Category.INPUT, "exec used"),
    "B105": (Category.SECRETS, "possible hard-coded password string"),
    "B106": (Category.SECRETS, "possible hard-coded password passed as an argument"),
    "B107": (Category.SECRETS, "possible hard-coded password as a default argument"),
    "B201": (Category.CONFIG, "Flask app run with debug=True"),
    "B202": (Category.INPUT, "tarfile extractall without member validation"),
    "B301": (Category.INPUT, "pickle used to load data"),
    "B302": (Category.INPUT, "marshal used to load data"),
    "B307": (Category.INPUT, "eval used"),
    "B313": (Category.INPUT, "XML parsed with a parser vulnerable to entity attacks"),
    "B314": (Category.INPUT, "XML parsed with a parser vulnerable to entity attacks"),
    "B315": (Category.INPUT, "XML parsed with a parser vulnerable to entity attacks"),
    "B316": (Category.INPUT, "XML parsed with a parser vulnerable to entity attacks"),
    "B317": (Category.INPUT, "XML parsed with a parser vulnerable to entity attacks"),
    "B318": (Category.INPUT, "XML parsed with a parser vulnerable to entity attacks"),
    "B319": (Category.INPUT, "XML parsed with a parser vulnerable to entity attacks"),
    "B323": (Category.TRANSPORT, "TLS context without certificate verification"),
    "B324": (Category.SECRETS, "weak hash function (MD5/SHA-1) used for security"),
    "B501": (Category.TRANSPORT, "HTTPS request without certificate verification"),
    "B506": (Category.INPUT, "yaml.load used without SafeLoader"),
    "B602": (Category.INPUT, "subprocess called with shell=True"),
    "B605": (Category.INPUT, "process started through a shell"),
    "B608": (Category.INPUT, "SQL built from strings"),
    "B609": (Category.INPUT, "shell wildcard used in a command"),
    "B610": (Category.INPUT, "Django QuerySet.extra used"),
    "B611": (Category.INPUT, "Django RawSQL used"),
    "B614": (Category.INPUT, "torch.load used without weights_only"),
    "B701": (Category.INPUT, "HTML auto-escaping disabled"),
    "B703": (Category.INPUT, "template output marked safe (escaping disabled)"),
    "B704": (Category.INPUT, "Markup built from a non-literal value"),
}

KEPT_TESTS: tuple[str, ...] = tuple(sorted(_TESTS))
# シェル起動系は、Bandit 自身が「固定文字列のコマンド」と判断したとき重大度 LOW を付ける。
# 外部入力が届かない書き方なので指摘にしない（ADR-017 §4）。
_DROP_WHEN_LOW: frozenset[str] = frozenset({"B602", "B605"})
_CATEGORIES: dict[str, Category] = {_RULE_PREFIX + k: v[0] for k, v in _TESTS.items()}
_SUMMARIES: dict[str, str] = {_RULE_PREFIX + k: v[1] for k, v in _TESTS.items()}

# 固定の bandit 引数テンプレート。対象パスはマウント先の固定値だけ。
_BANDIT_ARGS: tuple[str, ...] = (
    "-r",
    _INPUT_MOUNT,
    "-f",
    "json",
    "-q",
    # 対象コード内の `# nosec` で指摘を消せないようにする
    "--ignore-nosec",
    # 対象内の .bandit を探さない（明示 ini を与えると自動探索しない）。空ファイルなので設定なし。
    "--ini",
    "/dev/null",
    "--exit-zero",
    # 既定の除外（.git, .tox, *.egg 等の名前を含むパス）を、存在しないパスで置き換えて無効化する。
    # 対象がそれらの名前のディレクトリにコードを置いて検査を逃れられないようにする。
    "-x",
    "/aegis-no-exclude",
    "-t",
    ",".join(KEPT_TESTS),
)

# Bandit が検査するファイル（config の既定 include と同じ）
_PY_SUFFIXES = (".py", ".pyw")

# コンテナ隔離条件（semgrep と同じ安全境界）。--pull never で取得を試みない。
_HARDENING: tuple[str, ...] = (
    "--pull",
    "never",
    "--network",
    "none",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=64m",  # noqa: S108 - container tmpfs spec, not host path
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--user",
    "65534:65534",
    "--env",
    "HOME=/tmp",
    "--pids-limit",
    "128",
    "--memory",
    "1g",
    "--cpus",
    "2",
)

_LEVEL: dict[str, Severity] = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

_CONFIDENCE: dict[str, Confidence] = {
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
}


@dataclass(frozen=True)
class BanditDockerRunner:
    """docker run を実行する薄いラッパ（固定テンプレート）。テストで差し替え可能。"""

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
        name = container_name("bandit")
        cmd = [self.binary, "run", "--rm", "--name", name, *_HARDENING]
        for src, dst in mounts:
            cmd += ["-v", f"{src}:{dst}:ro"]
        cmd += [image, *args]
        # 固定テンプレート、対象やAI出力をシェルに渡さない
        return run_container(cmd, name, timeout=self.timeout)


def _strip_mount_prefix(path: str) -> str:
    prefix = _INPUT_MOUNT + "/"
    rel = path[len(prefix) :] if path.startswith(prefix) else path.lstrip("/")
    return normalize_path(rel)


def _evidence_digest(rule_id: str, rel: str, line: int | None, severity: Severity) -> str:
    """安定・非秘密の記述子の sha256。原文・コード片は含めない。"""

    material = "\x1f".join([rule_id, rel, "" if line is None else str(line), severity.value])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _to_observation(entry: dict[str, object]) -> Observation | None:
    """採用 id の結果だけを Observation にする。code / issue_text / more_info は読まない。"""

    test_id = str(entry.get("test_id", ""))
    if test_id not in _TESTS:
        return None
    rule_id = _RULE_PREFIX + test_id
    rel = _strip_mount_prefix(str(entry.get("filename", "")))
    raw_line = entry.get("line_number")
    line = raw_line if isinstance(raw_line, int) and raw_line >= 1 else None
    severity = _LEVEL.get(str(entry.get("issue_severity", "")).upper(), Severity.UNKNOWN)
    if test_id in _DROP_WHEN_LOW and severity is Severity.LOW:
        return None
    confidence = _CONFIDENCE.get(str(entry.get("issue_confidence", "")).upper(), Confidence.MEDIUM)
    return Observation(
        rule_id=rule_id,
        relative_path=rel,
        line=line,
        severity=severity,
        confidence=confidence,
        category=_CATEGORIES[rule_id],
        safe_summary=_SUMMARIES[rule_id],
        evidence_digest=_evidence_digest(rule_id, rel, line, severity),
    )


def _rules_digest() -> str:
    """実行する許可リストと引数テンプレートの digest（設定の変化を追跡する）。"""

    material = "\n".join([_VERSION, _IMAGE_DIGEST, *_BANDIT_ARGS])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class BanditScanner:
    """固定版 Bandit の静的解析アダプター。"""

    name = "bandit"

    def __init__(self, runner: ScannerRunner | None = None) -> None:
        self._runner: ScannerRunner = runner if runner is not None else BanditDockerRunner()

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
                coverage=f"Python files in the snapshot (bandit tests {len(KEPT_TESTS)} ids)"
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
        mounts = [(request.snapshot_dir, _INPUT_MOUNT)]
        started = time.monotonic()
        try:
            proc = self._runner.run(_IMAGE_REF, _BANDIT_ARGS, mounts=mounts)
        except (OSError, subprocess.SubprocessError):
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                error_code="runner_failed",
                notes=("scanner container could not be executed",),
            )
        duration_ms = int((time.monotonic() - started) * 1000)

        # --exit-zero なので正常時は rc=0。それ以外（イメージ欠落 125、引数エラー 2 等）は検査不能。
        if proc.returncode != 0:
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                duration_ms=duration_ms,
                error_code="nonzero_exit",
                notes=(f"bandit exited with code {proc.returncode}",),
            )
        try:
            data = json.loads(proc.stdout or "")
        except json.JSONDecodeError:
            data = None
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            return self._result(
                ScannerRunStatus.ERROR,
                (),
                duration_ms=duration_ms,
                error_code="unparseable_output",
            )

        observations: list[Observation] = []
        dropped = 0
        for entry in data["results"]:
            obs = _to_observation(entry) if isinstance(entry, dict) else None
            if obs is None:
                dropped += 1
            else:
                observations.append(obs)
        ordered = tuple(
            sorted(observations, key=lambda o: (o.relative_path, o.line or -1, o.rule_id))
        )

        errors = data.get("errors")
        error_list = [e for e in errors if isinstance(e, dict)] if isinstance(errors, list) else []
        notes: list[str] = []
        if error_list:
            # 構文解析できないファイル等。そのファイルは検査されていない → partial
            notes.append(f"{len(error_list)} files could not be scanned")
        # Bandit は読めないディレクトリを黙って飛ばし、0 件の成功を返す（実測）。
        # スナップショット側の .py と、Bandit が処理したと報告したファイルを突き合わせる。
        expected = coverage.target_files(request.snapshot_dir, _PY_SUFFIXES)
        missing = coverage.unscanned(expected, _reported_files(data, error_list))
        unscanned = len(missing)
        # 既定の除外は -x で無効化しており、大きさの上限も無い。理由はすべて other（AL-085）
        gap_counts = coverage.classify_unscanned(missing, ignored_dirs=frozenset(), max_bytes=None)
        if unscanned:
            notes.append(f"{unscanned} Python files were not reported as scanned")
        if dropped:
            notes.append(f"{dropped} results ignored (outside kept tests or literal shell command)")
        partial = bool(error_list) or unscanned > 0
        status = ScannerRunStatus.PARTIAL if partial else ScannerRunStatus.SUCCESS
        return self._result(
            status,
            ordered,
            duration_ms=duration_ms,
            notes=tuple(notes),
            coverage_gaps=coverage.as_gaps(gap_counts),
        )


def _reported_files(data: dict[str, object], errors: list[dict[str, object]]) -> set[str]:
    """Bandit の metrics（処理したファイルごとの集計）と errors に現れたファイル。"""

    names: list[str] = []
    metrics = data.get("metrics")
    if isinstance(metrics, dict):
        names += [k for k in metrics if isinstance(k, str) and k != "_totals"]
    names += [str(e.get("filename", "")) for e in errors]
    reported: set[str] = set()
    for name in names:
        try:
            reported.add(_strip_mount_prefix(name))
        except ValueError:
            continue
    return reported


@dataclass(frozen=True)
class _ImagePin:
    """契約テストが lock と突き合わせるための公開ピン情報。"""

    image_ref: str = _IMAGE_REF
    image_digest: str = _IMAGE_DIGEST
    version: str = _VERSION
    required_flags: tuple[str, ...] = field(
        default_factory=lambda: (
            "--ignore-nosec",
            "--ini /dev/null",
            "-x /aegis-no-exclude",
            "-t <kept test ids>",
        )
    )


IMAGE_PIN = _ImagePin()
