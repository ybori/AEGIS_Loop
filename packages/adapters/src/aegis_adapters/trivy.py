"""依存・設定アダプター（Trivy）（AL-013 / FR05, T05, ADR-007）。

承認済み不変スナップショットを隔離コンテナ内で Trivy 検査し、ScannerResult を返す。

安全境界（ADR-007 §3, ADR-009）:
- 脆弱性 DB は信頼済み管理工程だけがネットワーク越しに取得する（`fetch_db`）。
- 検査コンテナはネットワークなし（`--network none`）。スナップショットも DB キャッシュも
  読み取り専用でマウントする。
- docker 引数は固定テンプレート。対象リポジトリや AI 出力を引数に使わない。
- DB が欠落／古い（NextUpdate 超過）場合は status=partial とし鮮度ノートを付ける。
  「未検出だから安全」とは決して判断しない（AL-013 受入基準）。
- 依存定義ファイルのうち Trivy が読まなかったもの（解析できない・読まない名前）は
  ``coverage_gaps`` に数えて partial にする（AL-092。検査不能を合格にしない）。
  pip の requirements の ``-r``・``-c``（``--requirement``・``--constraint``）の先のファイルも、
  Trivy は読まないので欠け（``include_not_followed``）に数える（AL-099 / AL-094 F4）。
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

from aegis_core.redaction import redact_text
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

# ADR-007 / config/scanners.lock.json で固定。タグ 0.76.2 ではなく lock の image_digest
# （マルチアーキ index。2026-12-01 に ghcr.io のタグが同じダイジェストを指すことを確認）で実行する
# （AL-052 / TH19）。lock との一致は tests/unit/test_image_pinning.py で検証する。
_TRIVY_REPO = "ghcr.io/aquasecurity/trivy"
_TRIVY_DIGEST = "sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
TRIVY_IMAGE = f"{_TRIVY_REPO}@{_TRIVY_DIGEST}"
TRIVY_VERSION = "0.76.2"
RULE_NAMESPACE = "trivy"

# 検査コンテナのマウント先（固定）。
_SNAPSHOT_MOUNT = "/input"
_CACHE_MOUNT = "/cache"

# 隔離の固定テンプレート（boundary_check の DockerRunner と同方針）。
# 検査はネットワークなし・読み取り専用・権限破棄で実行する。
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
    "--pids-limit",
    "512",
    "--memory",
    "4g",
    "--cpus",
    "2",
    # read-only ルート下でも HOME/キャッシュ書き込みが /tmp に向くようにする（固定値）。
    "-e",
    "HOME=/tmp",
    "-e",
    "XDG_CACHE_HOME=/tmp",
)

# Trivy の固定サブコマンド・フラグ（ADR-007 §3）。DB 更新なし・オフライン・脆弱性のみ。
_TRIVY_ARGS: tuple[str, ...] = (
    "--cache-dir",
    _CACHE_MOUNT,
    "fs",
    "--skip-db-update",
    "--offline-scan",
    "--scanners",
    "vuln",
    # fanal 結果キャッシュはメモリへ（DB キャッシュは読み取り専用マウントのため）。
    "--cache-backend",
    "memory",
    "--format",
    "json",
    "--quiet",
    _SNAPSHOT_MOUNT,
)

_SEVERITY: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.UNKNOWN,
}


# --- DB 鮮度（FR05 / T05） ---------------------------------------------------------


@dataclass(frozen=True)
class DbFreshness:
    """脆弱性 DB の鮮度判定結果。"""

    updated_at: str | None  # metadata.json の UpdatedAt（ScannerResult.db_updated_at へ）
    next_update: str | None
    stale: bool  # True なら「古い/欠落」。success と判定してはならない。
    reason: str  # stale の理由（fresh なら ""）


def _parse_dt(value: str) -> datetime:
    """RFC3339（末尾 Z 含む）をタイムゾーン付き datetime に。naive は UTC とみなす。"""

    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _as_dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _str_field(data: dict[str, object], key: str) -> str:
    value = data.get(key)
    return value if isinstance(value, str) else ""


def read_db_freshness(cache_dir: Path, now: datetime) -> DbFreshness:
    """DB キャッシュの `db/metadata.json` を読み、`now` を基準に鮮度を判定する。

    - metadata が無い／読めない → stale（未取得の可能性）。
    - NextUpdate を過ぎている → stale（古い DB）。
    - それ以外 → fresh。
    """

    meta_path = cache_dir / "db" / "metadata.json"
    try:
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return DbFreshness(None, None, True, "脆弱性DBのmetadataが見つからない（DB未取得の可能性）")

    data = _as_dict(raw)
    updated = data.get("UpdatedAt")
    updated_at = updated if isinstance(updated, str) else None
    next_update = data.get("NextUpdate")
    if not isinstance(next_update, str):
        return DbFreshness(updated_at, None, True, "脆弱性DBのNextUpdateが不明")

    try:
        next_dt = _parse_dt(next_update)
    except ValueError:
        return DbFreshness(updated_at, next_update, True, "脆弱性DBのNextUpdateが解釈できない")

    now_utc = now if now.tzinfo is not None else now.replace(tzinfo=UTC)
    if now_utc >= next_dt:
        return DbFreshness(
            updated_at,
            next_update,
            True,
            f"脆弱性DBが古い（NextUpdate {next_update} を超過）。未検出でも安全とは判断できない",
        )
    return DbFreshness(updated_at, next_update, False, "")


# --- 実行ランナー（差し替え可能） ---------------------------------------------------


@runtime_checkable
class TrivyRunner(Protocol):
    """スナップショットと DB キャッシュを受け取り Trivy を実行する。テストで差し替え可能。"""

    def run(self, snapshot_dir: Path, cache_dir: Path) -> subprocess.CompletedProcess[str]: ...


@dataclass(frozen=True)
class DockerTrivyRunner:
    """固定テンプレートで docker run する検査ランナー（ネットワークなし・読み取り専用）。"""

    binary: str = "docker"
    image: str = TRIVY_IMAGE
    timeout: int = 300

    def run(self, snapshot_dir: Path, cache_dir: Path) -> subprocess.CompletedProcess[str]:
        snap = os.path.abspath(snapshot_dir)
        cache = os.path.abspath(cache_dir)
        # AL-066: 時間切れ・例外ならコンテナを名前で止めて消す（推測できない一意の名前）。
        name = container_name("trivy")
        cmd = [
            self.binary,
            "run",
            "--rm",
            "--name",
            name,
            *_HARDENING,
            "-v",
            f"{snap}:{_SNAPSHOT_MOUNT}:ro",
            "-v",
            f"{cache}:{_CACHE_MOUNT}:ro",
            self.image,
            *_TRIVY_ARGS,
        ]
        # 固定テンプレート、対象やAI出力を引数に使わない
        return run_container(cmd, name, timeout=self.timeout)


def fetch_db(cache_dir: Path, *, binary: str = "docker", image: str = TRIVY_IMAGE) -> None:
    """信頼済み管理工程: 脆弱性 DB をネットワーク越しに取得し cache_dir に書き込む。

    これは検査ではなく管理操作。検査コンテナ（DockerTrivyRunner）とは別に、ここでだけ
    ネットワークと書き込みを許す。取得後のスナップショットを検査側へ読み取り専用で渡す。

    AL-074（ADR-027 Q5）: コンテナ自身は DB の取得元へ通信する（``--network bridge`` を明示。
    宛先は制限しない。台帳 ``aegis_core.components`` の ``trivy_db_fetch``）が、
    **イメージは取得しない**（``--pull never``）。固定イメージがローカルに無ければ起動せずに
    ``CalledProcessError`` になる。
    """

    cache = os.path.abspath(cache_dir)
    # 検査コンテナ（別ユーザー 65534）が読めるよう、umask に依らず読み取り可能にする。
    os.makedirs(cache, exist_ok=True)
    os.chmod(cache, 0o755)  # noqa: S103 - 脆弱性 DB は秘密ではなく、検査コンテナが読む
    name = container_name("trivy-db")  # AL-066: 時間切れ・例外なら名前で止めて消す
    cmd = [
        binary,
        "run",
        "--rm",
        "--name",
        name,
        "--pull",
        "never",
        "--network",
        "bridge",  # Docker の既定と同じ網を明示する（台帳の宣言と起動引数を照合する）
        "-v",
        f"{cache}:{_CACHE_MOUNT}:rw",
        image,
        "--cache-dir",
        _CACHE_MOUNT,
        "fs",
        "--download-db-only",
    ]
    run_container(cmd, name, timeout=600, check=True)  # 固定テンプレート（管理工程）


# --- アダプター本体 -----------------------------------------------------------------


def _evidence_digest(target: str, pkg: str, installed: str, vuln_id: str, fixed: str) -> str:
    material = "\x1f".join([target, pkg, installed, vuln_id, fixed])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _strip_input_prefix(target: str) -> str:
    """Target から入力マウント接頭辞を除いて正規化相対パスにする。"""

    t = target
    for prefix in (f"{_SNAPSHOT_MOUNT}/", f"{_SNAPSHOT_MOUNT.lstrip('/')}/"):
        if t.startswith(prefix):
            t = t[len(prefix) :]
            break
    return normalize_path(t)


def _vuln_observation(target: str, vuln: dict[str, object]) -> Observation:
    vuln_id = _str_field(vuln, "VulnerabilityID")
    pkg = _str_field(vuln, "PkgName")
    installed = _str_field(vuln, "InstalledVersion")
    fixed = _str_field(vuln, "FixedVersion")
    severity = _SEVERITY.get(_str_field(vuln, "Severity").upper(), Severity.UNKNOWN)
    return Observation(
        rule_id=vuln_id,
        relative_path=_strip_input_prefix(target),
        line=None,
        severity=severity,
        confidence=Confidence.HIGH,  # 既知脆弱性 DB との照合（確度高）
        category=Category.COMPONENTS,
        safe_summary=f"{pkg} {installed} affected by {vuln_id}",
        evidence_digest=_evidence_digest(target, pkg, installed, vuln_id, fixed),
    )


def _misconfig_observation(target: str, mis: dict[str, object]) -> Observation:
    rule_id = _str_field(mis, "ID")
    title = _str_field(mis, "Title")
    severity = _SEVERITY.get(_str_field(mis, "Severity").upper(), Severity.UNKNOWN)
    material = "\x1f".join([target, rule_id, title])
    return Observation(
        rule_id=rule_id,
        relative_path=_strip_input_prefix(target),
        line=None,
        severity=severity,
        confidence=Confidence.MEDIUM,
        category=Category.CONFIG,
        safe_summary=f"{rule_id} {title}".strip(),
        evidence_digest=hashlib.sha256(material.encode("utf-8")).hexdigest(),
    )


# --- 依存定義ファイルの突き合わせ（AL-092） ---------------------------------------
#
# Trivy は解析できない依存ファイル（壊れた poetry.lock・Pipfile.lock 等）や、固定の版が 1 つも無い
# requirements.txt を、終了コード 0 のまま Results に出さずに飛ばす。requirements-dev.txt のような
# 名前のファイルはそもそも読まない。スナップショットの依存定義ファイルを列挙し、Results[].Target
# （Trivy が読んだファイル）と突き合わせる。版 0.76.2 の各解析器の Required() を読み、固定イメージで
# 実測した（docs/evidence/AL-092-gitleaks-trivy-gaps.md）。ファイル名を変えて読ませることはしない。

# Trivy 0.76.2 が名前の完全一致で読み、1 ファイルで 1 つの Target になるもの（実測した 13 種）。
# pyproject.toml・package.json・Cargo.toml・composer.json・Pipfile・go.sum 等はロックファイルの補助
# として読まれ、単独の Target にならないので数えない。
TRIVY_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "requirements.txt",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pylock.toml",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "go.mod",
        "Cargo.lock",
        "Gemfile.lock",
        "composer.lock",
    }
)
# PEP 751 の名前付きロックファイル（pylock.<name>.toml。name に "." を含まない）
_PYLOCK_NAMED = re.compile(r"pylock\.[^./]+\.toml")
# Trivy が設計上読まない場所（入った後のパッケージは別の方法で読む）: node_modules の中の
# npm・yarn・pnpm のロックファイル、vendor の中の composer.lock
_NODE_LOCKS = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml"})
# Trivy が読まない名前の pip の依存一覧（requirements-dev.txt・dev-requirements.txt・
# requirements/base.txt・Requirements.txt 等）。大文字小文字を区別しない
_REQUIREMENTS_LIKE = re.compile(r"(?:.+[-_.])?requirements(?:[-_.].+)?\.txt", re.IGNORECASE)


def _dependency_files(root: Path) -> tuple[set[str], set[str]]:
    """(Trivy が読むはずのファイル, Trivy が読まない名前の依存定義)。空のファイルは数えない。"""

    recognized: set[str] = set()
    unsupported: set[str] = set()
    for rel, size in coverage.snapshot_files(root).items():
        if size == 0:
            continue
        parts = rel.split("/")
        name, dirs = parts[-1], parts[:-1]
        if name in TRIVY_LOCKFILE_NAMES or _PYLOCK_NAMED.fullmatch(name):
            if name in _NODE_LOCKS and "node_modules" in dirs:
                continue
            if name == "composer.lock" and "vendor" in dirs:
                continue
            recognized.add(rel)
        elif _REQUIREMENTS_LIKE.fullmatch(name) or (
            name.lower().endswith(".txt") and dirs and dirs[-1].lower() == "requirements"
        ):
            unsupported.add(rel)
    return recognized, unsupported


def _reported_targets(report: dict[str, object]) -> set[str]:
    targets: set[str] = set()
    for result in _as_list(report.get("Results")):
        target = _str_field(_as_dict(result), "Target")
        try:
            targets.add(_strip_input_prefix(target))
        except ValueError:
            continue
    return targets


# AL-099（AL-094 F4）: pip の requirements で別のファイルを読み込む指定。Trivy 0.76.2 は先の
# ファイルを読まない（実測: docs/evidence/AL-099-snapshot-collisions.md）
_INCLUDE_OPTIONS = frozenset({"-r", "-c", "--requirement", "--constraint"})
_INCLUDE_LONG_PREFIXES = ("--requirement=", "--constraint=")
_PIP_COMMENT = re.compile(r"(?:^|\s)#.*")


def _include_refs(text: str) -> list[str | None]:
    """requirements の各行の -r・-c の参照（値が無いものは None）。中身は解釈しない。

    pip の書き方（行末の ``\\`` で次の行に続く・行頭か空白の後の ``#`` から行末はコメント・
    ``-r file``・``-rfile``・``--requirement file``・``--requirement=file``。``-c`` も同じ）を
    数える。
    """

    logical: list[str] = []
    pending = ""
    for line in text.splitlines():
        if line.endswith("\\"):
            pending += line[:-1]
            continue
        logical.append(pending + line)
        pending = ""
    if pending:
        logical.append(pending)
    refs: list[str | None] = []
    for line in logical:
        tokens = _PIP_COMMENT.sub("", line).split()
        for i, tok in enumerate(tokens):
            if tok in _INCLUDE_OPTIONS:
                refs.append(tokens[i + 1] if i + 1 < len(tokens) else None)
            elif tok.startswith(_INCLUDE_LONG_PREFIXES):
                refs.append(tok.split("=", 1)[1] or None)
            elif tok[:2] in ("-r", "-c") and len(tok) > 2:
                refs.append(tok[2:])
    return refs


def _resolve_include(including: str, ref: str) -> str | None:
    """参照を、読み込む側のファイルからの相対パスとしてスナップショット内の位置にする。

    URL・絶対パス・スナップショットの外を指すものは None（Trivy も AEGIS も読めない）。
    """

    if "://" in ref or ref.startswith(("/", "file:")):
        return None
    rel = posixpath.normpath(posixpath.join(posixpath.dirname(including), ref.replace("\\", "/")))
    if rel in (".", "..") or rel.startswith("../"):
        return None
    return rel


def _include_gaps(
    root: Path, recognized: set[str], unsupported: set[str], reported: set[str]
) -> int:
    """requirements の -r・-c の先で Trivy が読まないファイルの数（AL-099）。

    Trivy が自分で読む名前（Results に出る requirements.txt 等）の先と、既に別の理由
    （unsupported_name・not_parsed）で数えたファイルは数えない。先のファイルの -r・-c も辿る。
    存在しない・解決できない参照も、依存の一部が読まれていないので 1 件と数える。
    """

    files = coverage.snapshot_files(root)
    queue = sorted(
        {r for r in recognized if r.rsplit("/", 1)[-1] == "requirements.txt"} | unsupported
    )
    visited = set(queue)
    missing: set[tuple[str, ...]] = set()
    while queue:
        rel = queue.pop()
        text = (root / rel).read_bytes().decode("utf-8", "replace")
        for ref in _include_refs(text):
            target = None if ref is None else _resolve_include(rel, ref)
            if target is None:
                missing.add(("unresolved", rel, ref or ""))
                continue
            if target in reported or target in recognized or target in unsupported:
                continue
            if files.get(target) == 0:
                continue  # 中身の無いファイル（依存が無い）
            missing.add(("file", target))
            if target in files and target not in visited:
                visited.add(target)
                queue.append(target)
    return len(missing)


def _dependency_gaps(report: dict[str, object], root: Path) -> dict[str, int]:
    """依存定義ファイルのうち Trivy が読まなかったものを理由ごとに数える（パスは返さない）。"""

    recognized, unsupported = _dependency_files(root)
    reported = _reported_targets(report)
    counts: dict[str, int] = {}
    if unsupported:
        counts[coverage.REASON_UNSUPPORTED_NAME] = len(unsupported)
    missing = recognized - reported
    if missing:
        counts[coverage.REASON_NOT_PARSED] = len(missing)
    included = _include_gaps(root, recognized, unsupported, reported)
    if included:
        counts[coverage.REASON_INCLUDE_NOT_FOLLOWED] = included
    return counts


def _observations(report: dict[str, object]) -> tuple[Observation, ...]:
    observations: list[Observation] = []
    for result in _as_list(report.get("Results")):
        result_dict = _as_dict(result)
        target = _str_field(result_dict, "Target")
        for vuln in _as_list(result_dict.get("Vulnerabilities")):
            observations.append(_vuln_observation(target, _as_dict(vuln)))
        for mis in _as_list(result_dict.get("Misconfigurations")):
            observations.append(_misconfig_observation(target, _as_dict(mis)))
    return tuple(observations)


@dataclass
class TrivyScanner:
    """Trivy 依存・設定アダプター（AL-013）。

    db_cache_dir には、管理工程（fetch_db）が取得した DB スナップショットのパスを渡す。
    runner と now（時刻）は差し替え可能。
    """

    db_cache_dir: Path
    runner: TrivyRunner = field(default_factory=DockerTrivyRunner)
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))

    name = "trivy"

    def capabilities(self) -> frozenset[str]:
        return frozenset({"dependency", "config"})

    def version(self) -> str:
        return TRIVY_VERSION

    def scan(self, request: ScanRequest) -> ScannerResult:
        freshness = read_db_freshness(self.db_cache_dir, self.now())
        proc = self.runner.run(request.snapshot_dir, self.db_cache_dir)

        if proc.returncode != 0:
            detail = redact_text(proc.stderr.strip()).replace("\n", " ")[:300]
            return validate_result(
                ScannerResult(
                    scanner=self.name,
                    kind=ScannerKind.DEPENDENCY,
                    version=self.version(),
                    rule_namespace=RULE_NAMESPACE,
                    status=ScannerRunStatus.ERROR,
                    coverage="dependency/config manifests (trivy fs)",
                    db_updated_at=freshness.updated_at,
                    error_code="trivy_nonzero_exit",
                    notes=(f"trivy rc={proc.returncode}: {detail}",),
                )
            )

        report = _as_dict(json.loads(proc.stdout))
        observations = _observations(report)
        # AL-092: 依存定義ファイルのうち Trivy が読まなかったもの（欠け）
        gap_counts = _dependency_gaps(report, Path(request.snapshot_dir))

        # 鮮度判定: DB が古い/欠落なら partial。未検出でも success（＝安全）にしない。
        notes: tuple[str, ...] = ()
        if freshness.stale:
            notes += (freshness.reason,)
        if gap_counts:
            notes += (coverage.gap_note(self.name, gap_counts),)
        status = ScannerRunStatus.PARTIAL if notes else ScannerRunStatus.SUCCESS

        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.DEPENDENCY,
                version=self.version(),
                rule_namespace=RULE_NAMESPACE,
                status=status,
                observations=observations,
                coverage="dependency/config manifests (trivy fs vuln, offline)",
                db_updated_at=freshness.updated_at,
                notes=notes,
                coverage_gaps=coverage.as_gaps(gap_counts),
            )
        )
