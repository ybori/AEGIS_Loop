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
- 依存を定義しているが Trivy が単独では読まないファイル（pyproject.toml・setup.py・setup.cfg・
  Pipfile・requirements.in・package.json・Cargo.toml・Gemfile・composer.json）で、同じディレクトリに
  同じ生態系のロックファイルが無いもの、またはロックファイルにその依存の名前が無いもの
  （別物を固定した requirements.txt 等）は ``no_lockfile`` の欠けに数える
  （AL-121 / G6-F3・再レビュー R4-N2）。
- Trivy が読んだ requirements.txt の中で、版を ``==`` で固定していない依存の指定（範囲・URL・
  VCS・``-e`` 等。Trivy はファイルを Results に出したまま黙って飛ばす）は
  ``unpinned_dependency`` の欠けに数える（AL-121 再レビュー R4-N2）。
- 固定の引数（``--include-dev-deps`` なし）の Trivy は、ロックファイルの中の開発用等の依存
  （devDependencies・require-dev・Poetry と uv の dev グループ・Cargo の dev/build-dependencies 等）
  を照合しない。それらにだけ書いた依存のある定義は ``dev_dependency`` の欠けに数える
  （AL-121 再レビュー R4-N2。実測）。
- AL-121 再々レビュー（2026-12-03）: conda の ``environment.yml``・``environment.yaml`` は、Trivy が
  読んでも脆弱性と照合しない（SBOM にだけ使う。実測）ので、依存を定義していれば ``sbom_only``。
  pip と行がずれる requirements.txt（CR・VT・FF・NEL・LS 等・utf-8 以外の符号化の宣言）、
  変数の版・親の POM・test の scope 等のある ``pom.xml``、ローカルの ``replace`` のある
  ``go.mod`` は、Trivy が読んでも全ての依存が照合されたかを確かめられないので
  ``unverified_manifest``。
  Trivy が読まない ``build.gradle``・``*.csproj``・``*.gemspec`` 等は ``no_lockfile``。
- 運用の構成（scanners_for_profile）では、脆弱性 DB の本体（``db/trivy.db``）が下限より小さい・
  無いときも partial にする（AL-121 / G6-F9。中身の無い DB で「0 件」を合格にしない）。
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

from . import coverage, trivy_deps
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


# AL-121（G6-F9）: 脆弱性 DB の本体の大きさの下限（運用の構成で使う）。metadata.json が新しく
# ても、本体が空・ほぼ空なら照合しても 0 件になり、「脆弱性なし」と区別できない。空の bbolt
# ファイルは 16,384 バイト（tests/trivy_fake_db.py）。下限は空・切り詰められた DB を退けるため
# だけの控えめな値で、実際の DB の大きさは実測していない（この環境では取得できない。
# docs/evidence/AL-121-scanner-gaps.md）。
TRIVY_DB_MIN_BYTES = 1024 * 1024


def db_content_problem(cache_dir: Path, min_bytes: int) -> str:
    """DB の本体（db/trivy.db）が下限に満たない理由。

    問題が無い・判定しない（min_bytes <= 0）なら ""。
    """

    if min_bytes <= 0:
        return ""
    try:
        size = (cache_dir / "db" / "trivy.db").stat().st_size
    except OSError:
        return "脆弱性DBの本体（trivy.db）が見つからない。未検出でも安全とは判断できない"
    if size < min_bytes:
        return (
            f"脆弱性DBの本体が小さすぎる（{size} バイト < {min_bytes}）。"
            "中身の無いDBの可能性があり、未検出でも安全とは判断できない"
        )
    return ""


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


_MAX_TITLE_SUMMARY = 300


def _misconfig_summary(rule_id: str, title: str) -> str:
    """設定の検査の要約（AL-118 R3-N4）。

    題名は Trivy の検査の定義から来る文で、`password: …` のようにマスクの規則に当たることがある。
    以前はそのまま要約にし、validate_result が検査器の結果全体を捨てていた（検査できない状態）。
    伏せた形（マスクを通した 1 行）にして残す。伏せた後もマスクで変わる場合は題名を使わない。
    """

    masked = redact_text(" ".join(f"{rule_id} {title}".split()))
    if len(masked) > _MAX_TITLE_SUMMARY:
        masked = masked[:_MAX_TITLE_SUMMARY].rsplit(" ", 1)[0]
    if redact_text(masked) != masked or "\n" in masked:
        return redact_text(f"{rule_id} configuration issue")
    return masked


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
        safe_summary=_misconfig_summary(rule_id, title),
        evidence_digest=hashlib.sha256(material.encode("utf-8")).hexdigest(),
    )


# --- 依存定義ファイルの突き合わせ（AL-092） ---------------------------------------
#
# Trivy は解析できない依存ファイル（壊れた poetry.lock・Pipfile.lock 等）や、固定の版が 1 つも無い
# requirements.txt を、終了コード 0 のまま Results に出さずに飛ばす。requirements-dev.txt のような
# 名前のファイルはそもそも読まない。スナップショットの依存定義ファイルを列挙し、Results[].Target
# （Trivy が読んだファイル）と突き合わせる。版 0.76.2 の各解析器の Required() を読み、固定イメージで
# 実測した（docs/evidence/AL-092-gitleaks-trivy-gaps.md）。ファイル名を変えて読ませることはしない。

# Trivy 0.76.2 が名前の完全一致で読み、1 ファイルで 1 つの Target になるもの（実測した 13 種と、
# AL-121 再々レビュー N3 で実測した pom.xml・packages.config。どれも壊れていると黙って飛ばす）。
# pyproject.toml・package.json・Cargo.toml・composer.json・Pipfile・go.sum 等はロックファイルの補助
# として読まれ、単独の Target にならないので数えない。conda の environment.yml は読まれるが脆弱性と
# 照合しないので、ここではなく _conda_gaps で数える。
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
        "pom.xml",
        "packages.config",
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


# --- AL-121（G6-F3・再レビュー R4-N2）: ロックファイルで照合されない依存の定義 -----------
#
# Trivy 0.76.2 は下の名前のファイルを単独では読まない（固定イメージ・中身の無い DB で実測: どれも
# Results の Target にならなかった。docs/evidence/AL-121-scanner-gaps.md）。依存は同じディレクトリの
# 同じ生態系のロックファイル（_dependency_files が数えるもの。中身の無いもの・node_modules と
# vendor の中のものは数えない）にある分だけ照合される。定義の依存の名前（trivy_deps。実行しない・
# 構文解析だけ）が、そのロックファイルの中に全て無ければ欠け（R4-N2: 別物を固定した
# requirements.txt では照合済みにしない）。名前を取り出せない定義・読めないロックファイルは
# 照合できないので欠け（検査不能を合格にしない）。

_PY_LOCK_NAMES = frozenset(
    {"requirements.txt", "Pipfile.lock", "poetry.lock", "uv.lock", "pylock.toml"}
)
_NODE_LOCK_NAMES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"})
# pip-tools の入力（requirements-dev.in・requirements/base.in 等）。Trivy は読まない
_REQUIREMENTS_IN_LIKE = re.compile(r"(?:.+[-_.])?requirements(?:[-_.].+)?\.in", re.IGNORECASE)

# 定義の名前を取り出す関数: (中身, 定義の相対パス, Trivy が読む名前の requirements.txt) → 名前
_NamesFn = Callable[[bytes, str, frozenset[str]], "trivy_deps.Declared | None"]


def _plain(fn: Callable[[bytes], trivy_deps.Declared | None]) -> _NamesFn:
    return lambda data, _rel, _reqs: fn(data)


# 名前 → (同じディレクトリで依存を照合するロックファイルの名前, 依存の名前の取り出し)。
# Python の定義は pylock.<name>.toml も照合に数える
_MANIFESTS: dict[str, tuple[frozenset[str], _NamesFn]] = {
    "pyproject.toml": (_PY_LOCK_NAMES, trivy_deps.pyproject_names),
    "setup.py": (_PY_LOCK_NAMES, _plain(trivy_deps.setup_py_names)),
    "setup.cfg": (_PY_LOCK_NAMES, trivy_deps.setup_cfg_names),
    "Pipfile": (_PY_LOCK_NAMES, _plain(trivy_deps.pipfile_names)),
    "requirements.in": (_PY_LOCK_NAMES, _plain(trivy_deps.requirements_in_names)),
    "package.json": (_NODE_LOCK_NAMES, _plain(trivy_deps.package_json_names)),
    "Cargo.toml": (frozenset({"Cargo.lock"}), _plain(trivy_deps.cargo_toml_names)),
    "Gemfile": (frozenset({"Gemfile.lock"}), _plain(trivy_deps.gemfile_names)),
    "composer.json": (frozenset({"composer.lock"}), _plain(trivy_deps.composer_json_names)),
}


# AL-121 再々レビュー（N3）: Trivy 0.76.2 が単独では読まない（実測: Results に出ない）他の生態系の
# 定義。依存の名前は取り出さない（Gradle・MSBuild・Ruby のコードを解釈しない）ので、隣にロック
# ファイルがあっても照合を確かめられず、常に no_lockfile（数えすぎの側）
_UNREAD_MANIFEST_NAMES = frozenset(
    {
        "build.gradle",
        "build.gradle.kts",
        # AL-121 3 回目の再レビュー（R3-N3）: Trivy が単独では読まない（実測）他の生態系の定義
        "pubspec.yaml",
        "Podfile",
        "mix.exs",
        "Package.swift",
        "conanfile.txt",
        "conanfile.py",
        "build.sbt",
        "Project.toml",
        "cpanfile",
    }
)
_UNREAD_MANIFEST_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".gemspec")


def _names_unknown(_data: bytes, _rel: str, _reqs: frozenset[str]) -> trivy_deps.Declared | None:
    return None


def _manifest_spec(rel: str) -> tuple[frozenset[str], _NamesFn] | None:
    parts = rel.split("/")
    name, dirs = parts[-1], parts[:-1]
    spec = _MANIFESTS.get(name)
    if spec is not None:
        return spec
    if name in _UNREAD_MANIFEST_NAMES or (
        name.endswith(_UNREAD_MANIFEST_SUFFIXES) and name not in _UNREAD_MANIFEST_SUFFIXES
    ):
        return frozenset(), _names_unknown
    if _REQUIREMENTS_IN_LIKE.fullmatch(name) or (
        name.lower().endswith(".in") and dirs and dirs[-1].lower() == "requirements"
    ):
        return _MANIFESTS["requirements.in"]
    return None


def _is_lock_of(name: str, lock_names: frozenset[str]) -> bool:
    return name in lock_names or (
        lock_names is _PY_LOCK_NAMES and bool(_PYLOCK_NAMED.fullmatch(name))
    )


def _manifest_gaps(root: Path, recognized: set[str], reported: set[str]) -> tuple[int, int]:
    """(no_lockfile の定義の数, dev_dependency の定義の数)。

    no_lockfile: 依存が同じディレクトリのロックファイルに無い（名前を取り出せない・ロックファイルが
    読めないものを含む）。dev_dependency: Trivy がロックファイルの中でも照合しない開発用等の節にだけ
    書いた依存が、全ての行を照合する requirements.txt に無い。

    同じ場所のロックファイルを Trivy が読まなかった（not_parsed で既に数えた）定義は数えない。
    1 つの定義は多くとも 1 回だけ数える（no_lockfile を先に判定する）。
    """

    locks_by_dir: dict[str, list[str]] = {}
    for rel in recognized:
        locks_by_dir.setdefault(rel.rpartition("/")[0], []).append(rel)
    requirements = frozenset(r for r in recognized if r.rsplit("/", 1)[-1] == "requirements.txt")
    count = dev_count = 0
    for rel, size in coverage.snapshot_files(root).items():
        directory, _, name = rel.rpartition("/")
        spec = _manifest_spec(rel)
        if spec is None or size == 0:
            continue
        dirs = directory.split("/")
        if (name == "package.json" and "node_modules" in dirs) or (
            name == "composer.json" and "vendor" in dirs
        ):
            continue  # 入った後のパッケージの定義（ロックファイルと同じ扱い）
        lock_names, names_of = spec
        try:
            declared = names_of((root / rel).read_bytes(), rel, requirements)
        except RecursionError:
            declared = None  # 解析できない定義は欠け（N5。例外を外に出さない）
        if declared is not None and not declared.names:
            continue  # 依存を定義していない
        locks = [
            r
            for r in locks_by_dir.get(directory, [])
            if _is_lock_of(r.rsplit("/", 1)[-1], lock_names)
        ]
        if locks and any(r not in reported for r in locks):
            continue  # 同じ場所のロックファイルが既に not_parsed の欠け
        if not locks or declared is None:
            count += 1
            continue
        locked: set[str] = set()  # ロックファイルにある全ての名前
        runtime: set[str] = set()  # その中で Trivy が照合する名前（開発用の印の無いもの）
        pip_locked: set[str] = set()  # requirements.txt は全ての行を照合する（開発用の別が無い）
        readable = True
        for r in locks:
            lock_name = r.rsplit("/", 1)[-1]
            found = trivy_deps.lock_names(lock_name, (root / r).read_bytes())
            if found is None:
                readable = False
                break
            locked |= found[0]
            runtime |= found[1]
            if lock_name == "requirements.txt":
                pip_locked |= found[0]
        needed = declared.names - declared.dev_only
        if not readable or not declared.names <= locked or not needed <= runtime:
            count += 1
        elif not declared.dev_only <= pip_locked:
            dev_count += 1
    return count, dev_count


def _unpinned_gaps(recognized: set[str], reported: set[str], root: Path) -> int:
    """Trivy が読んだ requirements.txt の中で、版と照合されない依存の指定の数（R4-N2）。

    Trivy は版を ``==`` で固定した行だけを照合し、他の行は黙って飛ばす（ファイルは Results に
    出る）。読まなかったファイル（not_parsed）と -r・-c の先（include_not_followed）は既に数えた。
    """

    count = 0
    for rel in sorted(recognized & reported):
        if rel.rsplit("/", 1)[-1] == "requirements.txt":
            # Trivy の行（\n で区切る）で照合されない行。pip と行がずれうるファイルは、これに加えて
            # ファイルごと unverified_manifest にも数える（N2）
            text = (root / rel).read_bytes().decode("utf-8", "replace")
            count += trivy_deps.analyze_requirements(text).unmatched
    return count


# AL-121 再々レビュー（N2・N3）: Trivy が読んだ（Results に出た）が、全ての依存を照合したかを確かめ
# られないファイルの判定（ファイルの名前 → 中身で判定する関数）
_UNVERIFIABLE: dict[str, Callable[[bytes], bool]] = {
    "requirements.txt": trivy_deps.requirements_unverifiable,
    "pom.xml": trivy_deps.pom_unverifiable,
    "go.mod": trivy_deps.go_mod_unverifiable,
}


def _unverified_gaps(recognized: set[str], reported: set[str], root: Path) -> int:
    """Trivy が読んだが照合を確かめられないファイルの数（unverified_manifest）。"""

    count = 0
    for rel in sorted(recognized & reported):
        check = _UNVERIFIABLE.get(rel.rsplit("/", 1)[-1])
        if check is not None and check((root / rel).read_bytes()):
            count += 1
    return count


# AL-121 再々レビュー（N1）: conda の環境の定義。Trivy 0.76.2 は読むが、conda の依存を脆弱性と照合
# しない（実測）。どの階層でも数える
_CONDA_ENV_NAMES = frozenset({"environment.yml", "environment.yaml"})
# AL-121 3 回目の再レビュー（R3-N1）: 別名の conda の環境ファイル（`conda.yaml`・
# `environment-dev.yml`・`environment.yml.example`・`conda-lock.yml` 等）。
# Trivy は読まない（実測）。大文字小文字を区別しない
_CONDA_ENV_VARIANT = re.compile(
    r"(?:environment|conda)(?:[-_.][^/]*)?\.ya?ml(?:\.[a-z0-9]+)?|conda-lock\.ya?ml"
)


def _is_conda_env(name: str) -> bool:
    lower = name.lower()
    return lower in _CONDA_ENV_NAMES or bool(_CONDA_ENV_VARIANT.fullmatch(lower))


def _conda_gaps(root: Path) -> int:
    """依存を定義していないと言い切れない conda の環境の定義の数（sbom_only）。"""

    count = 0
    for rel, size in coverage.snapshot_files(root).items():
        if (
            size
            and _is_conda_env(rel.rsplit("/", 1)[-1])
            and not trivy_deps.conda_env_declares_nothing((root / rel).read_bytes())
        ):
            count += 1
    return count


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
    no_lock, dev_only = _manifest_gaps(root, recognized, reported)
    if no_lock:
        counts[coverage.REASON_NO_LOCKFILE] = no_lock
    unpinned = _unpinned_gaps(recognized, reported, root)
    if unpinned:
        counts[coverage.REASON_UNPINNED_DEPENDENCY] = unpinned
    if dev_only:
        counts[coverage.REASON_DEV_DEPENDENCY] = dev_only
    conda = _conda_gaps(root)
    if conda:
        counts[coverage.REASON_SBOM_ONLY] = conda
    unverified = _unverified_gaps(recognized, reported, root)
    if unverified:
        counts[coverage.REASON_UNVERIFIED_MANIFEST] = unverified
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
    runner と now（時刻）は差し替え可能。min_db_bytes（AL-121）が正なら、DB の本体がそれより
    小さい・無いときに partial にする（運用の構成は TRIVY_DB_MIN_BYTES を渡す）。
    """

    db_cache_dir: Path
    runner: TrivyRunner = field(default_factory=DockerTrivyRunner)
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    min_db_bytes: int = 0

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
        # AL-121（G6-F9）: 本体が空・ほぼ空の DB で照合した「0 件」も合格にしない
        db_problem = db_content_problem(self.db_cache_dir, self.min_db_bytes)
        if db_problem:
            notes += (db_problem,)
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
