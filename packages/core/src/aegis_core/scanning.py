"""スキャナー共通契約（AL-011 / FR04, FR08）。

全アダプターが返す共通結果型と、正規化のための指紋計算を定義する。アダプターは
この型だけを返し、任意コマンド・AI 生成ルール・生の秘密値を含めない（含めてはならない）。

Observation は「安全な要約」のみを持つ。秘密値・コード片・HTTP 本文は持たない。
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass, field
from enum import StrEnum

from .states import Confidence, ScannerRunStatus, Severity


class ScannerKind(StrEnum):
    STATIC = "static"  # Semgrep（FR04）
    DEPENDENCY = "dependency"  # Trivy（FR05）
    SECRETS = "secrets"  # Gitleaks（FR06）
    PASSIVE_HTTP = "passive_http"  # ZAP 受動（FR07）


# 02-design §11.1 の分類（ADR-011）。アダプターはルールを分類にマップする。
class Category(StrEnum):
    SECRETS = "secrets"
    INPUT = "input"
    COMPONENTS = "components"
    CONFIG = "config"
    EXPOSURE = "exposure"
    TRANSPORT = "transport"
    ACCESS = "access"
    OTHER = "other"


_SEG = re.compile(r"[^a-z0-9]+")


def normalize_path(path: str) -> str:
    """相対パスを正規化（区切りを / に、. や冗長な要素を畳む）。絶対・親参照は禁止。"""

    p = path.replace("\\", "/").strip()
    p = posixpath.normpath(p)
    if p.startswith("/") or p == ".." or p.startswith("../"):
        raise ValueError(f"path must be relative and within the tree: {path!r}")
    return p


def fingerprint(
    project_id: str, rule_namespace: str, rule_id: str, path: str, line: int | None
) -> str:
    """指紋 = project + ルール名前空間 + ルール + 正規化相対パス + 安定位置（02-design §8）。

    行番号は編集でずれやすいので、ブロック単位（10 行）に丸めて安定化する。
    """

    rel = normalize_path(path)
    block = "" if line is None else str(line // 10)
    material = "\x1f".join([project_id, rule_namespace, rule_id, rel, block])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Observation:
    rule_id: str
    relative_path: str
    line: int | None
    severity: Severity
    confidence: Confidence
    category: Category
    safe_summary: str  # マスク済み。秘密値・コード片を含めない
    evidence_digest: str  # 根拠のダイジェスト（原文は保存しない）

    def fingerprint(self, project_id: str, rule_namespace: str) -> str:
        return fingerprint(project_id, rule_namespace, self.rule_id, self.relative_path, self.line)


@dataclass(frozen=True)
class ScannerResult:
    scanner: str
    kind: ScannerKind
    version: str
    rule_namespace: str
    status: ScannerRunStatus
    observations: tuple[Observation, ...] = ()
    coverage: str = ""  # 何を検査できたか（未検査範囲の明示に使う）
    duration_ms: int | None = None
    rules_digest: str | None = None
    db_updated_at: str | None = None  # 脆弱性 DB の鮮度（FR05/T05）
    error_code: str | None = None
    notes: tuple[str, ...] = field(default_factory=tuple)
    # AL-085: 検査すべきなのに検査器が検査しなかった（黙って飛ばした）ファイルの、理由ごとの件数。
    # 理由は固定の語（例 excluded_by_default_ignore / too_large / other）。パスは持たない。
    # 空でなければ、その結果は完全な検査ではない（呼び出し側は completed・verified にしない）。
    coverage_gaps: tuple[tuple[str, int], ...] = ()

    def is_usable(self) -> bool:
        return self.status in (ScannerRunStatus.SUCCESS, ScannerRunStatus.PARTIAL)
