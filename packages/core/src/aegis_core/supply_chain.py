"""検査ツールの固定版・ライセンス状態の検証（NFR08 / T22）。

`config/scanners.lock.json` を読み、版・イメージダイジェストが固定され、
ライセンス状態が追跡可能であることを確認する。未確認ライセンスを含む場合は
配布を許可しない。
"""

from __future__ import annotations

import json
import re
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

# fullmatch で照合する（AL-083: `$` は末尾の改行の直前にも一致するため使わない）。
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_SEMVER = re.compile(r"\d+\.\d+\.\d+")
_MUTABLE_TAGS = {"latest", "stable", "main", "master", "edge", "nightly"}


class LicenseStatus(StrEnum):
    LEGAL_REVIEWED = "legal_reviewed"
    CONFIRMED_METADATA_ONLY = "confirmed_metadata_only"
    UNCONFIRMED = "unconfirmed"


class ScannerPin(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1)
    role: str = Field(min_length=1)
    version: str
    image: str
    image_digest: str
    license: str = Field(min_length=1)
    license_source: str = Field(min_length=1)
    license_status: LicenseStatus
    output_format: str
    required_flags: list[str]
    notes: str = ""

    @field_validator("version")
    @classmethod
    def _version_pinned(cls, v: str) -> str:
        if not _SEMVER.fullmatch(v):
            raise ValueError("version must be an exact MAJOR.MINOR.PATCH")
        return v

    @field_validator("image_digest")
    @classmethod
    def _digest_pinned(cls, v: str) -> str:
        if not _DIGEST.fullmatch(v):
            raise ValueError("image_digest must be sha256:<64 hex>")
        return v

    @field_validator("image")
    @classmethod
    def _tag_not_mutable(cls, v: str) -> str:
        if "@" in v:
            raise ValueError("put the digest in image_digest, not in image")
        _, sep, tag = v.rpartition(":")
        if not sep or "/" in tag or tag in _MUTABLE_TAGS:
            raise ValueError("image must carry an explicit, immutable-looking tag")
        return v

    @property
    def pinned_ref(self) -> str:
        """実行時に使う参照（タグではなくダイジェストで解決）。"""
        repo = self.image.rpartition(":")[0]
        return f"{repo}@{self.image_digest}"


class ScannerLock(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = Field(ge=1, le=1)
    verified_at: str
    verified_platform: str
    scanners: list[ScannerPin] = Field(min_length=1)

    @field_validator("scanners")
    @classmethod
    def _unique_names(cls, v: list[ScannerPin]) -> list[ScannerPin]:
        names = [s.name for s in v]
        if len(names) != len(set(names)):
            raise ValueError("duplicate scanner name")
        return v

    def get(self, name: str) -> ScannerPin:
        for s in self.scanners:
            if s.name == name:
                return s
        raise KeyError(name)

    def distribution_blockers(self) -> list[str]:
        """配布を妨げる項目。法務確認済みでないライセンスは全て列挙する。"""
        return [
            f"{s.name}: license_status={s.license_status.value}"
            for s in self.scanners
            if s.license_status is not LicenseStatus.LEGAL_REVIEWED
        ]

    def distribution_allowed(self) -> bool:
        return not self.distribution_blockers()


def load_scanner_lock(path: Path) -> ScannerLock:
    return ScannerLock.model_validate(json.loads(path.read_text(encoding="utf-8")))
