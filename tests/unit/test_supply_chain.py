"""T22: バージョン固定、ライセンス、依存一覧が追跡可能であること。"""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from aegis_core.supply_chain import LicenseStatus, ScannerLock, load_scanner_lock


@pytest.fixture
def lock(repo_root: Path) -> ScannerLock:
    return load_scanner_lock(repo_root / "config" / "scanners.lock.json")


def _raw(repo_root: Path) -> dict:  # type: ignore[type-arg]
    return json.loads((repo_root / "config" / "scanners.lock.json").read_text(encoding="utf-8"))


def test_lock_file_is_valid_and_covers_all_candidates(lock: ScannerLock) -> None:
    assert {s.name for s in lock.scanners} == {
        "semgrep",
        "trivy",
        "gitleaks",
        "bandit",
        "opengrep",
        "zap",
    }


@pytest.mark.safety  # AL-067: 実行するイメージはダイジェスト固定（TH19）
def test_pinned_ref_uses_digest(lock: ScannerLock) -> None:
    ref = lock.get("semgrep").pinned_ref
    assert ref.startswith("semgrep/semgrep@sha256:")


@pytest.mark.safety
def test_unconfirmed_license_blocks_distribution(lock: ScannerLock) -> None:
    # 法務確認前の現状では配布不可でなければならない
    assert not lock.distribution_allowed()
    assert any("zap" in b for b in lock.distribution_blockers())


def test_all_legal_reviewed_allows_distribution(repo_root: Path) -> None:
    raw = _raw(repo_root)
    for s in raw["scanners"]:
        s["license_status"] = LicenseStatus.LEGAL_REVIEWED.value
    assert ScannerLock.model_validate(raw).distribution_allowed()


@pytest.mark.safety  # AL-067: 固定されていない・追跡できない検査器の記載を拒否する
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", "1.x"),
        ("version", "latest"),
        ("image_digest", "sha256:abc"),
        ("image_digest", ""),
        ("image", "semgrep/semgrep:latest"),
        ("image", "semgrep/semgrep"),
        ("image", "semgrep/semgrep@sha256:" + "0" * 64),
        ("license_status", "unknown"),
        ("license", ""),
    ],
)
def test_unpinned_or_untracked_entries_are_rejected(
    repo_root: Path, field: str, value: str
) -> None:
    raw = _raw(repo_root)
    raw["scanners"][0][field] = value
    with pytest.raises(ValidationError):
        ScannerLock.model_validate(raw)


def test_duplicate_scanner_rejected(repo_root: Path) -> None:
    raw = _raw(repo_root)
    raw["scanners"].append(raw["scanners"][0])
    with pytest.raises(ValidationError):
        ScannerLock.model_validate(raw)


@pytest.mark.safety  # AL-067: 秘密情報の値の一部を出力させない（ADR-007）
def test_gitleaks_partial_redaction_not_configured(lock: ScannerLock) -> None:
    # ADR-007: --redact=N は値の先頭を出力するため禁止
    flags = lock.get("gitleaks").required_flags
    assert "--redact" in flags
    assert not any(f.startswith("--redact=") for f in flags)


@pytest.mark.safety  # AL-067: 検査器の外部送信（メトリクス）を止める
def test_semgrep_metrics_disabled(lock: ScannerLock) -> None:
    assert "--metrics=off" in lock.get("semgrep").required_flags


def test_python_dependencies_are_locked(repo_root: Path) -> None:
    lock_text = (repo_root / "uv.lock").read_text(encoding="utf-8")
    for pkg in ("fastapi", "pydantic"):
        assert f'name = "{pkg}"' in lock_text
