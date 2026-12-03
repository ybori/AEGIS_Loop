"""AL-014 / T06: Gitleaks アダプターの契約テスト（Docker 非依存）。

最重要: Gitleaks JSON の Secret/Match に実体の秘密値が入っていても、アダプター出力
（ScannerResult / Observation）には秘密値が 1 文字も現れないことを保証する。
秘密値はスキャン可能なリテラルを避けるため、実行時に断片から合成する（ADR-009）。
"""

from __future__ import annotations

import dataclasses
import json
import secrets
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.base import ScannerAdapter, ScanRequest
from aegis_adapters.gitleaks import (
    GITLEAKS_VERSION,
    GitleaksScanner,
    _assert_full_redact,
)
from aegis_core.scanning import Category, ScannerKind
from aegis_core.states import Confidence, ScannerRunStatus, Severity
from tests.gitleaks_support import all_bytes, stats_stderr

pytestmark = pytest.mark.safety


class FakeRunner:
    """記録した gitleaks JSON を返し、渡された docker 引数を記録する差し替えランナ。

    標準エラーには、マウントしたファイルを全て読んだという Gitleaks の記録を返す（AL-121）。
    """

    def __init__(self, stdout: str, returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []
        self.mounts: list[str | None] = []

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(args))
        self.mounts.append(input_mount)
        return subprocess.CompletedProcess(
            args=["docker"],
            returncode=self.returncode,
            stdout=self.stdout,
            stderr=stats_stderr(all_bytes(input_mount)),
        )


def _make_synthetic_secret() -> str:
    """実行時に合成する GitHub PAT 形式のダミー秘密値（リテラルをコミットしない）。"""

    body = secrets.token_hex(18)  # 36 hex 文字 → 十分な長さ・高エントロピー
    return "gh" + "p_" + body


def _leak_json(
    secret: str, *, file: str = "/input/app/settings.py", rule_id: str = "github-pat"
) -> str:
    leak = {
        "RuleID": rule_id,
        "Description": "GitHub Personal Access Token",
        "StartLine": 3,
        "EndLine": 3,
        "StartColumn": 9,
        "EndColumn": 50,
        "Match": secret,  # 実際には秘密値（アダプターは読まない）
        "Secret": secret,  # 同上。多重防御で破棄される
        "File": file,
        "Fingerprint": "app/settings.py:github-pat:3",
        "Entropy": 4.8,
    }
    return json.dumps([leak])


def _request(tmp_path: Path) -> ScanRequest:
    return ScanRequest(snapshot_dir=tmp_path, profile="secrets-v1", project_id="proj-1")


def _serialize(result: object) -> str:
    """結果全体を文字列化して秘密値の混入検査に使う。"""

    if dataclasses.is_dataclass(result) and not isinstance(result, type):
        return json.dumps(dataclasses.asdict(result), default=str)
    return repr(result)


def test_protocol_conformance() -> None:
    assert isinstance(GitleaksScanner(runner=FakeRunner("[]")), ScannerAdapter)
    scanner = GitleaksScanner(runner=FakeRunner("[]"))
    assert scanner.name == "gitleaks"
    assert scanner.capabilities() == frozenset({"secrets"})
    assert scanner.version() == GITLEAKS_VERSION == "8.30.1"


def test_mapping_fields(tmp_path: Path) -> None:
    runner = FakeRunner(_leak_json(_make_synthetic_secret()))
    result = GitleaksScanner(runner=runner).scan(_request(tmp_path))

    assert result.status is ScannerRunStatus.SUCCESS and result.is_usable()
    assert result.kind is ScannerKind.SECRETS
    assert result.rule_namespace == "gitleaks"
    assert len(result.observations) == 1
    obs = result.observations[0]
    assert obs.rule_id == "github-pat"
    assert obs.relative_path == "app/settings.py"  # /input/ が剥がれている
    assert obs.line == 3
    assert obs.severity is Severity.HIGH
    assert obs.category is Category.SECRETS
    assert obs.confidence is Confidence.HIGH  # Entropy 4.8
    # 要約は固定文（ルール名は rule_id にだけ残す。長いルール名が再マスクに掛かるため）
    assert obs.safe_summary == "possible secret committed in source"
    assert len(obs.evidence_digest) == 64


def test_path_prefix_stripped(tmp_path: Path) -> None:
    runner = FakeRunner(_leak_json(_make_synthetic_secret(), file="/input/sub/dir/x.env"))
    result = GitleaksScanner(runner=runner).scan(_request(tmp_path))
    assert result.observations[0].relative_path == "sub/dir/x.env"


def test_secret_value_never_in_output(tmp_path: Path) -> None:
    """核心テスト: Secret/Match の実体値も、その 12 文字部分文字列も出力に現れない。"""

    secret = _make_synthetic_secret()
    assert len(secret) >= 24
    runner = FakeRunner(_leak_json(secret))
    result = GitleaksScanner(runner=runner).scan(_request(tmp_path))

    blob = _serialize(result)
    # 完全一致が無いこと
    assert secret not in blob
    # 任意の 12 文字窓も現れないこと（先頭プレフィックス漏れ等も排除）
    body = secret[len("ghp_") :]
    windows = [secret[i : i + 12] for i in range(len(secret) - 11)]
    windows += [body[i : i + 12] for i in range(len(body) - 11)]
    for w in windows:
        assert w not in blob, f"12-char substring of secret leaked: {w!r}"
    # 各 Observation フィールドにも現れないこと
    for obs in result.observations:
        for value in (obs.safe_summary, obs.relative_path, obs.rule_id, obs.evidence_digest):
            assert secret not in value
            assert body[:12] not in value


def test_determinism(tmp_path: Path) -> None:
    payload = _leak_json(_make_synthetic_secret())
    a = GitleaksScanner(runner=FakeRunner(payload)).scan(_request(tmp_path))
    b = GitleaksScanner(runner=FakeRunner(payload)).scan(_request(tmp_path))
    assert a == b


def test_adapter_uses_full_redact_only(tmp_path: Path) -> None:
    runner = FakeRunner("[]")
    GitleaksScanner(runner=runner).scan(_request(tmp_path))
    assert len(runner.calls) == 1
    args = runner.calls[0]
    assert "--redact" in args
    assert "--no-banner" in args
    assert "--exit-code" in args and "0" in args
    # 部分マスク（--redact=N）形式を絶対に渡さない
    assert not any(a.startswith("--redact=") for a in args)
    # スナップショットが読み取り専用でマウントされる
    assert runner.mounts[0] == str(tmp_path)


def test_assert_full_redact_rejects_partial() -> None:
    _assert_full_redact(("--redact", "--no-banner"))  # 問題なし
    with pytest.raises(ValueError, match="partial"):
        _assert_full_redact(("--redact=30",))


def test_empty_findings_is_success(tmp_path: Path) -> None:
    for payload in ("[]", "[]\n"):
        result = GitleaksScanner(runner=FakeRunner(payload)).scan(_request(tmp_path))
        assert result.status is ScannerRunStatus.SUCCESS
        assert result.observations == ()


def test_empty_blank_or_null_output_is_error(tmp_path: Path) -> None:
    """AL-121（G6-F2）: 空・空白・null は「指摘なし」ではない（検査した証拠が無い）。"""

    for payload in ("", "   ", "   \n", "null"):
        result = GitleaksScanner(runner=FakeRunner(payload)).scan(_request(tmp_path))
        assert result.status is ScannerRunStatus.ERROR, payload
        assert result.error_code == "parse_error"
        assert not result.is_usable()


def test_nonzero_exit_is_error(tmp_path: Path) -> None:
    result = GitleaksScanner(runner=FakeRunner("", returncode=2)).scan(_request(tmp_path))
    assert result.status is ScannerRunStatus.ERROR
    assert not result.is_usable()
    assert result.error_code is not None and "nonzero_exit" in result.error_code


def test_bad_json_is_error(tmp_path: Path) -> None:
    result = GitleaksScanner(runner=FakeRunner("{not json")).scan(_request(tmp_path))
    assert result.status is ScannerRunStatus.ERROR
    assert result.error_code == "parse_error"


@pytest.mark.parametrize(
    "rule_id",
    [
        "huggingface-access-token",
        "huggingface-organization-api-token",
        "kubernetes-secret-yaml",
        "sendgrid-api-token",
        "generic-api-key",
    ],
)
def test_long_rule_ids_do_not_discard_results(tmp_path: Path, rule_id: str) -> None:
    """実世界検証で判明: 長いルール名が高エントロピー扱いで再マスクされ、
    結果全体が例外で失われた。"""
    runner = FakeRunner(_leak_json(_make_synthetic_secret(), rule_id=rule_id))
    result = GitleaksScanner(runner=runner).scan(_request(tmp_path))
    assert result.status is ScannerRunStatus.SUCCESS
    assert [o.rule_id for o in result.observations] == [rule_id]
