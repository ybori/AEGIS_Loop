"""AL-012 / T04: Semgrep アダプターの契約テスト（Docker 非依存）。

FakeRunner が記録済み semgrep JSON を返す。マッピング・/input 除去・extra.lines 不保存・
分類・秘密混入の多重防御・決定性と、固定版が lock と一致することを検証する。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from aegis_adapters.base import ScannerAdapter, ScanRequest, UnsafeObservation
from aegis_adapters.semgrep import IMAGE_PIN, DockerRunner, SemgrepScanner
from aegis_core.scanning import Category
from aegis_core.states import Confidence, ScannerRunStatus, Severity

pytestmark = pytest.mark.safety

# fixtures/synthetic-app の既知コード行（/input マウント配下）に対応する合成出力。
_SECRET_IN_LINES = "token = 'ghp_" + "A1b2C3d4E5f6G7h8I9j0KlMnOpQr" + "'"


def _semgrep_json(
    *extra_results: dict[str, object], errors: list[dict[str, object]] | None = None
) -> str:
    results: list[dict[str, object]] = [
        {
            "check_id": "aegis.python.subprocess-shell-true",
            "path": "/input/app/tasks.py",
            "start": {"line": 8},
            "end": {"line": 8},
            "extra": {
                "severity": "ERROR",
                "message": "subprocess called with shell=True can enable command injection.",
                "metadata": {"category": "input", "confidence": "MEDIUM"},
                "lines": _SECRET_IN_LINES,  # ソース行（秘密含みうる）: 保存されてはならない
            },
        },
        {
            "check_id": "aegis.python.yaml-unsafe-load",
            "path": "/input/app/config.py",
            "start": {"line": 6},
            "end": {"line": 6},
            "extra": {
                "severity": "WARNING",
                "message": "yaml.load without SafeLoader can construct arbitrary objects.",
                "metadata": {"category": "input", "confidence": "LOW"},
                "lines": "return yaml.load(f.read())",
            },
        },
        *extra_results,
    ]
    return json.dumps(
        {"version": "1.187.0", "results": results, "errors": errors or [], "paths": {}}
    )


# ラッパー推定（ADR-018、既定で有効）が呼び出し箇所を見つけなかったときの出力。
EMPTY_ANALYSIS = json.dumps(
    {
        "format": 1,
        "files_parsed": 0,
        "files_skipped": 0,
        "truncated": [],
        "wrappers": [],
        "call_sites": [],
    }
)


@dataclass
class FakeRunner:
    """記録済み CompletedProcess を返し、渡された引数・マウントを記録する。

    ラッパー推定の呼び出し（argv が python3 で始まる）には analysis_stdout を返す。
    """

    stdout: str
    returncode: int = 1  # semgrep: 検出ありは rc=1
    calls: list[dict[str, object]] = field(default_factory=list)
    analysis_stdout: str = EMPTY_ANALYSIS
    analysis_returncode: int = 0

    def run(
        self,
        image: str,
        args: object,
        *,
        mounts: object,
    ) -> CompletedProcess[str]:
        self.calls.append({"image": image, "args": list(args), "mounts": list(mounts)})  # type: ignore[arg-type]
        if list(args)[:1] == ["python3"]:  # type: ignore[call-overload]
            return CompletedProcess(
                args=[], returncode=self.analysis_returncode, stdout=self.analysis_stdout, stderr=""
            )
        return CompletedProcess(args=[], returncode=self.returncode, stdout=self.stdout, stderr="")

    def semgrep_calls(self) -> list[dict[str, object]]:
        return [c for c in self.calls if c["args"][:1] == ["semgrep"]]  # type: ignore[index]


@pytest.fixture
def request_(tmp_path: Path) -> ScanRequest:
    return ScanRequest(snapshot_dir=tmp_path, profile="python-static-v1", project_id="proj-1")


def test_semgrep_satisfies_protocol() -> None:
    assert isinstance(SemgrepScanner(FakeRunner(stdout="{}")), ScannerAdapter)


def test_identity_surface() -> None:
    scanner = SemgrepScanner(FakeRunner(stdout="{}"))
    assert scanner.name == "semgrep"
    assert scanner.capabilities() == frozenset({"static"})
    assert scanner.version() == "1.187.0"


def test_maps_results_to_observations(request_: ScanRequest) -> None:
    scanner = SemgrepScanner(FakeRunner(stdout=_semgrep_json()))
    result = scanner.scan(request_)

    assert result.status is ScannerRunStatus.SUCCESS and result.is_usable()
    assert result.scanner == "semgrep"
    assert result.version == "1.187.0"
    assert result.rule_namespace == "aegis"
    assert result.kind.value == "static"

    got = {o.rule_id: o for o in result.observations}
    sub = got["aegis.python.subprocess-shell-true"]
    assert sub.relative_path == "app/tasks.py"  # /input/ が除去され正規化されている
    assert sub.line == 8
    assert sub.severity is Severity.HIGH
    assert sub.confidence is Confidence.MEDIUM
    assert sub.category is Category.INPUT
    assert sub.safe_summary == "subprocess called with shell=True"

    yml = got["aegis.python.yaml-unsafe-load"]
    assert yml.relative_path == "app/config.py"
    assert yml.severity is Severity.MEDIUM
    assert yml.category is Category.INPUT
    assert len(sub.evidence_digest) == 64 and len(yml.evidence_digest) == 64


def test_extra_lines_never_stored(request_: ScanRequest) -> None:
    scanner = SemgrepScanner(FakeRunner(stdout=_semgrep_json()))
    result = scanner.scan(request_)
    for obs in result.observations:
        assert _SECRET_IN_LINES not in obs.safe_summary
        assert _SECRET_IN_LINES not in obs.evidence_digest
        assert "yaml.load(f.read())" not in obs.safe_summary
        # safe_summary は固定の一文（ソース行由来の文字列を含まない）
        assert obs.safe_summary in {
            "subprocess called with shell=True",
            "yaml.load used without SafeLoader",
        }


def test_fixed_docker_template_and_mount(request_: ScanRequest) -> None:
    runner = FakeRunner(stdout=_semgrep_json())
    SemgrepScanner(runner).scan(request_)
    (call,) = runner.semgrep_calls()
    assert call["image"] == IMAGE_PIN.image_ref  # ダイジェスト参照で実行
    args = call["args"]
    assert isinstance(args, list)
    for flag in ("--metrics=off", "--disable-version-check", "--config"):
        assert flag in args
    # 対象スナップショットは argv のシェル文字列ではなく、読み取り専用マウント元として渡す
    mounts = call["mounts"]
    assert isinstance(mounts, list)
    assert (request_.snapshot_dir, "/input") in mounts
    # 対象パスが引数文字列へ展開されていない
    assert str(request_.snapshot_dir) not in " ".join(str(a) for a in args)


def test_planted_secret_in_message_is_caught(request_: ScanRequest) -> None:
    # 未登録ルールでメッセージに秘密を仕込む → 固定要約が無く message 由来となり、
    # validate_result（多重防御）が UnsafeObservation を送出する。
    leaky = {
        "check_id": "aegis.python.unknown-demo",
        "path": "/input/app/tasks.py",
        "start": {"line": 3},
        "extra": {
            "severity": "INFO",
            "message": "leaked " + "ghp_" + "A1b2C3d4E5f6G7h8I9j0KlMnOpQr",
            "metadata": {},
        },
    }
    scanner = SemgrepScanner(FakeRunner(stdout=_semgrep_json(leaky)))
    with pytest.raises(UnsafeObservation):
        scanner.scan(request_)


def test_config_path_prefix_is_normalized(request_: ScanRequest) -> None:
    # semgrep は config ディレクトリ名を check_id に前置する（例 rules.aegis.…）。
    # アダプターは aegis 名前空間へ畳み、マウント先に依存しない rule_id にする。
    prefixed = {
        "check_id": "rules.aegis.python.subprocess-shell-true",
        "path": "/input/app/tasks.py",
        "start": {"line": 8},
        "extra": {"severity": "ERROR", "message": "m", "metadata": {"confidence": "MEDIUM"}},
    }
    result = SemgrepScanner(
        FakeRunner(stdout=json.dumps({"results": [prefixed], "errors": []}))
    ).scan(request_)
    (obs,) = result.observations
    assert obs.rule_id == "aegis.python.subprocess-shell-true"
    assert obs.category is Category.INPUT
    assert obs.safe_summary == "subprocess called with shell=True"


def test_partial_when_errors_present(request_: ScanRequest) -> None:
    stdout = _semgrep_json(errors=[{"message": "a rule timed out"}])
    result = SemgrepScanner(FakeRunner(stdout=stdout, returncode=1)).scan(request_)
    assert result.status is ScannerRunStatus.PARTIAL and result.is_usable()


def test_error_when_output_unparseable(request_: ScanRequest) -> None:
    result = SemgrepScanner(FakeRunner(stdout="not-json", returncode=2)).scan(request_)
    assert result.status is ScannerRunStatus.ERROR and not result.is_usable()
    assert result.error_code == "unparseable_output"


def test_runner_failure_is_error(request_: ScanRequest) -> None:
    @dataclass
    class BoomRunner:
        def run(self, image: str, args: object, *, mounts: object) -> CompletedProcess[str]:
            raise OSError("docker not available")

    result = SemgrepScanner(BoomRunner()).scan(request_)
    assert result.status is ScannerRunStatus.ERROR
    assert result.error_code == "runner_failed"


def test_deterministic(request_: ScanRequest) -> None:
    a = SemgrepScanner(FakeRunner(stdout=_semgrep_json())).scan(request_)
    b = SemgrepScanner(FakeRunner(stdout=_semgrep_json())).scan(request_)
    assert a.observations == b.observations
    assert [o.rule_id for o in a.observations] == [
        "aegis.python.yaml-unsafe-load",
        "aegis.python.subprocess-shell-true",
    ]  # (relative_path, line) 昇順で安定


def test_default_runner_is_hardened_docker() -> None:
    scanner = SemgrepScanner()
    assert isinstance(scanner._runner, DockerRunner)


def test_pin_matches_lockfile(repo_root: Path) -> None:
    lock = json.loads((repo_root / "config" / "scanners.lock.json").read_text())
    semgrep = next(s for s in lock["scanners"] if s["name"] == "semgrep")
    assert IMAGE_PIN.version == semgrep["version"]
    assert IMAGE_PIN.image_digest == semgrep["image_digest"]
    assert IMAGE_PIN.image_ref.endswith(semgrep["image_digest"])
    for flag in IMAGE_PIN.required_flags:
        assert flag in semgrep["required_flags"]
