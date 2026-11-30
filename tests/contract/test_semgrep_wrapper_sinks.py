"""ADR-018: SemgrepScanner のラッパー推定の組み込み（Docker 非依存の契約テスト）。

- 推定は同じ固定イメージ・同じ隔離テンプレート（DockerRunner）で、固定 argv で実行する。
- 推定結果に呼び出し箇所があれば、生成規則を読み取り専用でマウントし --config に足す。
- 推定が実行できない・出力が不正・上限で打ち切りなら、固定ルールの結果は返すが PARTIAL にする。
- 生成規則の指摘は固定の rule_id・分類・要約に正規化される。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_adapters import semgrep, wrapper_sinks
from aegis_adapters.base import ScanRequest
from aegis_adapters.semgrep import IMAGE_PIN, SemgrepScanner
from aegis_core.scanning import Category
from aegis_core.states import Confidence, ScannerRunStatus, Severity
from tests.contract.test_semgrep_adapter import FakeRunner, _semgrep_json

pytestmark = pytest.mark.safety


@pytest.fixture
def request_(tmp_path: Path) -> ScanRequest:
    return ScanRequest(snapshot_dir=tmp_path, profile="python-static-v1", project_id="proj-1")


def _analysis(*sites: dict[str, object], truncated: list[str] | None = None) -> str:
    return json.dumps(
        {
            "format": 1,
            "files_parsed": 2,
            "files_skipped": 0,
            "truncated": truncated or [],
            "wrappers": [],
            "call_sites": list(sites),
        }
    )


_SITE = {
    "path": "core/views.py",
    "class": "command",
    "form": "helpers.run_cmd",
    "class_scope": None,
    "arg_index": 0,
    "arg_name": "cmd",
}


class CapturingRunner(FakeRunner):
    """semgrep 実行時にマウントされた生成規則の中身を読み取って記録する。"""

    generated: list[str]

    def run(self, image: str, args: object, *, mounts: object) -> object:  # type: ignore[override]
        for src, dst in mounts:  # type: ignore[attr-defined]
            if dst == "/rules/generated-wrapped-sinks.yml":
                self.generated.append(Path(src).read_text(encoding="utf-8"))
                assert Path(src).stat().st_mode & 0o004  # コンテナの非 root が読める
        return super().run(image, args, mounts=mounts)


def test_analyzer_runs_in_same_pinned_image_with_fixed_argv(request_: ScanRequest) -> None:
    runner = FakeRunner(stdout=_semgrep_json())
    SemgrepScanner(runner).scan(request_)
    analyzer, scan = runner.calls
    assert analyzer["image"] == IMAGE_PIN.image_ref
    assert analyzer["args"] == ["python3", "-I", "-B", "/aegis/wrapper_sinks.py", "/input"]
    mounts = analyzer["mounts"]
    assert isinstance(mounts, list)
    assert (request_.snapshot_dir, "/input") in mounts
    assert (Path(wrapper_sinks.__file__).resolve(), "/aegis/wrapper_sinks.py") in mounts
    assert len(mounts) == 2
    # 呼び出し箇所が無ければ生成規則は使わない（固定テンプレートのまま）
    assert scan["args"] == list(semgrep._SEMGREP_ARGS)


def test_default_is_enabled_and_can_be_disabled(request_: ScanRequest) -> None:
    assert semgrep.WRAPPER_SINKS_DEFAULT is True
    runner = FakeRunner(stdout=_semgrep_json())
    result = SemgrepScanner(runner, wrapper_sinks=False).scan(request_)
    assert [c["args"][0] for c in runner.calls] == ["semgrep"]  # type: ignore[index]
    assert result.status is ScannerRunStatus.SUCCESS
    assert result.rules_digest == semgrep._rules_digest(False)
    enabled = SemgrepScanner(FakeRunner(stdout=_semgrep_json())).scan(request_)
    assert enabled.rules_digest == semgrep._rules_digest(True) != result.rules_digest


def test_generated_rules_are_mounted_and_configured(request_: ScanRequest) -> None:
    runner = CapturingRunner(stdout=_semgrep_json(), analysis_stdout=_analysis(_SITE))
    runner.generated = []
    result = SemgrepScanner(runner).scan(request_)
    assert result.status is ScannerRunStatus.SUCCESS
    (scan,) = runner.semgrep_calls()
    args = scan["args"]
    assert isinstance(args, list)
    assert args[:6] == [
        "semgrep",
        "scan",
        "--config",
        "/rules/semgrep-python-v1.yml",
        "--config",
        "/rules/generated-wrapped-sinks.yml",
    ]
    for flag in ("--metrics=off", "--disable-version-check", "--disable-nosem"):
        assert flag in args
    (text,) = runner.generated
    (rule,) = json.loads(text)["rules"]
    assert rule["id"] == "aegis.python.wrapped-sink.command"
    assert rule["paths"]["include"] == ["/core/views.py"]
    # 一時ファイルは実行後に消える
    mounts = scan["mounts"]
    assert isinstance(mounts, list)
    gen = next(src for src, dst in mounts if dst == "/rules/generated-wrapped-sinks.yml")
    assert not Path(gen).exists()


@pytest.mark.parametrize(
    ("analysis_stdout", "analysis_rc", "note"),
    [
        ("not-json", 0, "wrapper pre-pass output rejected"),
        (_analysis(dict(_SITE, path="x\n- id: evil")), 0, "wrapper pre-pass output rejected"),
        (_analysis(_SITE), 1, "wrapper pre-pass exited with code 1"),
        (_analysis(truncated=["file_limit"]), 0, "wrapper pre-pass stopped at a limit: file_limit"),
    ],
)
def test_prepass_problems_make_result_partial(
    request_: ScanRequest, analysis_stdout: str, analysis_rc: int, note: str
) -> None:
    runner = FakeRunner(
        stdout=_semgrep_json(), analysis_stdout=analysis_stdout, analysis_returncode=analysis_rc
    )
    result = SemgrepScanner(runner).scan(request_)
    assert result.status is ScannerRunStatus.PARTIAL  # 検査不能を合格にしない
    assert note in result.notes
    # 固定ルールの結果は返す（生成規則は使わない）
    assert {o.rule_id for o in result.observations} == {
        "aegis.python.subprocess-shell-true",
        "aegis.python.yaml-unsafe-load",
    }
    (scan,) = runner.semgrep_calls()
    assert scan["args"] == list(semgrep._SEMGREP_ARGS)


def test_analyzer_runner_failure_is_partial(request_: ScanRequest) -> None:
    class FailFirst(FakeRunner):
        def run(self, image: str, args: object, *, mounts: object) -> object:  # type: ignore[override]
            if list(args)[:1] == ["python3"]:  # type: ignore[call-overload]
                raise OSError("docker hiccup")
            return super().run(image, args, mounts=mounts)

    result = SemgrepScanner(FailFirst(stdout=_semgrep_json())).scan(request_)
    assert result.status is ScannerRunStatus.PARTIAL
    assert "wrapper pre-pass could not be executed" in result.notes


def test_wrapped_sink_findings_are_normalized(request_: ScanRequest) -> None:
    entry = {
        "check_id": "rules.aegis.python.wrapped-sink.command",
        "path": "/input/core/views.py",
        "start": {"line": 211},
        "extra": {
            "severity": "ERROR",
            "message": "value passed to helpers.run_cmd ... (from target)",
            "metadata": {"category": "input", "confidence": "LOW"},
            "lines": "cmd = helpers.run_cmd(f'curl {url}')",
        },
    }
    stdout = json.dumps({"results": [entry], "errors": []})
    result = SemgrepScanner(FakeRunner(stdout=stdout, analysis_stdout=_analysis(_SITE))).scan(
        request_
    )
    (obs,) = result.observations
    assert obs.rule_id == "aegis.python.wrapped-sink.command"
    assert obs.relative_path == "core/views.py" and obs.line == 211
    assert obs.category is Category.INPUT
    assert obs.severity is Severity.HIGH
    assert obs.confidence is Confidence.LOW
    assert obs.safe_summary == "value passed to a function that runs it in a shell"


def test_skipped_files_are_noted_without_failing(request_: ScanRequest) -> None:
    data = json.loads(_analysis())
    data["files_skipped"] = 3
    runner = FakeRunner(stdout=_semgrep_json(), analysis_stdout=json.dumps(data))
    result = SemgrepScanner(runner).scan(request_)
    assert "wrapper pre-pass skipped 3 files" in result.notes
    # 推定は補助（近似）。固定ルールの検査は別に行われるため status は変えない（ADR-018）
    assert result.status is ScannerRunStatus.SUCCESS
