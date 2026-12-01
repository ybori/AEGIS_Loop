"""ADR-019: Opengrep アダプターの契約テスト（Docker 非依存）。

FakeRunner が記録済みの opengrep 2.1.0 JSON（fixtures/interfile-cases を実イメージ・固定引数で
検査した出力）を返す。報告位置（入口側の呼び出し）・/input 除去・コード片の不保存・固定ルール以外の
破棄・信頼しない出力の検証・検査不能の扱い（error / partial）・対象側の抑制を無効化する固定引数・
Semgrep との重複除去と、固定版が lock と一致することを検証する。
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from subprocess import CompletedProcess
from typing import Any

import pytest

from aegis_adapters import opengrep
from aegis_adapters.base import ScannerAdapter, ScanRequest
from aegis_adapters.opengrep import (
    IMAGE_PIN,
    OpengrepDockerRunner,
    OpengrepScanner,
    dedupe_results,
    drop_semgrep_duplicates,
)
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult
from aegis_core.states import Confidence, ScannerRunStatus, Severity

pytestmark = pytest.mark.safety

_SECRET = "ghp_" + "A1b2C3d4E5f6G7h8I9j0KlMnOpQr"

# 記録済み出力の期待値（fixtures/interfile-cases）。
# 行は入口側の呼び出し、関数内で完結する流れはシンク。
EXPECTED = {
    ("aegis.interfile.command", "app/async_views.py", 12),
    ("aegis.interfile.path", "app/async_views.py", 17),
    ("aegis.interfile.ssrf", "app/async_views.py", 22),
    ("aegis.interfile.sql", "app/django_views.py", 12),
    ("aegis.interfile.template", "app/django_views.py", 29),
    ("aegis.interfile.deserialization", "app/django_views.py", 34),
    ("aegis.interfile.yaml-load", "app/django_views.py", 37),
    ("aegis.interfile.redirect", "app/django_views.py", 44),
    ("aegis.interfile.command", "app/flask_views.py", 13),
    ("aegis.interfile.code-eval", "app/flask_views.py", 18),
    ("aegis.interfile.path", "app/flask_views.py", 23),
    ("aegis.interfile.ssrf", "app/flask_views.py", 33),
    ("aegis.interfile.redirect", "app/flask_views.py", 38),
    ("aegis.interfile.command", "app/graphql_schema.py", 16),
    ("aegis.interfile.command", "app/graphql_schema.py", 22),
    ("aegis.interfile.ssrf", "app/graphql_schema.py", 33),
    ("aegis.interfile.code-eval", "app/graphql_schema.py", 40),
    ("aegis.interfile.command", "app/graphql_schema.py", 45),
}


def _recorded(repo_root: Path) -> dict[str, Any]:
    path = repo_root / "fixtures" / "expected" / "opengrep-2.1.0-interfile-cases.json"
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


@dataclass
class FakeRunner:
    stdout: str
    returncode: int = 0
    calls: list[dict[str, object]] = field(default_factory=list)

    def run(self, image: str, args: object, *, mounts: object) -> CompletedProcess[str]:
        self.calls.append({"image": image, "args": list(args), "mounts": list(mounts)})  # type: ignore[call-overload]
        return CompletedProcess(args=[], returncode=self.returncode, stdout=self.stdout, stderr="")


@pytest.fixture
def fixture_request(repo_root: Path) -> ScanRequest:
    return ScanRequest(
        snapshot_dir=repo_root / "fixtures" / "interfile-cases",
        profile="python-static-v1",
        project_id="proj-1",
    )


@pytest.fixture
def empty_request(tmp_path: Path) -> ScanRequest:
    return ScanRequest(snapshot_dir=tmp_path, profile="python-static-v1", project_id="proj-1")


def _scan(data: object, request: ScanRequest, rc: int = 0) -> ScannerResult:
    stdout = data if isinstance(data, str) else json.dumps(data)
    return OpengrepScanner(FakeRunner(stdout=stdout, returncode=rc)).scan(request)


def _keys(result: ScannerResult) -> set[tuple[str, str, int | None]]:
    return {(o.rule_id, o.relative_path, o.line) for o in result.observations}


def _empty_output() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "results": [],
        "errors": [],
        "paths": {"scanned": []},
        "skipped_rules": [],
        "interfile_languages_used": [],
    }


def test_satisfies_protocol_and_identity() -> None:
    scanner = OpengrepScanner(FakeRunner(stdout="{}"))
    assert isinstance(scanner, ScannerAdapter)
    assert scanner.name == "opengrep"
    assert scanner.capabilities() == frozenset({"static"})
    assert scanner.version() == "2.1.0"


def test_recorded_output_maps_to_caller_locations(
    repo_root: Path, fixture_request: ScanRequest
) -> None:
    result = _scan(_recorded(repo_root), fixture_request)
    assert result.status is ScannerRunStatus.SUCCESS, result.notes
    assert result.rule_namespace == "aegis-interfile" and result.kind is ScannerKind.STATIC
    assert _keys(result) == EXPECTED
    # シンク（helpers.py）の行は指摘しない（Semgrep 固定ルールの担当）
    assert not [o for o in result.observations if o.relative_path == "app/helpers.py"]
    by_key = {(o.rule_id, o.relative_path, o.line): o for o in result.observations}
    cmd = by_key[("aegis.interfile.command", "app/flask_views.py", 13)]
    assert cmd.severity is Severity.HIGH and cmd.confidence is Confidence.MEDIUM
    assert cmd.category is Category.INPUT
    assert cmd.safe_summary == "user input reaches a shell command across functions"
    assert len(cmd.evidence_digest) == 64
    assert by_key[("aegis.interfile.path", "app/flask_views.py", 23)].severity is Severity.MEDIUM


def test_sanitized_and_non_web_flows_are_not_reported(
    repo_root: Path, fixture_request: ScanRequest
) -> None:
    got = _keys(_scan(_recorded(repo_root), fixture_request))
    paths_lines = {(p, ln) for _, p, ln in got}
    for negative in (
        ("app/flask_views.py", 28),  # os.path.basename
        ("app/flask_views.py", 43),  # shlex.quote
        ("app/flask_views.py", 48),  # 定数
        ("app/flask_views.py", 53),  # int()
        ("app/flask_views.py", 59),  # int() を通した値
        ("app/flask_views.py", 64),  # url_for で組み立てた自サイト内の行き先
        ("app/django_views.py", 17),  # パラメーター付きの SQL
        ("app/django_views.py", 24),  # url_has_allowed_host_and_scheme の分岐内
        ("app/django_views.py", 40),  # yaml.safe_load
        ("app/graphql_schema.py", 19),  # 定数
        ("app/graphql_schema.py", 25),  # shlex.quote
        ("app/graphql_schema.py", 50),  # int()
        ("app/async_views.py", 27),  # 定数
    ):
        assert negative not in paths_lines, negative
    assert not [k for k in got if k[1] in ("app/tasks.py", "app/pipeline.py")]


def test_two_hop_flow_reports_the_entry(repo_root: Path, fixture_request: ScanRequest) -> None:
    # resolve_diagnostics → pipeline.diagnose → normalize_and_run → helpers.run_shell
    got = _keys(_scan(_recorded(repo_root), fixture_request))
    assert ("aegis.interfile.command", "app/graphql_schema.py", 22) in got


def test_code_fragments_never_stored(repo_root: Path, fixture_request: ScanRequest) -> None:
    data = _recorded(repo_root)
    for r in data["results"]:
        r["extra"]["lines"] = f"token = '{_SECRET}'"
        r["extra"]["message"] = f"leak {_SECRET}"
        r["extra"]["metavars"] = {"$X": {"abstract_content": _SECRET}}
        for step in r["extra"].get("dataflow_trace") or []:
            step["content"] = _SECRET
            for child in step.get("children", []):
                child["content"] = _SECRET
    result = _scan(data, fixture_request)
    assert result.observations
    blob = json.dumps([o.__dict__ for o in result.observations], default=str)
    assert _SECRET not in blob and "token" not in blob
    allowed = set(opengrep.opengrep_rules.SUMMARIES.values())
    assert all(o.safe_summary in allowed for o in result.observations)


def test_unknown_rules_are_dropped_and_make_result_partial(
    repo_root: Path, fixture_request: ScanRequest
) -> None:
    data = _recorded(repo_root)
    extra = copy.deepcopy(data["results"][0])
    extra["check_id"] = "rules.target.supplied-rule"
    data["results"].append(extra)
    shadow = copy.deepcopy(data["results"][0])
    shadow["check_id"] = "rules.aegis.interfile.not-a-fixed-rule"
    data["results"].append(shadow)
    result = _scan(data, fixture_request)
    assert result.status is ScannerRunStatus.PARTIAL
    assert _keys(result) == EXPECTED
    assert any("unknown rules" in n for n in result.notes)


def test_nosem_marked_results_are_kept(repo_root: Path, fixture_request: ScanRequest) -> None:
    data = _recorded(repo_root)
    for r in data["results"]:
        r["extra"]["is_ignored"] = True
    assert _keys(_scan(data, fixture_request)) == EXPECTED


@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/passwd",
        "/input/../etc/passwd",
        "/input/app/../../x.py",
        "relative.py",
        "",
    ],
)
def test_path_escape_in_result_is_rejected(
    repo_root: Path, fixture_request: ScanRequest, bad_path: str
) -> None:
    data = _recorded(repo_root)
    data["results"][0]["path"] = bad_path
    result = _scan(data, fixture_request)
    assert result.status is ScannerRunStatus.ERROR
    assert result.error_code == "unparseable_output" and not result.observations


def test_path_escape_in_trace_is_rejected(repo_root: Path, fixture_request: ScanRequest) -> None:
    data = _recorded(repo_root)
    step = next(
        s
        for r in data["results"]
        for s in r["extra"]["dataflow_trace"]
        if s["kind"] == "sink_in_call"
    )
    step["location"]["path"] = "/input/../../root/.ssh/id_rsa"
    result = _scan(data, fixture_request)
    assert result.status is ScannerRunStatus.ERROR and not result.observations


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r["extra"].__setitem__("dataflow_trace", "not a list"),
        lambda r: r["extra"].__setitem__("dataflow_trace", ["x"]),
        lambda r: r["extra"].__setitem__("dataflow_trace", [{"kind": "x"}] * 65),
        lambda r: r["extra"]["dataflow_trace"][0].__setitem__("location", None),
        lambda r: r["start"].__setitem__("line", 0),
        lambda r: r["start"].__setitem__("line", "12"),
        lambda r: r["start"].__setitem__("line", True),
        lambda r: r.__setitem__("check_id", 7),
    ],
)
def test_malformed_results_are_errors(
    repo_root: Path, fixture_request: ScanRequest, mutate: Any
) -> None:
    data = _recorded(repo_root)
    mutate(data["results"][0])
    result = _scan(data, fixture_request)
    assert result.status is ScannerRunStatus.ERROR and not result.observations


def test_result_without_trace_falls_back_to_sink(empty_request: ScanRequest) -> None:
    data = _empty_output()
    data["results"] = [
        {
            "check_id": "rules.aegis.interfile.code-eval",
            "path": "/input/a.py",
            "start": {"line": 3},
            "extra": {"severity": "ERROR"},
        }
    ]
    data["paths"]["scanned"] = ["/input/a.py"]
    result = _scan(data, empty_request)
    assert _keys(result) == {("aegis.interfile.code-eval", "a.py", 3)}


def test_flows_at_the_same_call_collapse_to_one(empty_request: ScanRequest) -> None:
    def flow(src_line: int) -> dict[str, Any]:
        return {
            "check_id": "rules.aegis.interfile.command",
            "path": "/input/helpers.py",
            "start": {"line": 5},
            "extra": {
                "severity": "ERROR",
                "dataflow_trace": [
                    {
                        "kind": "source",
                        "location": {"path": "/input/v.py", "start": {"line": src_line}},
                    },
                    {
                        "kind": "sink_in_call",
                        "location": {"path": "/input/v.py", "start": {"line": 9}},
                    },
                ],
            },
        }

    data = _empty_output()
    data["results"] = [flow(7), flow(8), flow(7)]
    one = _scan(data, empty_request)
    assert _keys(one) == {("aegis.interfile.command", "v.py", 9)}
    assert any("3 flows reported at 1 locations" in n for n in one.notes)
    data["results"] = [flow(7)]
    other = _scan(data, empty_request)
    # 入口が違えば根拠のダイジェストも違う（同じ箇所の別の流れを区別できる）
    assert one.observations[0].evidence_digest != other.observations[0].evidence_digest


@pytest.mark.parametrize(
    ("rc", "stdout", "code"),
    [
        (125, "", "nonzero_exit"),  # イメージ欠落（--pull never）
        (2, "{}", "nonzero_exit"),
        (7, "", "nonzero_exit"),  # 設定を読めない
        (0, "not json", "unparseable_output"),
        (0, "[]", "unparseable_output"),
        (0, '{"results": {}}', "unparseable_output"),
        (0, '{"results": [], "errors": [], "version": "2.1.0", "paths": []}', "unparseable_output"),
    ],
)
def test_failures_are_errors_not_success(
    empty_request: ScanRequest, rc: int, stdout: str, code: str
) -> None:
    result = _scan(stdout, empty_request, rc=rc)
    assert result.status is ScannerRunStatus.ERROR and result.error_code == code
    assert not result.is_usable()


def test_version_mismatch_is_error(repo_root: Path, fixture_request: ScanRequest) -> None:
    data = _recorded(repo_root)
    data["version"] = "2.2.0"
    result = _scan(data, fixture_request)
    assert result.status is ScannerRunStatus.ERROR and result.error_code == "version_mismatch"


def test_too_many_results_is_error(empty_request: ScanRequest) -> None:
    data = _empty_output()
    data["results"] = [{}] * (opengrep.MAX_RESULTS + 1)
    assert _scan(data, empty_request).status is ScannerRunStatus.ERROR


def test_runner_failure_is_error(empty_request: ScanRequest) -> None:
    class Boom:
        def run(self, image: str, args: object, *, mounts: object) -> CompletedProcess[str]:
            raise OSError("docker not available")

    result = OpengrepScanner(Boom()).scan(empty_request)
    assert result.status is ScannerRunStatus.ERROR and result.error_code == "runner_failed"


def test_scanner_errors_make_result_partial(repo_root: Path, fixture_request: ScanRequest) -> None:
    data = _recorded(repo_root)
    data["errors"] = [{"code": 3, "level": "warn", "type": "Out of memory"}]
    result = _scan(data, fixture_request)
    assert result.status is ScannerRunStatus.PARTIAL and _keys(result) == EXPECTED


def test_skipped_rules_make_result_partial(repo_root: Path, fixture_request: ScanRequest) -> None:
    data = _recorded(repo_root)
    data["skipped_rules"] = [{"rule_id": "aegis.interfile.command"}]
    assert _scan(data, fixture_request).status is ScannerRunStatus.PARTIAL


def test_unscanned_snapshot_files_make_result_partial(
    repo_root: Path, fixture_request: ScanRequest
) -> None:
    # サイズ上限や除外で検査されなかった .py がある（Opengrep は 0 件の成功として返す）
    data = _recorded(repo_root)
    data["paths"]["scanned"] = [
        p for p in data["paths"]["scanned"] if not p.endswith("graphql_schema.py")
    ]
    result = _scan(data, fixture_request)
    assert result.status is ScannerRunStatus.PARTIAL
    assert any("1 Python files were not reported as scanned" in n for n in result.notes)


def test_missing_interfile_analysis_makes_result_partial(
    repo_root: Path, fixture_request: ScanRequest
) -> None:
    data = _recorded(repo_root)
    data["interfile_languages_used"] = []
    result = _scan(data, fixture_request)
    assert result.status is ScannerRunStatus.PARTIAL
    assert any("cross-file analysis did not run" in n for n in result.notes)


def test_empty_snapshot_is_success(empty_request: ScanRequest) -> None:
    assert _scan(_empty_output(), empty_request).status is ScannerRunStatus.SUCCESS


def test_symlinked_python_files_are_not_expected(tmp_path: Path) -> None:
    (tmp_path / "real.py").write_text("x = 1\n")
    (tmp_path / "link.py").symlink_to(tmp_path / "real.py")
    data = _empty_output()
    data["paths"]["scanned"] = ["/input/real.py"]
    data["interfile_languages_used"] = ["Python"]
    result = _scan(data, ScanRequest(tmp_path, "python-static-v1", "p"))
    assert result.status is ScannerRunStatus.SUCCESS


def test_fixed_args_disable_target_side_control(fixture_request: ScanRequest) -> None:
    runner = FakeRunner(stdout=json.dumps(_empty_output()))
    OpengrepScanner(runner).scan(fixture_request)
    (call,) = runner.calls
    assert call["image"] == IMAGE_PIN.image_ref
    args = call["args"]
    assert isinstance(args, list)
    assert args[0] == "scan"
    # ルールはリポジトリ固定のファイルだけ（対象内の .semgrep.yml 等を読まない）
    configs = [args[i + 1] for i, a in enumerate(args) if a in ("--config", "-c", "-f")]
    assert configs == ["/rules/opengrep-interfile-v1.yml"]
    assert "--disable-nosem" in args and "--enable-nosem" not in args
    assert "--x-ignore-semgrepignore-files" in args
    assert "--enable-interfile" in args and "--interfile-dedup-by=source-sink" in args
    # 解析のメモリ上限はコンテナの上限（2g）より小さい（超過は errors → partial）
    assert "--max-memory=1536" in args
    for forbidden in ("--project-root", "--baseline-commit", "--exclude", "--include", "--autofix"):
        assert not any(a.startswith(forbidden) for a in args), forbidden
    assert not any(a.startswith("--opengrep-ignore-pattern") for a in args)
    # 対象スナップショットと固定ルールは読み取り専用マウント元としてだけ渡す
    assert call["mounts"] == [
        (fixture_request.snapshot_dir, "/input"),
        (opengrep._RULES_FILE, "/rules/opengrep-interfile-v1.yml"),
    ]
    assert str(fixture_request.snapshot_dir) not in " ".join(str(a) for a in args)


def test_default_runner_is_hardened() -> None:
    assert isinstance(OpengrepScanner()._runner, OpengrepDockerRunner)
    h = opengrep._HARDENING
    pairs = {h[i]: h[i + 1] for i in range(len(h) - 1) if h[i].startswith("--")}
    assert pairs["--network"] == "none"
    assert pairs["--pull"] == "never"
    assert pairs["--cap-drop"] == "ALL"
    assert pairs["--security-opt"] == "no-new-privileges"
    assert pairs["--user"] == "65534:65534"
    assert "--read-only" in h
    for limit in ("--pids-limit", "--memory", "--cpus"):
        assert limit in pairs


def test_deterministic(repo_root: Path, fixture_request: ScanRequest) -> None:
    a = _scan(_recorded(repo_root), fixture_request)
    data = _recorded(repo_root)
    data["results"].reverse()
    b = _scan(data, fixture_request)
    assert a.observations == b.observations
    keys = [(o.relative_path, o.line or -1, o.rule_id) for o in a.observations]
    assert keys == sorted(keys)


def _semgrep_result(*obs: tuple[str, str, int]) -> ScannerResult:
    return ScannerResult(
        scanner="semgrep",
        kind=ScannerKind.STATIC,
        version="1.187.0",
        rule_namespace="aegis",
        status=ScannerRunStatus.SUCCESS,
        observations=tuple(
            Observation(
                rule_id=rid,
                relative_path=path,
                line=line,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                category=Category.INPUT,
                safe_summary="x",
                evidence_digest="0" * 64,
            )
            for rid, path, line in obs
        ),
    )


def test_duplicates_of_semgrep_findings_are_dropped(
    repo_root: Path, fixture_request: ScanRequest
) -> None:
    og = _scan(_recorded(repo_root), fixture_request)
    sg = _semgrep_result(
        ("aegis.python.open-redirect", "app/django_views.py", 44),  # 同じ種類・同じ行 → 落とす
        ("aegis.python.wrapped-sink.command", "app/graphql_schema.py", 16),  # 同上
        ("aegis.python.sql-string-build", "app/flask_views.py", 13),  # 種類が違う → 残す
        ("aegis.python.ssrf-request-url", "app/flask_views.py", 34),  # 行が違う → 残す
    )
    out = drop_semgrep_duplicates(og, [sg, og])
    assert _keys(og) - _keys(out) == {
        ("aegis.interfile.redirect", "app/django_views.py", 44),
        ("aegis.interfile.command", "app/graphql_schema.py", 16),
    }
    assert any("2 findings already reported by semgrep" in n for n in out.notes)
    assert out.status is og.status
    # Opengrep 以外の結果はそのまま。重複が無ければ同じオブジェクト
    assert drop_semgrep_duplicates(sg, [sg, og]) is sg
    assert drop_semgrep_duplicates(og, [og]) is og
    deduped = dedupe_results([sg, og])
    assert deduped[0] is sg and _keys(deduped[1]) == _keys(out)


def test_pin_matches_lockfile(repo_root: Path) -> None:
    lock = json.loads((repo_root / "config" / "scanners.lock.json").read_text())
    entry = next(s for s in lock["scanners"] if s["name"] == "opengrep")
    assert IMAGE_PIN.version == entry["version"]
    assert IMAGE_PIN.image_digest == entry["image_digest"]
    assert IMAGE_PIN.image_ref == entry["image"].rpartition(":")[0] + "@" + entry["image_digest"]
    assert entry["license"] == "LGPL-2.1"
    for flag in IMAGE_PIN.required_flags:
        assert flag in entry["required_flags"]


def test_build_inputs_are_pinned_and_verified(repo_root: Path) -> None:
    """管理工程のビルド入力。

    固定版・sha256・cosign 署名（発行者と workflow の完全一致）・scratch・非 root。
    """

    d = repo_root / "infra" / "scanners" / "opengrep"
    dockerfile = (d / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM scratch" in dockerfile
    assert "USER 65534:65534" in dockerfile
    build = (d / "build.sh").read_text(encoding="utf-8")
    assert 'version="v2.1.0"' in build
    assert 'sha256="d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"' in build
    assert "sha256sum -c" in build
    assert "verify-blob" in build
    assert "--certificate-identity " in build and "--certificate-identity-regexp" not in build
    assert (
        'identity="https://github.com/opengrep/opengrep/.github/workflows/'
        'rolling-release.yml@refs/heads/main"' in build
    )
    assert 'issuer="https://token.actions.githubusercontent.com"' in build
    assert "--network none" in build and "set -euo pipefail" in build
