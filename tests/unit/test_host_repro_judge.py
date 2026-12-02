"""AL-073 / ADR-026 案 G（T11-O6・T11-O9）: 実行器の出力の厳密な解析と、ホスト側の比較・判定。

コンテナの出力は「観測した戻り値・例外の型」だけで、合否の申告は読まない。出力なし・行の過不足・
合言葉や順序の不一致・未知のキー・上限超過・時間切れ・非 0 終了は unknown（合格にしない）。
起動オプションは固定テストと同じ隔離で、仕様の値はコマンドラインに入らない。
docker は使わない（`run_container` を代役に差し替える）。
実コンテナは tests/security/test_host_repro_docker.py。
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from aegis_api import host_repro as hr
from aegis_api import test_runner as tr
from aegis_api.host_repro import (
    EXECUTOR,
    CaseResult,
    Expectation,
    ExpectKind,
    HostReproRun,
    Observation,
    ObservedKind,
    canonical,
    executor_request,
    judge,
    judge_case,
    load_specs,
    parse_executor_output,
)
from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome as Outcome
from tests.host_repro_support import FIXED, SPEC, VULNERABLE, write_project

pytestmark = pytest.mark.safety

NONCE = "0123456789abcdef0123456789abcdef"
RET, OPQ, RAI, ERR = (
    ObservedKind.RETURNED,
    ObservedKind.OPAQUE,
    ObservedKind.RAISED,
    ObservedKind.ERROR,
)
M, X, U = CaseResult.MATCH, CaseResult.MISMATCH, CaseResult.UNKNOWN


def _rec(i: int, **fields: object) -> str:
    return json.dumps({"n": NONCE, "i": i, **fields}) + "\n"


def _ret(i: int, value: object) -> str:
    return _rec(i, o="returned", v=json.dumps(value))


# --- 出力の解析 ---------------------------------------------------------------------------


def test_valid_output_is_parsed() -> None:
    out = (
        _ret(0, "a")
        + _rec(1, o="raised", e=["ValueError", "OSError"])
        + _rec(2, o="opaque")
        + _rec(3, o="error", c="import")
    )
    obs = parse_executor_output(out, NONCE, 4)
    assert obs == [
        Observation(RET, value='"a"'),
        Observation(RAI, exceptions=frozenset({"ValueError", "OSError"})),
        Observation(OPQ),
        Observation(ERR, error="import"),
    ]


@pytest.mark.parametrize(
    ("stdout", "count"),
    [
        ("", 1),  # 出力なし（早期の終了）
        ("\n", 1),
        (_ret(0, 1), 2),  # 行が足りない
        (_ret(0, 1) + _ret(1, 1), 1),  # 行が多い
        (_ret(0, 1) + "\n", 1),  # 空行
        (_ret(0, 1).rstrip("\n"), 1),  # 改行で終わらない
        (_ret(0, 1).replace("\n", "\r\n"), 1),
        (_ret(1, 1), 1),  # 順序の不一致
        (_ret(0, 1) + _ret(0, 1), 2),
        (_ret(0, 1).replace(NONCE, "f" * 32), 1),  # 合言葉の不一致
        (json.dumps({"i": 0, "o": "returned", "v": "1"}) + "\n", 1),  # 合言葉なし
        (_rec(0, o="returned", v="1", passed=True), 1),  # 未知のキー
        (_rec(0, o="passed"), 1),  # 合否の申告は読まない
        (_rec(0, o="returned"), 1),
        (_rec(0, o="returned", v=1), 1),  # 値は JSON の文字列
        (_rec(0, o="raised", e=["Exception"]), 1),  # 一覧に無い型名
        (_rec(0, o="raised", e=["ValueError", "ValueError"]), 1),
        (_rec(0, o="raised", e="ValueError"), 1),
        (_rec(0, o="error", c="anything"), 1),
        (_rec(True, o="opaque"), 1),  # bool は順番ではない
        ("AEGIS-RESULT {}\n", 1),
        ('{"n": "' + NONCE + '", "i": 0, "o": "opaque", "o": "opaque"}\n', 1),  # 重複キー
        ("[1]\n", 1),
        ("not json\n", 1),
    ],
)
def test_malformed_output_is_unknown(stdout: str, count: int) -> None:
    assert parse_executor_output(stdout, NONCE, count) is None


def test_output_size_limits() -> None:
    big = _ret(0, "x" * (hr.MAX_RECORD_BYTES + 1))
    assert parse_executor_output(big, NONCE, 1) is None
    many = "".join(_ret(i, "x" * 60_000) for i in range(20))
    assert len(many) > hr.MAX_OUTPUT_BYTES
    assert parse_executor_output(many, NONCE, 20) is None


def test_count_and_nonce_must_be_valid() -> None:
    assert parse_executor_output(_ret(0, 1), NONCE, 0) is None
    assert parse_executor_output(_ret(0, 1).replace(NONCE, "x"), "x", 1) is None


@pytest.mark.parametrize(
    "inner",
    [
        "NaN",
        "1e400",
        "[" * 10 + "]" * 10,
        '"' + "x" * 5000 + '"',
        '{"a":1,"a":2}',
        "9007199254740993",
    ],
)
def test_returned_values_beyond_limits_are_opaque(inner: str) -> None:
    obs = parse_executor_output(_rec(0, o="returned", v=inner), NONCE, 1)
    assert obs == [Observation(OPQ)]


# --- 比較（ホストの固定コード） --------------------------------------------------------------


def _exp(kind: ExpectKind, value: object = None, exc: str | None = None) -> Expectation:
    return Expectation(kind, value=None if exc else canonical(value), exception=exc)


R, RN, RS = ExpectKind.RETURNS, ExpectKind.RETURNS_NOT, ExpectKind.RAISES


@pytest.mark.parametrize(
    ("expect", "obs", "result"),
    [
        (_exp(R, "a"), Observation(RET, value='"a"'), M),
        (_exp(R, "a"), Observation(RET, value='"b"'), X),
        (_exp(R, 1), Observation(RET, value="1.0"), X),  # 型を区別する
        (_exp(R, 1), Observation(RET, value="true"), X),
        (_exp(R, [1, 2]), Observation(RET, value="[1,2]"), M),  # タプルの戻り値も JSON の配列
        (_exp(R, {"a": 1, "b": 2}), Observation(RET, value=canonical({"b": 2, "a": 1})), M),
        (_exp(R, "a"), Observation(OPQ), X),
        (_exp(R, "a"), Observation(RAI, exceptions=frozenset({"ValueError"})), X),
        (_exp(R, None), Observation(RAI), X),  # SystemExit 等（一覧に無い例外）
        (_exp(RN, "<i>"), Observation(RET, value='"&lt;i&gt;"'), M),
        (_exp(RN, "<i>"), Observation(RET, value='"<i>"'), X),
        (_exp(RN, "<i>"), Observation(RAI, exceptions=frozenset({"ValueError"})), X),
        (_exp(RN, "<i>"), Observation(OPQ), U),  # 等しくないと言い切れない形は判断しない
        (_exp(RS, exc="ValueError"), Observation(RAI, exceptions=frozenset({"ValueError"})), M),
        (
            _exp(RS, exc="OSError"),
            Observation(RAI, exceptions=frozenset({"PermissionError", "OSError"})),
            M,
        ),
        (_exp(RS, exc="PermissionError"), Observation(RAI, exceptions=frozenset({"OSError"})), X),
        (_exp(RS, exc="ValueError"), Observation(RAI), X),
        (_exp(RS, exc="ValueError"), Observation(RET, value='"x"'), X),
        (_exp(R, "a"), Observation(ERR, error="import"), U),
        (_exp(RN, "a"), Observation(ERR, error="lookup"), U),
        (_exp(RS, exc="ValueError"), Observation(ERR, error="outside_target"), U),
    ],
)
def test_judge_case(expect: Expectation, obs: Observation, result: CaseResult) -> None:
    assert judge_case(expect, obs) is result


def test_judge_side_outcome(tmp_path: Path) -> None:
    spec = load_specs(write_project(tmp_path / "p", VULNERABLE))
    ok = [
        Observation(RAI, exceptions=frozenset({"ValueError"})),
        Observation(RET, value='"report.txt"'),
        Observation(RET, value='"&lt;b&gt;x&lt;/b&gt;"'),
        Observation(RET, value='"&lt;i&gt;"'),
        Observation(RET, value='"ab"'),
    ]
    assert judge(spec.cases, ok) == HostReproRun(Outcome.PASSED, 5, 5)
    bad = [Observation(RET, value='"../etc/passwd"'), *ok[1:]]
    assert judge(spec.cases, bad) == HostReproRun(Outcome.FAILED, 5, 4)
    # 不一致があっても、判断不能が 1 件でもあれば全体を判断不能にする
    unknown = [*bad[:4], Observation(ERR, error="lookup")]
    assert judge(spec.cases, unknown) == HostReproRun(Outcome.UNKNOWN, 5, 3, "case_lookup")
    assert judge(spec.cases, ok[:4]).outcome is Outcome.UNKNOWN
    assert judge((), ()).outcome is Outcome.UNKNOWN


# --- 実行器への入力と起動（docker は代役） ----------------------------------------------------


def test_request_carries_calls_but_not_expectations(tmp_path: Path) -> None:
    spec = load_specs(write_project(tmp_path / "p", VULNERABLE))
    req = json.loads(executor_request(spec, NONCE))
    assert set(req) == {"nonce", "calls"} and req["nonce"] == NONCE
    assert req["calls"][0] == {
        "module": "app",
        "function": "safe_name",
        "args": ["../etc/passwd"],
        "kwargs": {},
    }
    text = json.dumps(req)
    for word in ("expect", "returns", "raises", "ValueError", "&lt;b&gt;"):
        assert word not in text
    with pytest.raises(ValueError):
        executor_request(spec, "not-a-nonce")


def test_executor_is_a_fixed_constant() -> None:
    assert EXECUTOR == hr.EXECUTOR
    compile(EXECUTOR, "<executor>", "exec")
    # 期待・合否の語を持たない（判定はホスト）。読み込み前に記録用の fd を分ける
    for word in ("expect", "passed", "failed"):
        assert word not in EXECUTOR
    assert EXECUTOR.index("os.dup2(2, 1)") < EXECUTOR.index("imp(c['module'])")
    assert EXECUTOR.index("sys.stdin.close()") < EXECUTOR.index("imp(c['module'])")
    assert hr.TARGET_PATH_ENV == tr.TARGET_PATH_ENV


class FakeDocker:
    """`run_container` の代役。argv・入力を記録し、決めた結果を返す。"""

    def __init__(self, result: object) -> None:
        self.result = result
        self.calls: list[tuple[list[str], str, str | None]] = []

    def __call__(
        self, argv: Sequence[str], name: str, *, timeout: float, input: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(argv), name, input))
        if isinstance(self.result, BaseException):
            raise self.result
        assert callable(self.result)
        return self.result(argv, input)  # type: ignore[no-any-return]


def _reply_with(observations: list[dict[str, object]], code: int = 0):  # type: ignore[no-untyped-def]
    def reply(argv: Sequence[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        nonce = json.loads(stdin or "{}")["nonce"]
        out = "".join(
            json.dumps({"n": nonce, "i": i, **o}) + "\n" for i, o in enumerate(observations)
        )
        return subprocess.CompletedProcess(list(argv), code, out, "")

    return reply


GOOD = [
    {"o": "raised", "e": ["ValueError"]},
    {"o": "returned", "v": '"report.txt"'},
    {"o": "returned", "v": '"&lt;b&gt;x&lt;/b&gt;"'},
    {"o": "returned", "v": '"&lt;i&gt;"'},
    {"o": "returned", "v": '"ab"'},
]


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return write_project(tmp_path / "p", FIXED)


def test_container_argv_is_hardened_and_carries_no_spec_values(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeDocker(_reply_with(GOOD))
    monkeypatch.setattr(tr, "run_container", fake)
    res = tr.ContainerUnittestRunner().run_host_repro(project)
    assert res == HostReproRun(Outcome.PASSED, 5, 5)
    ((argv, name, stdin),) = fake.calls
    assert argv[:4] == ["docker", "run", "--rm", "--name"] and argv[4] == name
    assert name.startswith("aegis-host-repro-")
    joined = " ".join(argv)
    for flag in (
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--user 65534:65534",
        "--pids-limit 128",
        "--memory 1g",
        "--pull never",
        f"{project.resolve()}:/input:ro",
    ):
        assert flag in joined
    i = argv.index(tr.TEST_IMAGE)
    assert argv[i + 1 :] == ["python", "-I", "-B", "-c", EXECUTOR]
    # AL-074 / ADR-027 Q5: --pull never はイメージ参照より前にちょうど 1 つ（_HARDENING の分だけ）
    assert argv[:i].count("--pull") == 1 and argv[argv.index("--pull") + 1] == "never"
    assert argv[:i].count("--network") == 1
    # 仕様の値はコマンドラインに入らず、標準入力だけで渡る（期待は渡さない）
    for value in ("safe_name", "../etc/passwd", "report.txt", "pkg.text", "strip_ctl"):
        assert all(value not in a for a in argv[:i]) and value not in EXECUTOR
    assert stdin is not None and "../etc/passwd" in stdin and "report.txt" in stdin
    assert "&lt;b&gt;x&lt;/b&gt;" not in stdin  # 期待値（returns の値）は渡さない


def test_deps_are_mounted_read_only(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeDocker(_reply_with(GOOD))
    monkeypatch.setattr(tr, "run_container", fake)
    deps = project.parent / "deps"
    deps.mkdir()
    tr.ContainerUnittestRunner(deps_dir=deps).run_host_repro(project)
    ((argv, _, _),) = fake.calls
    assert f"{deps.resolve()}:/deps:ro" in argv
    assert f"{tr.TARGET_PATH_ENV}=/input:/deps" in argv


@pytest.mark.parametrize(
    ("result", "error"),
    [
        (subprocess.TimeoutExpired(["docker"], 1), "timeout"),
        (OSError("no docker"), "container_error"),
        (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"), "container_error"),
        (_reply_with(GOOD, code=1), "exit_nonzero"),
        (_reply_with(GOOD[:4]), "output_invalid"),
        (_reply_with([*GOOD, GOOD[0]]), "output_invalid"),
        (_reply_with([]), "output_invalid"),
        (_reply_with([{"o": "passed"}] * 5), "output_invalid"),
    ],
)
def test_container_failures_are_unknown(
    project: Path, monkeypatch: pytest.MonkeyPatch, result: object, error: str
) -> None:
    monkeypatch.setattr(tr, "run_container", FakeDocker(result))
    res = tr.ContainerUnittestRunner().run_host_repro(project)
    assert res.outcome is Outcome.UNKNOWN and res.error == error


def test_wrong_nonce_from_container_is_unknown(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def reply(argv: Sequence[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        out = "".join(json.dumps({"n": "a" * 32, "i": i, **o}) + "\n" for i, o in enumerate(GOOD))
        return subprocess.CompletedProcess(list(argv), 0, out, "")

    monkeypatch.setattr(tr, "run_container", FakeDocker(reply))
    assert tr.ContainerUnittestRunner().run_host_repro(project).error == "output_invalid"


def test_invalid_spec_never_starts_a_container(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeDocker(_reply_with(GOOD))
    monkeypatch.setattr(tr, "run_container", fake)
    spec = json.loads(json.dumps(SPEC))
    spec["cases"][0]["module"] = "os"
    (project / "security_tests" / "app.repro.json").write_text(json.dumps(spec))
    res = tr.ContainerUnittestRunner().run_host_repro(project)
    assert (res.outcome, res.error) == (Outcome.UNKNOWN, "spec_module_reserved")
    assert fake.calls == []


# --- 受け入れの条件（ADR-028: 固定テストと同じ 3 条件。旧キーは静的境界の別名だけ） ---------


def test_disabled_and_unprepared_runners_are_unknown(project: Path) -> None:
    # 静的境界だけを受け入れた（テスト実行は受け入れていない）構成: 実行器を動かさない
    disabled = tr.select_test_runner(
        static_boundary=BoundaryStatus.VERIFIED, static_accepted=True, test_execution_accepted=False
    )
    assert isinstance(disabled, tr.DisabledTestRunner)
    assert tr.run_host_repro_tests(disabled, project).error == "runner_disabled"
    unverified = tr.select_test_runner(
        static_boundary=BoundaryStatus.UNVERIFIED,
        static_accepted=True,
        test_execution_accepted=True,
    )
    assert tr.run_host_repro_tests(unverified, project).outcome is Outcome.UNKNOWN
    dep = tr.DependencyUnittestRunner()
    assert tr.run_host_repro_tests(dep, project).error == "not_prepared"

    class FixedOnly:
        def run(self, snapshot_root: Path) -> Outcome:
            return Outcome.PASSED

    assert tr.run_host_repro_tests(FixedOnly(), project).error == "runner_unsupported"


def test_changed_dependencies_are_unknown(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeDocker(_reply_with(GOOD))
    monkeypatch.setattr(tr, "run_container", fake)
    deps = project.parent / "deps"
    deps.mkdir()
    installed = tr.inspect_dependencies(deps)
    prepared = tr.PreparedDependencyRunner(
        tr.ContainerUnittestRunner(deps_dir=deps), deps, installed
    )
    assert prepared.run_host_repro(project).outcome is Outcome.PASSED
    (deps / "evil.py").write_text("x = 1\n")
    assert prepared.run_host_repro(project).error == "dependencies_changed"
    assert len(fake.calls) == 1


@pytest.mark.parametrize("static_accepted", [False, True])
@pytest.mark.parametrize("test_execution_accepted", [False, True])
@pytest.mark.parametrize("boundary", list(BoundaryStatus))
def test_executor_runs_only_with_both_acceptances_and_verified_boundary(
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    static_accepted: bool,
    test_execution_accepted: bool,
    boundary: BoundaryStatus,
) -> None:
    """統合（AL-073 × AL-075）: 実行器も対象コードを実行するため、固定テストと同じく
    静的境界の受け入れ・実測 VERIFIED・対象のテスト実行の受け入れが揃ったときだけ起動する。
    それ以外は docker を呼ばずに UNKNOWN（静的境界だけの受け入れでは動かない）。"""

    fake = FakeDocker(_reply_with(GOOD))
    monkeypatch.setattr(tr, "run_container", fake)
    runner = tr.select_test_runner(
        static_boundary=boundary,
        static_accepted=static_accepted,
        test_execution_accepted=test_execution_accepted,
    )
    res = tr.run_host_repro_tests(runner, project)
    if static_accepted and test_execution_accepted and boundary is BoundaryStatus.VERIFIED:
        assert isinstance(runner, tr.ContainerUnittestRunner)
        assert res == HostReproRun(Outcome.PASSED, 5, 5)
        assert len(fake.calls) == 1
    else:
        assert isinstance(runner, tr.DisabledTestRunner)
        assert (res.outcome, res.error) == (Outcome.UNKNOWN, "runner_disabled")
        assert fake.calls == []


@pytest.mark.parametrize(
    "toml",
    [
        "accept_container_test_boundary = true\n",
        "accept_static_container_boundary = true\n",
        "accept_container_test_boundary = true\naccept_static_container_boundary = true\n",
    ],
)
def test_static_only_config_does_not_run_executor(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch, toml: str
) -> None:
    """旧キー（静的境界の別名）や静的境界だけの設定では、実行器を動かさず UNKNOWN（ADR-028 Q3）。"""

    from aegis_api.settings import load_settings

    fake = FakeDocker(_reply_with(GOOD))
    monkeypatch.setattr(tr, "run_container", fake)
    data = tmp_path / "data"
    data.mkdir()
    (data / "config.toml").write_text(toml, encoding="utf-8")
    settings = load_settings(data)
    assert settings.accept_static_container_boundary is True
    assert settings.accept_target_test_execution is False
    runner = tr.select_test_runner(
        static_boundary=BoundaryStatus.VERIFIED,
        static_accepted=settings.accept_static_container_boundary,
        test_execution_accepted=settings.accept_target_test_execution,
    )
    assert tr.why_tests_not_run(runner) == tr.TESTS_NOT_RUN_NOT_ACCEPTED
    res = tr.run_host_repro_tests(runner, project)
    assert (res.outcome, res.error) == (Outcome.UNKNOWN, "runner_disabled")
    assert fake.calls == []
