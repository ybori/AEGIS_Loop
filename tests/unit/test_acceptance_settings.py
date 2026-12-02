"""AL-075 / ADR-028: 受け入れ設定の分割（静的境界とテスト実行）と取り込みの独自の操作。

- 設定の読み込み: 新キー 2 つの既定は偽、真偽値以外は起動拒否、旧キーは静的境界の別名だけ
  （警告と注意コード）、新旧の食い違いは起動拒否（T03-S1〜S4）。
- 静的境界の実測は静的境界の受け入れだけで決まる（T03-S5。代役の検査関数で呼び出しの有無を確認）。
- テストのランナーは「VERIFIED かつ両方の受け入れ」のときだけ（T11-S6、全組み合わせ）。
- 取り込みの操作 import_findings は境界を要しない（T03-S10）。
"""

from __future__ import annotations

import itertools
import logging
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegis_api import boundaries
from aegis_api.settings import (
    CONFIG_NOTICE_DEPS_WITHOUT_TEST,
    CONFIG_NOTICE_LEGACY_ALIAS,
    CONFIG_NOTICE_TEST_WITHOUT_STATIC,
    Settings,
    load_settings,
)
from aegis_api.test_deps import Requirement
from aegis_api.test_runner import (
    TESTS_NOT_RUN_BOUNDARY_NOT_VERIFIED,
    TESTS_NOT_RUN_NOT_ACCEPTED,
    TESTS_NOT_RUN_STATIC_NOT_ACCEPTED,
    ContainerUnittestRunner,
    DependencyUnittestRunner,
    DisabledTestRunner,
    select_test_runner,
    why_tests_not_run,
)
from aegis_core.safety import (
    REQUIRED_BOUNDARY,
    REQUIRES_HUMAN_APPROVAL,
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    Reason,
    SafetyContext,
    evaluate,
)

pytestmark = pytest.mark.safety

NOW = datetime(2026, 12, 2, 0, 0, tzinfo=UTC)
KEYS = (
    "accept_static_container_boundary",
    "accept_target_test_execution",
    "accept_test_dependency_install",
    "accept_container_test_boundary",
)


def _load(tmp_path: Path, text: str) -> Settings:
    (tmp_path / "config.toml").write_text(text, encoding="utf-8")
    return load_settings(tmp_path)


# --- 設定の読み込み ---------------------------------------------------------------------


def test_defaults_are_all_false_without_config(tmp_path: Path) -> None:
    s = load_settings(tmp_path)
    assert s.accept_static_container_boundary is False
    assert s.accept_target_test_execution is False
    assert s.accept_test_dependency_install is False
    assert s.config_notices == ()
    # データクラスの既定も偽（コードから作る設定も既定では何も受け入れない）
    d = Settings(data_dir=tmp_path)
    assert (d.accept_static_container_boundary, d.accept_target_test_execution) == (False, False)


def test_settings_class_has_no_legacy_field(tmp_path: Path) -> None:
    # 旧キーは config.toml の読み込みでだけ別名として扱う。コードからは指定できない
    with pytest.raises(TypeError):
        Settings(data_dir=tmp_path, accept_container_test_boundary=True)  # type: ignore[call-arg]


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("value", ['"yes"', "1", '"true"', "[]"])
def test_non_boolean_values_refuse_start(tmp_path: Path, key: str, value: str) -> None:
    with pytest.raises(ValueError, match=f"{key} must be boolean"):
        _load(tmp_path, f"{key} = {value}\n")


def test_new_keys_are_read_independently(tmp_path: Path) -> None:
    s = _load(tmp_path, "accept_static_container_boundary = true\n")
    assert (s.accept_static_container_boundary, s.accept_target_test_execution) == (True, False)
    assert s.config_notices == ()
    s = _load(
        tmp_path,
        "accept_static_container_boundary = true\naccept_target_test_execution = true\n",
    )
    assert (s.accept_static_container_boundary, s.accept_target_test_execution) == (True, True)
    assert s.config_notices == ()


def test_legacy_key_is_only_a_static_alias_with_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="aegis.settings")
    s = _load(tmp_path, "accept_container_test_boundary = true\n")
    assert s.accept_static_container_boundary is True
    # テスト実行は新キーの明示が必要（旧キーの意味のうちテスト実行は引き継がない）
    assert s.accept_target_test_execution is False
    assert s.config_notices == (CONFIG_NOTICE_LEGACY_ALIAS,)
    warned = [r for r in caplog.records if r.name == "aegis.settings"]
    assert warned and "deprecated container/test acceptance key" in warned[0].getMessage()
    assert "accept_target_test_execution = true" in warned[0].getMessage()


def test_legacy_key_false_is_also_reported(tmp_path: Path) -> None:
    s = _load(tmp_path, "accept_container_test_boundary = false\n")
    assert s.accept_static_container_boundary is False
    assert s.config_notices == (CONFIG_NOTICE_LEGACY_ALIAS,)


def test_legacy_key_with_explicit_test_execution(tmp_path: Path) -> None:
    s = _load(
        tmp_path,
        "accept_container_test_boundary = true\naccept_target_test_execution = true\n",
    )
    assert (s.accept_static_container_boundary, s.accept_target_test_execution) == (True, True)
    assert s.config_notices == (CONFIG_NOTICE_LEGACY_ALIAS,)


@pytest.mark.parametrize(("legacy", "new"), [(True, False), (False, True)])
def test_conflicting_legacy_and_new_keys_refuse_start(
    tmp_path: Path, legacy: bool, new: bool
) -> None:
    text = (
        f"accept_container_test_boundary = {str(legacy).lower()}\n"
        f"accept_static_container_boundary = {str(new).lower()}\n"
    )
    with pytest.raises(ValueError, match="conflicts with accept_static_container_boundary"):
        _load(tmp_path, text)


@pytest.mark.parametrize("value", [True, False])
def test_agreeing_legacy_and_new_keys_start_with_notice(tmp_path: Path, value: bool) -> None:
    v = str(value).lower()
    s = _load(
        tmp_path,
        f"accept_container_test_boundary = {v}\naccept_static_container_boundary = {v}\n",
    )
    assert s.accept_static_container_boundary is value
    assert s.config_notices == (CONFIG_NOTICE_LEGACY_ALIAS,)


def test_test_execution_without_static_warns_but_starts(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="aegis.settings")
    s = _load(tmp_path, "accept_target_test_execution = true\n")
    assert (s.accept_static_container_boundary, s.accept_target_test_execution) == (False, True)
    assert s.config_notices == (CONFIG_NOTICE_TEST_WITHOUT_STATIC,)
    assert any("has no effect" in r.getMessage() for r in caplog.records)
    # 境界は測られず、テストのランナーも選ばれない（T03-S4）
    assert boundaries.measure_static_boundary(s) is BoundaryStatus.UNVERIFIED
    chosen = select_test_runner(
        static_boundary=boundaries.measure_static_boundary(s),
        static_accepted=s.accept_static_container_boundary,
        test_execution_accepted=s.accept_target_test_execution,
    )
    assert isinstance(chosen, DisabledTestRunner)


def test_dependency_install_without_test_execution_warns(tmp_path: Path) -> None:
    s = _load(
        tmp_path,
        "accept_static_container_boundary = true\naccept_test_dependency_install = true\n",
    )
    assert s.config_notices == (CONFIG_NOTICE_DEPS_WITHOUT_TEST,)
    chosen = select_test_runner(
        static_boundary=BoundaryStatus.VERIFIED,
        static_accepted=True,
        test_execution_accepted=s.accept_target_test_execution,
        install_dependencies=s.accept_test_dependency_install,
    )
    assert isinstance(chosen, DisabledTestRunner)


# --- 静的境界の実測は静的境界の受け入れだけで決まる（T03-S5） ---------------------------


@dataclass
class FakeReport:
    value: BoundaryStatus

    def status(self) -> BoundaryStatus:
        return self.value


@dataclass
class ProbeSpy:
    result: BoundaryStatus
    calls: int = 0

    def __call__(self, runner: object, host_ips: object = ()) -> FakeReport:
        self.calls += 1
        return FakeReport(self.result)


def _spy(monkeypatch: pytest.MonkeyPatch, result: BoundaryStatus) -> ProbeSpy:
    spy = ProbeSpy(result)
    monkeypatch.setattr(boundaries, "check_static_container_boundary", spy)
    monkeypatch.setattr(boundaries, "DockerRunner", lambda: object())
    monkeypatch.setattr(boundaries, "docker_host_ips", lambda: ())
    return spy


@pytest.mark.parametrize(("static", "tests"), list(itertools.product([False, True], repeat=2)))
def test_boundary_measured_only_with_static_acceptance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, static: bool, tests: bool
) -> None:
    spy = _spy(monkeypatch, BoundaryStatus.VERIFIED)
    s = Settings(
        data_dir=tmp_path,
        accept_static_container_boundary=static,
        accept_target_test_execution=tests,
    )
    status = boundaries.measure_static_boundary(s)
    if static:
        assert spy.calls == 1 and status is BoundaryStatus.VERIFIED
    else:
        assert spy.calls == 0 and status is BoundaryStatus.UNVERIFIED


@pytest.mark.parametrize("probe", [BoundaryStatus.FAILED, BoundaryStatus.UNVERIFIED])
def test_static_acceptance_does_not_override_measurement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probe: BoundaryStatus
) -> None:
    _spy(monkeypatch, probe)
    s = Settings(
        data_dir=tmp_path,
        accept_static_container_boundary=True,
        accept_target_test_execution=True,
    )
    assert boundaries.measure_static_boundary(s) is probe


def test_legacy_alias_measures_static_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = _spy(monkeypatch, BoundaryStatus.VERIFIED)
    s = _load(tmp_path, "accept_container_test_boundary = true\n")
    assert boundaries.measure_static_boundary(s) is BoundaryStatus.VERIFIED
    assert spy.calls == 1


# --- テストのランナーの選択（T11-S6） ---------------------------------------------------


@dataclass
class FakeInstaller:
    """選択では呼ばれない（導入は prepare_test_runner の段階）。"""

    def install(self, requirements: Sequence[Requirement], target: Path, work: Path) -> None:
        raise AssertionError("not used in selection")


@pytest.mark.parametrize(
    ("status", "static", "tests", "deps"),
    list(itertools.product(list(BoundaryStatus), [False, True], [False, True], [False, True])),
)
def test_runner_selection_full_table(
    status: BoundaryStatus, static: bool, tests: bool, deps: bool
) -> None:
    chosen = select_test_runner(
        static_boundary=status,
        static_accepted=static,
        test_execution_accepted=tests,
        install_dependencies=deps,
        installer=FakeInstaller(),
    )
    runs = status is BoundaryStatus.VERIFIED and static and tests
    if not runs:
        assert type(chosen) is DisabledTestRunner
        assert why_tests_not_run(chosen) is not None
    elif deps:
        assert type(chosen) is DependencyUnittestRunner
        assert why_tests_not_run(chosen) is None
    else:
        assert type(chosen) is ContainerUnittestRunner
        assert why_tests_not_run(chosen) is None


@pytest.mark.parametrize(
    ("status", "static", "tests", "reason"),
    [
        (BoundaryStatus.VERIFIED, False, True, TESTS_NOT_RUN_STATIC_NOT_ACCEPTED),
        (BoundaryStatus.UNVERIFIED, True, True, TESTS_NOT_RUN_BOUNDARY_NOT_VERIFIED),
        (BoundaryStatus.FAILED, True, True, TESTS_NOT_RUN_BOUNDARY_NOT_VERIFIED),
        (BoundaryStatus.VERIFIED, True, False, TESTS_NOT_RUN_NOT_ACCEPTED),
    ],
)
def test_runner_records_why_tests_are_not_run(
    status: BoundaryStatus, static: bool, tests: bool, reason: str
) -> None:
    sentinel = DisabledTestRunner(reason="sentinel")
    chosen = select_test_runner(
        static_boundary=status,
        static_accepted=static,
        test_execution_accepted=tests,
        runner=sentinel,  # 条件が揃わなければ代役も選ばれない
    )
    assert chosen is not sentinel
    assert why_tests_not_run(chosen) == reason


def test_dependency_failure_is_not_reported_as_acceptance() -> None:
    # 依存導入の失敗（dependency_*）は受け入れの欠けではない（監査の依存の記録で扱う）
    assert why_tests_not_run(DisabledTestRunner(reason="dependency_too_large")) is None


# --- 取り込みの操作 import_findings（T03-S10） -------------------------------------------


def _ctx(ops: frozenset[Operation], status: BoundaryStatus) -> SafetyContext:
    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="python-static-v1",
            allowed_operations=ops,
            expires_at=NOW + timedelta(days=1),
        ),
        requested_profile="python-static-v1",
        boundaries={k: status for k in BoundaryKind},
        human_approved=False,
        now=NOW,
    )


def test_import_findings_requires_no_boundary_and_no_approval() -> None:
    assert Operation("import_findings") is Operation.IMPORT_FINDINGS
    assert Operation.IMPORT_FINDINGS not in REQUIRED_BOUNDARY
    assert Operation.IMPORT_FINDINGS not in REQUIRES_HUMAN_APPROVAL
    # 検査の開始・再検証は従来どおり静的境界を要する
    assert REQUIRED_BOUNDARY[Operation.START_STATIC_SCAN] == {BoundaryKind.STATIC_CONTAINER}
    assert REQUIRED_BOUNDARY[Operation.VERIFY_REPAIR] == {BoundaryKind.STATIC_CONTAINER}


@pytest.mark.parametrize("status", list(BoundaryStatus))
def test_import_findings_allowed_only_when_policy_permits(status: BoundaryStatus) -> None:
    allowed = evaluate(
        Operation.IMPORT_FINDINGS, _ctx(frozenset({Operation.IMPORT_FINDINGS}), status)
    )
    assert allowed.allowed and allowed.reasons == ()
    # 移行前の形のポリシー（検査の開始だけ）では拒否（自動で許可しない）
    old = evaluate(
        Operation.IMPORT_FINDINGS, _ctx(frozenset({Operation.START_STATIC_SCAN}), status)
    )
    assert not old.allowed and old.reasons == (Reason.OPERATION_NOT_PERMITTED,)
    # 取り込みの許可は検査の開始を許可しない
    scan = evaluate(
        Operation.START_STATIC_SCAN, _ctx(frozenset({Operation.IMPORT_FINDINGS}), status)
    )
    assert not scan.allowed and Reason.OPERATION_NOT_PERMITTED in scan.reasons


def test_import_findings_still_requires_registration_and_ownership() -> None:
    ctx = _ctx(frozenset({Operation.IMPORT_FINDINGS}), BoundaryStatus.VERIFIED)
    d = evaluate(
        Operation.IMPORT_FINDINGS, replace(ctx, target_registered=False, owner_attested=False)
    )
    assert set(d.reasons) == {Reason.TARGET_NOT_REGISTERED, Reason.OWNER_NOT_ATTESTED}
    d = evaluate(Operation.IMPORT_FINDINGS, replace(ctx, policy=None))
    assert d.reasons == (Reason.POLICY_MISSING,)
    d = evaluate(Operation.IMPORT_FINDINGS, replace(ctx, now=NOW + timedelta(days=2)))
    assert d.reasons == (Reason.POLICY_EXPIRED,)
