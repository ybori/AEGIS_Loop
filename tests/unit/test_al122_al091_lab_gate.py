"""AL-122（AL-101 G3-F16）: 測定スクリプト scripts/al091_confirm.py の送信の壁。

送ってよい対象は、TARGETS に固定した合成フィクスチャ（リポジトリ内の tests/fixtures/vulnlab の
通常のファイル）だけ。登録・所有の確認を固定の真にせず、送信のたびにこの確認の結果を文脈に入れる。
同じ対象のラボは排他リースを取ってから動かし、リースを失えば止める。Docker・AI は使わない。
"""

from __future__ import annotations

import ast
import dataclasses
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest

from tests.unit.test_al091_script import ROOT, _script

pytestmark = pytest.mark.safety


@pytest.fixture(scope="module")
def S() -> ModuleType:
    return _script()


@pytest.mark.parametrize("tid", ["T01", "T02"])
def test_fixed_targets_are_registered(S: ModuleType, tid: str) -> None:
    assert S._fixed_lab_registered(S.TARGETS[tid]) is True


def test_target_not_in_the_fixed_list_is_not_registered(S: ModuleType) -> None:
    t = S.TARGETS["T01"]
    assert S._fixed_lab_registered(dataclasses.replace(t, port=t.port + 1)) is False
    assert S._fixed_lab_registered(dataclasses.replace(t, id="T99")) is False
    assert S._fixed_lab_registered(dataclasses.replace(t, app_file="../../evil.py")) is False


def _fake_tree(tmp_path: Path, S: ModuleType, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    lab = root / "tests" / "fixtures" / "vulnlab"
    lab.mkdir(parents=True)
    monkeypatch.setattr(S, "ROOT", root)
    monkeypatch.setattr(S, "VULNLAB", lab)
    return lab


def test_regular_file_under_the_repo_lab_is_registered(
    S: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab = _fake_tree(tmp_path, S, monkeypatch)
    (lab / "app.py").write_text("# synthetic\n", encoding="utf-8")
    assert S._fixed_lab_registered(S.TARGETS["T01"]) is True


def test_symlinked_or_missing_app_is_not_registered(
    S: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab = _fake_tree(tmp_path, S, monkeypatch)
    assert S._fixed_lab_registered(S.TARGETS["T01"]) is False  # 無い
    outside = tmp_path / "outside.py"
    outside.write_text("# synthetic\n", encoding="utf-8")
    (lab / "app.py").symlink_to(outside)
    assert S._fixed_lab_registered(S.TARGETS["T01"]) is False  # シンボリックリンク
    (lab / "app.py").unlink()
    (lab / "app.py").mkdir()
    assert S._fixed_lab_registered(S.TARGETS["T01"]) is False  # 通常のファイルでない


def test_lab_outside_the_repo_is_not_registered(
    S: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "app.py").write_text("# synthetic\n", encoding="utf-8")
    monkeypatch.setattr(S, "ROOT", tmp_path / "repo")
    monkeypatch.setattr(S, "VULNLAB", other)
    assert S._fixed_lab_registered(S.TARGETS["T01"]) is False


def _cmd_run_source() -> ast.FunctionDef:
    tree = ast.parse((ROOT / "scripts" / "al091_confirm.py").read_text(encoding="utf-8"))
    (fn,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "cmd_run"]
    return fn


def test_cmd_run_does_not_hard_code_registration_or_ownership() -> None:
    fn = _cmd_run_source()
    for kw in (k for n in ast.walk(fn) if isinstance(n, ast.Call) for k in n.keywords):
        if kw.arg in {"target_registered", "owner_attested"}:
            assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)


def test_cmd_run_takes_the_lease_and_passes_lease_held() -> None:
    src = ast.unparse(_cmd_run_source())
    assert "TargetLeaseStore(" in src and ".try_acquire(" in src
    assert "lease_held=" in src and "_fixed_lab_registered(tgt)" in src


# --- G3-F16 の残り（AL-122 再レビュー N3）: ポリシーを固定の VALID にしない ---------------------

_T0 = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize("tid", ["T01", "T02"])
def test_fixed_targets_have_a_valid_policy_from_the_prereg(S: ModuleType, tid: str) -> None:
    from aegis_core.safety import Operation, PolicyState

    p = S._fixed_lab_policy(S.TARGETS[tid], _T0, _T0 + S.POLICY_WINDOW)
    assert p.state is PolicyState.VALID
    assert p.allowed_operations == frozenset({Operation.START_DYNAMIC_SCAN})
    assert p.expires_at == _T0 + S.POLICY_WINDOW


def _assert_missing(policy: object) -> None:
    from aegis_core.safety import PolicyState

    assert policy.state is PolicyState.MISSING  # type: ignore[attr-defined]
    assert policy.allowed_operations == frozenset()  # type: ignore[attr-defined]


def test_policy_is_missing_for_a_target_outside_the_fixed_list(S: ModuleType) -> None:
    t = S.TARGETS["T01"]
    end = _T0 + S.POLICY_WINDOW
    _assert_missing(S._fixed_lab_policy(dataclasses.replace(t, port=t.port + 1), _T0, end))
    _assert_missing(S._fixed_lab_policy(dataclasses.replace(t, id="T99"), _T0, end))


def test_policy_window_must_be_within_one_hour(S: ModuleType) -> None:
    t = S.TARGETS["T01"]
    _assert_missing(S._fixed_lab_policy(t, _T0, _T0 + S.POLICY_WINDOW + timedelta(seconds=1)))
    _assert_missing(S._fixed_lab_policy(t, _T0, _T0))


def test_policy_is_missing_without_the_prereg_document(
    S: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    t = S.TARGETS["T01"]
    end = _T0 + S.POLICY_WINDOW
    monkeypatch.setattr(S, "PREREG", tmp_path / "missing.md")
    _assert_missing(S._fixed_lab_policy(t, _T0, end))
    # 対象の行が無い文書
    doc = tmp_path / "prereg.md"
    doc.write_text("| id | 対象 |\n| T02 | `tests/fixtures/vulnlab/realistic.py` | x | 18092 |\n")
    monkeypatch.setattr(S, "PREREG", doc)
    _assert_missing(S._fixed_lab_policy(t, _T0, end))
    # シンボリックリンクの文書
    real = (ROOT / "docs" / "evidence" / "AL-091-prereg.md").resolve()
    link = tmp_path / "link.md"
    link.symlink_to(real)
    monkeypatch.setattr(S, "PREREG", link)
    _assert_missing(S._fixed_lab_policy(t, _T0, end))


def test_cmd_run_does_not_hard_code_a_valid_policy() -> None:
    fn = _cmd_run_source()
    src = ast.unparse(fn)
    for kw in (k for n in ast.walk(fn) if isinstance(n, ast.Call) for k in n.keywords):
        if kw.arg == "policy":
            assert ast.unparse(kw.value).startswith("_fixed_lab_policy(")
        if kw.arg == "state":
            raise AssertionError("cmd_run builds a policy state itself")
    assert "_fixed_lab_policy(tgt, started, expires).state is not PolicyState.VALID" in src
