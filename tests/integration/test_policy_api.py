"""AL-007 / T02: 失効・未承認・プロファイル不一致ではジョブ開始不可（preflight で拒否）。"""

import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

PROFILE = "fastapi-static-v1"


@pytest.fixture
def allowed(tmp_path: Path) -> Path:
    d = tmp_path / "work"
    d.mkdir()
    return d


@pytest.fixture
def h(tmp_path: Path, allowed: Path) -> Iterator[Harness]:
    yield from make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    )


def _project(h: Harness, allowed: Path, csrf: str) -> str:
    make_repo(allowed / "app")
    r = h.client.post(
        "/api/v1/projects",
        json={"name": "s", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 201
    return r.json()["id"]


def _put_policy(h: Harness, pid: str, csrf: str, **over: object) -> dict:  # type: ignore[type-arg]
    body: dict[str, object] = {
        "allowed_profile": PROFILE,
        "allowed_operations": ["start_static_scan"],
        "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
    }
    body.update(over)
    r = h.client.put(f"/api/v1/projects/{pid}/policy", json=body, headers=h.write_headers(csrf))
    assert r.status_code == 200, r.text
    return r.json()


def _preflight(
    h: Harness, pid: str, csrf: str, op: str = "start_static_scan", profile: str = PROFILE
) -> dict:  # type: ignore[type-arg]
    r = h.client.post(
        f"/api/v1/projects/{pid}/preflight",
        json={"operation": op, "profile": profile},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_policy_versions_increment_and_digest_changes(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    v1 = _put_policy(h, pid, csrf)
    v2 = _put_policy(h, pid, csrf, max_runtime_sec=600)
    assert v1["version"] == 1 and v2["version"] == 2 and v1["digest"] != v2["digest"]
    assert h.client.get(f"/api/v1/projects/{pid}/policy").json()["version"] == 2


def test_preflight_allows_with_valid_policy(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    _put_policy(h, pid, csrf)
    out = _preflight(h, pid, csrf)
    assert out["allowed"] is True and out["reasons"] == []
    assert out["policy_version"] == 1 and len(out["policy_digest"]) == 64


def test_t02_no_policy_denies(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    out = _preflight(h, pid, csrf)
    assert out["allowed"] is False and "policy_missing" in out["reasons"]


def test_t02_expired_policy_denies(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    _put_policy(h, pid, csrf, expires_at=(h.clock.now + timedelta(hours=1)).isoformat())
    h.clock.advance(hours=2)
    out = _preflight(h, pid, csrf)
    assert out["allowed"] is False and "policy_expired" in out["reasons"]


def test_t02_profile_mismatch_denies(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    _put_policy(h, pid, csrf)
    out = _preflight(h, pid, csrf, profile="nextjs-static-v1")
    assert out["allowed"] is False and "profile_mismatch" in out["reasons"]


def test_t02_operation_not_permitted_denies(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    _put_policy(h, pid, csrf, allowed_operations=["start_static_scan"])
    out = _preflight(h, pid, csrf, op="publish_branch")
    assert out["allowed"] is False
    assert {"operation_not_permitted", "human_approval_missing"} & set(out["reasons"])


def test_dynamic_scan_denied_boundary_unverified(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    _put_policy(h, pid, csrf, allowed_operations=["start_dynamic_scan"])
    out = _preflight(h, pid, csrf, op="start_dynamic_scan")
    assert out["allowed"] is False and "boundary_not_verified" in out["reasons"]


def test_naive_expiry_rejected(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    r = h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": ["start_static_scan"],
            "expires_at": "2027-01-01T00:00:00",
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "naive_datetime"


def test_policy_on_unknown_project_404(h: Harness) -> None:
    csrf = h.login()
    r = h.client.put(
        f"/api/v1/projects/{uuid.uuid4()}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": [],
            "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 404


def test_preflight_requires_auth(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    h.client.cookies.clear()
    r = h.client.post(
        f"/api/v1/projects/{pid}/preflight",
        json={"operation": "start_static_scan", "profile": PROFILE},
        headers={"Origin": "http://127.0.0.1:3000", "X-CSRF-Token": csrf},
    )
    assert r.status_code == 401
