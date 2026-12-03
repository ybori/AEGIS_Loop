"""AL-115: 実 Docker の安全試験は safety マーカー付きで、CI はその固定イメージを事前に取得する。

G1-F1・G3-F7・G6-F4・G7-F3: 実 Docker の試験は safety ではなく、Docker や固定イメージが無いと
黙って SKIP していた。CI は固定イメージを取得しないため、偽装・遮蔽・境界・欠け・時間切れの
実コンテナ試験がすべて SKIP のまま「safety tests: no skips」と表示されていた。

ここでは次を確かめる（Docker は使わない。収集だけ）。
1. ``*_docker.py`` とその他の実 Docker 試験の項目は、例外の一覧にあるファイルを除き safety である。
2. 例外の一覧は理由つきで、実在するファイルだけ
   （docs/evidence/AL-115-ci-safety-gate.md と同じ内容）。
3. CI はテストの前に、safety の実 Docker 試験が使う固定イメージをダイジェストで取得する。
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tests.unit.test_image_pinning import _PINNED, _product_image_refs

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]

# 実 Docker 試験のうち safety にしないもの（固定イメージの取得以外の外部到達、またはレジストリに
# 無いローカル作成のイメージが要る）。追加するときは理由を書き、証跡にも載せること。
EXEMPT: dict[str, str] = {
    "tests/integration/test_trivy_docker.py": (
        "Trivy の脆弱性 DB をネットワークから取得する（固定イメージの取得以外の外部到達）"
    ),
    "tests/integration/test_test_deps_container.py": "実 PyPI から wheel を取得する（外部到達）",
    "tests/integration/test_bandit_docker.py": (
        "aegis-local/bandit はレジストリに無い。作成に PyPI 取得が要り、ダイジェストの再現は"
        "記録された環境でだけ確認済み（CI のランナーでは未確認）"
    ),
    "tests/integration/test_opengrep_docker.py": (
        "aegis-local/opengrep はレジストリに無い。作成に GitHub リリースの取得と cosign の"
        "Rekor 照会（外部到達）が要る"
    ),
}

# ``*_docker.py`` 以外で実 Docker を使う試験（ファイル、またはファイル::関数）
OTHER_DOCKER_TESTS = (
    "tests/integration/test_external_finding_e2e.py",
    "tests/integration/test_test_deps_container.py",
    "tests/unit/test_test_runner.py::test_container_runs_unittest",
    "tests/unit/test_test_runner.py::test_container_has_no_network_and_cannot_write_snapshot",
)


def _docker_test_targets() -> list[str]:
    files = sorted(
        p.relative_to(ROOT).as_posix()
        for d in ("tests/integration", "tests/security", "tests/unit", "tests/contract")
        for p in (ROOT / d).glob("test_*_docker.py")
    )
    return files + list(OTHER_DOCKER_TESTS)


def _collect(args: list[str]) -> list[str]:
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    # 5 = 該当なし（-m で全部外れた）。それ以外の失敗は収集の誤り
    assert proc.returncode in (0, 5), proc.stdout + proc.stderr
    return [ln for ln in proc.stdout.splitlines() if "::" in ln]


def test_docker_targets_cover_known_files() -> None:
    # 走査が空・縮小すれば下の検査が素通りになるため、既知のファイルを含むことを確かめる
    targets = _docker_test_targets()
    for known in (
        "tests/security/test_repro_docker.py",
        "tests/security/test_stdlib_shadowing_docker.py",
        "tests/integration/test_boundary_docker.py",
        "tests/integration/test_container_timeout_kill_docker.py",
        "tests/integration/test_semgrep_skips_docker.py",
        "tests/integration/test_gitleaks_trivy_gaps_docker.py",
        "tests/integration/test_al099_gaps_docker.py",
    ):
        assert known in targets
    assert len(targets) >= 24


def test_exemptions_are_real_docker_tests_with_reasons() -> None:
    targets = {t.split("::", 1)[0] for t in _docker_test_targets()}
    for path, reason in EXEMPT.items():
        assert (ROOT / path).is_file(), path
        assert path in targets, path
        assert reason.strip(), path


def test_docker_tests_are_safety_except_listed_exemptions() -> None:
    targets = _docker_test_targets()
    everything = _collect(targets)
    assert len(everything) >= 150  # 収集できていること（0 件で素通りにしない）
    not_safety = _collect(["-m", "not safety", *targets])
    files = {item.split("::", 1)[0] for item in not_safety}
    unexpected = sorted(i for i in not_safety if i.split("::", 1)[0] not in EXEMPT)
    assert not unexpected, "Docker tests without the safety marker:\n" + "\n".join(unexpected)
    assert files <= set(EXEMPT)


def _load_pinned_images() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "pinned_images", ROOT / "scripts" / "pinned_images.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_prepull_list_covers_every_registry_image_the_product_runs() -> None:
    refs = _load_pinned_images().pinned_images()
    assert refs == sorted(set(refs))
    assert all(_PINNED.match(r) for r in refs), refs
    product = {r for r in _product_image_refs().values() if not r.startswith("aegis-local/")}
    assert set(refs) == product
    # ローカル作成のイメージは取得の対象にしない（レジストリに無い）
    assert not any(r.startswith("aegis-local/") for r in refs)


def test_prepull_list_includes_images_used_directly_by_safety_docker_tests() -> None:
    from tests.integration import test_codex_container_docker

    refs = set(_load_pinned_images().pinned_images())
    assert test_codex_container_docker.BASE in refs


def test_prepull_rejects_non_digest_refs(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_pinned_images()
    monkeypatch.setattr(mod.boundary_check, "PROBE_IMAGE", "busybox:1.37.0")
    with pytest.raises(ValueError, match=r"busybox:1\.37\.0"):
        mod.pinned_images()


def _python_job_steps() -> list[str]:
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = text.split("\n  python:\n", 1)[1].split("\n  web:\n", 1)[0]
    job = "\n".join(ln for ln in job.splitlines() if not ln.lstrip().startswith("#"))
    return re.split(r"\n      - ", job)


def test_ci_prepulls_pinned_images_by_digest_before_tests() -> None:
    steps = _python_job_steps()
    pull = [i for i, s in enumerate(steps) if "scripts/pinned_images.py" in s]
    gate = [i for i, s in enumerate(steps) if "scripts/check-python.sh" in s]
    assert len(pull) == 1 and len(gate) == 1
    assert pull[0] < gate[0]
    step = steps[pull[0]]
    assert 'docker pull "$ref"' in step
    assert "shell: bash" in step  # bash -eo pipefail（取得の失敗で止まる）
    assert "@sha256:" + "?" * 64 + ")" in step  # 形がダイジェスト参照でなければ取得しない
    assert ":latest" not in step and "--pull" not in step


def test_ci_actions_stay_sha_pinned() -> None:
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses
    for ref in uses:
        assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", ref), ref
