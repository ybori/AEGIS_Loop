"""AL-052 / TH19 / T22: 製品が実行するコンテナイメージ参照はすべてダイジェスト固定。

可変タグ（``busybox:1.37.0`` や ``python:3.13-slim``）はレジストリ側で差し替えられうる。
境界プローブ・能動検査器・検査器・テスト実行器のイメージは ``repo@sha256:<64 hex>`` で
指定し、タグ指定が残っていればここで失敗させる（Docker 非依存）。

1. 実際に使う定数・既定値を直接検査する。
2. 製品ソース（apps/ packages/ worker/）の文字列リテラルを走査し、タグ指定に見える
   イメージ参照が新たに入っていないかを検査する（定数の一覧から漏れたものの保険）。
3. infra/ の Dockerfile の FROM がダイジェスト固定（または scratch）であること。
4. 境界プローブと能動検査器が組み立てる ``docker run`` 引数に固定参照がそのまま入ること。
"""

from __future__ import annotations

import ast
import dataclasses
import inspect
import io
import json
import re
import subprocess
from pathlib import Path
from typing import Any, ClassVar

import pytest

from aegis_adapters import bandit, gitleaks, opengrep, semgrep, trivy
from aegis_adapters.active_tester import ProbeSpec
from aegis_adapters.codemap import runner as codemap_runner
from aegis_api import active_netns, boundary_check, test_runner

pytestmark = pytest.mark.safety

# repo@sha256:<64 hex>。タグ（repo:tag@digest の tag 部分も含む）は認めない。
_PINNED = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*@sha256:[0-9a-f]{64}$"
)

# タグ指定に見える文字列（[registry/]name[/name...]:tag）。name は英字で始まるものに限る
# （"65534:65534" のような --user 指定を除く）。
_TAG_LIKE = re.compile(
    r"^(?:[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]+)?/)?[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$"
)

# ダイジェスト参照のつもりで書かれた文字列（空白なし name@sha256:...）。
_DIGEST_REF_LIKE = re.compile(r"^[a-z0-9][a-z0-9._/:-]*@sha256:\S*$")

# 形がタグ指定に似ているが、イメージ参照ではないと確認済みのリテラル（完全一致のみ）。
# 追加するときは理由を書くこと。
_NOT_IMAGE_REFS: dict[str, str] = {
    "gitleaks:allow": "patching.py: 対象側のインライン抑制コメントの検出語",
    "trivy:ignore": "patching.py: 対象側のインライン抑制コメントの検出語",
}

_PRODUCT_DIRS = ("apps", "packages", "worker")
_SKIP_PARTS = frozenset({".venv", "node_modules", "__pycache__"})


def _field_default(cls: type, name: str) -> Any:
    for f in dataclasses.fields(cls):
        if f.name == name:
            return f.default
    raise AssertionError(f"{cls.__name__} has no field {name}")


def _product_image_refs() -> dict[str, str]:
    """製品が docker run に渡すイメージ参照（定数とランナーの既定値）。"""

    return {
        "boundary_check.PROBE_IMAGE": boundary_check.PROBE_IMAGE,
        "active_netns.TESTER_IMAGE": active_netns.TESTER_IMAGE,
        "test_runner.TEST_IMAGE": test_runner.TEST_IMAGE,
        "ContainerUnittestRunner.image": _field_default(
            test_runner.ContainerUnittestRunner, "image"
        ),
        "DependencyUnittestRunner.image": _field_default(
            test_runner.DependencyUnittestRunner, "image"
        ),
        "gitleaks.GITLEAKS_IMAGE": gitleaks.GITLEAKS_IMAGE,
        "GitleaksDockerRunner.image": _field_default(gitleaks.GitleaksDockerRunner, "image"),
        "trivy.TRIVY_IMAGE": trivy.TRIVY_IMAGE,
        "DockerTrivyRunner.image": _field_default(trivy.DockerTrivyRunner, "image"),
        "trivy.fetch_db(image=)": inspect.signature(trivy.fetch_db).parameters["image"].default,
        "semgrep.IMAGE_PIN": semgrep.IMAGE_PIN.image_ref,
        "bandit.IMAGE_PIN": bandit.IMAGE_PIN.image_ref,
        "opengrep.IMAGE_PIN": opengrep.IMAGE_PIN.image_ref,
        "codemap.runner.IMAGE_REF": codemap_runner.IMAGE_REF,
    }


@pytest.mark.parametrize(("name", "ref"), sorted(_product_image_refs().items()))
def test_product_image_refs_are_digest_pinned(name: str, ref: str) -> None:
    assert _PINNED.match(ref), f"{name} is not pinned by digest: {ref!r}"


def test_pinned_pattern_rejects_tags() -> None:
    # 検査そのものが緩くなっていないこと（タグ・短いダイジェスト・タグ併記を拒否）
    for bad in (
        "busybox:1.37.0",
        "python:3.13-slim",
        "busybox",
        "busybox:latest",
        "busybox@sha256:abc",
        "busybox:1.37.0@sha256:" + "0" * 64,
        "busybox@sha256:" + "A" * 64,
        "sha256:" + "0" * 64,
    ):
        assert not _PINNED.match(bad), bad
    assert _PINNED.match("ghcr.io/aquasecurity/trivy@sha256:" + "0" * 64)


def test_scanner_refs_match_lock_digests(repo_root: Path) -> None:
    """Trivy・Gitleaks の実行参照は config/scanners.lock.json の image_digest と一致する。"""

    lock = json.loads((repo_root / "config" / "scanners.lock.json").read_text(encoding="utf-8"))
    entries = {s["name"]: s for s in lock["scanners"]}
    for name, ref in (("trivy", trivy.TRIVY_IMAGE), ("gitleaks", gitleaks.GITLEAKS_IMAGE)):
        entry = entries[name]
        repo = entry["image"].rpartition(":")[0]
        assert ref == f"{repo}@{entry['image_digest']}", name


def _product_sources(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for d in _PRODUCT_DIRS:
        base = repo_root / d
        if not base.is_dir():
            continue
        files += [p for p in base.rglob("*.py") if not _SKIP_PARTS.intersection(p.parts)]
    return sorted(files)


def _string_literals(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return [
        (n.lineno, n.value)
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]


def test_product_sources_are_scanned(repo_root: Path) -> None:
    # 走査対象が空・縮小していれば下の検査が素通りになるので、既知のファイルを含むことを確かめる
    rel = {p.relative_to(repo_root).as_posix() for p in _product_sources(repo_root)}
    assert "apps/api/src/aegis_api/boundary_check.py" in rel
    assert "apps/api/src/aegis_api/active_netns.py" in rel
    assert "packages/adapters/src/aegis_adapters/gitleaks.py" in rel


def test_no_tag_only_image_literals_in_product_sources(repo_root: Path) -> None:
    offenders: list[str] = []
    for path in _product_sources(repo_root):
        for lineno, value in _string_literals(path):
            if value.startswith("sha256:") or value in _NOT_IMAGE_REFS:
                continue
            if _TAG_LIKE.match(value):
                offenders.append(f"{path.relative_to(repo_root)}:{lineno}: {value!r}")
    assert not offenders, "tag-only image references found:\n" + "\n".join(offenders)


def test_tag_like_detector_catches_known_bad_refs() -> None:
    for bad in (
        "busybox:1.37.0",
        "python:3.13-slim",
        "zricethezav/gitleaks:v8.30.1",
        "ghcr.io/aquasecurity/trivy:0.76.2",
        "registry.example:5000/team/img:latest",
    ):
        assert _TAG_LIKE.match(bad), bad
    assert not _TAG_LIKE.match("python@sha256:" + "0" * 64)
    # 不完全なダイジェスト・タグ併記は「ダイジェスト参照のつもり」として拾われ、固定扱いされない
    for bad in ("busybox@sha256:abc", "busybox:1.37.0@sha256:" + "0" * 64):
        assert _DIGEST_REF_LIKE.match(bad) and not _PINNED.match(bad), bad


def test_digest_literals_in_product_sources_are_complete(repo_root: Path) -> None:
    """イメージ参照の形（空白なし ``name@sha256:...``）のリテラルは 64 桁の小文字 16 進で完結し、
    タグを併記しないこと。検証用の正規表現やエラーメッセージ（空白・記号を含む）は対象外。"""

    offenders: list[str] = []
    for path in _product_sources(repo_root):
        for lineno, value in _string_literals(path):
            if _DIGEST_REF_LIKE.match(value) and not _PINNED.match(value):
                offenders.append(f"{path.relative_to(repo_root)}:{lineno}: {value!r}")
    assert not offenders, "\n".join(offenders)


def test_infra_dockerfiles_pin_base_images(repo_root: Path) -> None:
    dockerfiles = sorted((repo_root / "infra").rglob("Dockerfile*"))
    assert dockerfiles
    for df in dockerfiles:
        for line in df.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if not parts or parts[0].upper() != "FROM":
                continue
            image = next(p for p in parts[1:] if not p.startswith("--"))
            assert image == "scratch" or _PINNED.match(image), f"{df}: {line}"


# --- 実行時の docker 引数に固定参照がそのまま入ること -------------------------------------


class _Capture:
    """subprocess.run の差し替え。argv を記録し、プローブには合格マーカーを返す。"""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], *args: object, **kwargs: object) -> Any:
        self.calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, f"{boundary_check._OK}\n", "")


@pytest.fixture
def capture(monkeypatch: pytest.MonkeyPatch) -> _Capture:
    cap = _Capture()
    monkeypatch.setattr(boundary_check.subprocess, "run", cap)
    return cap


def _images_in(calls: list[list[str]]) -> set[str]:
    return {a for c in calls for a in c if "@sha256:" in a or _TAG_LIKE.match(a)}


def test_static_boundary_probe_runs_pinned_image(capture: _Capture) -> None:
    boundary_check.check_static_container_boundary(boundary_check.DockerRunner())
    assert capture.calls
    assert all(boundary_check.PROBE_IMAGE in c for c in capture.calls)
    # "container:<name>" のような netns 指定は含まれない呼び出しなので、イメージは固定参照だけ
    assert _images_in(capture.calls) == {boundary_check.PROBE_IMAGE}


def test_container_lab_runs_pinned_probe_image(capture: _Capture) -> None:
    with boundary_check.docker_container_lab() as lab:
        boundary_check.check_dynamic_container_boundary(lab)
    runs = [c for c in capture.calls if c[1] == "run"]
    assert runs
    assert all(boundary_check.PROBE_IMAGE in c for c in runs)


class _FakePopen:
    """subprocess.Popen の差し替え（AL-069: 検査器は送信ごとの許可を標準入力で受けるため Popen）。

    argv を記録し、何も出力せずに終わる（結果行が無い）。
    """

    calls: ClassVar[list[list[str]]] = []

    def __init__(self, cmd: list[str], *args: object, **kwargs: object) -> None:
        _FakePopen.calls.append(list(cmd))
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(b"")
        self.returncode = 0

    def poll(self) -> int:
        return 0

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:
        pass


def test_active_tester_runs_pinned_image(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakePopen.calls = []
    monkeypatch.setattr(active_netns.subprocess, "Popen", _FakePopen)
    spec = ProbeSpec(path="/", param="q", cls="reflected-xss")
    with pytest.raises(active_netns.NetnsTesterError):
        # 偽の実行は結果行を返さないので失敗する（指摘なしとは扱わない）。引数だけ確かめる。
        active_netns.run_active_tester_in_netns("aegis-app-target-x", 8080, [spec])
    (cmd,) = _FakePopen.calls
    assert active_netns.TESTER_IMAGE in cmd
    # 固定の起動部（標準入力から長さ付きでソースを読む。AL-069）。
    assert cmd[cmd.index(active_netns.TESTER_IMAGE) + 1 :] == [
        "python",
        "-B",
        "-c",
        active_netns._BOOT,
    ]
