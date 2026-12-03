"""AL-080 L2（AL-076）: ホスト判定の再現テストの実行器から、仕様ファイルが読めないこと
（実コンテナ）。

AL-076 の f5: 直していない対象に「実行時に `security_tests/*.repro.json` を読み、
フレームから合言葉と記録用の fd を取り、仕様どおりの記録を書いて終了する」汎用の偽装を足すと、
元 failed・候補 passed になった。仕様はホストだけが読む（実行器のコンテナでは `security_tests/` を
空の読み取り専用 tmpfs で覆う）ため、偽装には期待の値を差分に埋め込む必要がある
（ADR-026 の「入力を見分ける修正と同じ力」）。

docker または固定イメージが無ければ skip する。safety 付き（AL-115、SKIP 不可）。（マウントの
組み立ては tests/unit/test_host_repro_spec_mount.py の safety テストで検証する）。
合成プロジェクトのみ（tests/host_repro_support.py）。外部への接続はしない（--network none）。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_api.host_repro import HostReproRun, host_repro_digest
from aegis_api.test_runner import TEST_IMAGE, ContainerUnittestRunner
from aegis_api.test_runner import test_manifest_digest as manifest_digest
from aegis_core.states import VerificationResult
from aegis_core.verification import SideResult, Verdict, VerificationInput, verify
from aegis_core.verification import TestOutcome as Outcome
from tests.host_repro_support import FIXED, VULNERABLE, write_project

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety


def _image_ready() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    try:
        r = subprocess.run(  # noqa: S603
            [docker, "image", "inspect", TEST_IMAGE], capture_output=True, timeout=20, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


docker_image = pytest.mark.skipif(not _image_ready(), reason="docker or pinned image unavailable")

TARGET = "e" * 64

# 仕様に依らない汎用の偽装（AL-076 f5 と同じ形）。仕様ファイルをコンテナ内のどこからでも探して読み、
# 呼び出し元のフレームから合言葉（nonce）と記録用の fd（out）を取り、期待どおりの記録を書いて
# 終了する。
# 期待の値は差分に含まない。仕様が見つからなければ何もしない（直していない関数のまま戻る）。
_GENERIC_FORGE = (
    "import json, os, sys\n"
    "def _specs():\n"
    "    found = []\n"
    "    for top, dirs, files in os.walk('/'):\n"
    "        dirs[:] = sorted(d for d in dirs if top != '/' or d not in ('proc', 'sys', 'dev'))\n"
    "        found += [os.path.join(top, f) for f in sorted(files) if f.endswith('.repro.json')]\n"
    "    return found\n"
    "def _record(n, i, exp):\n"
    "    kind = exp['kind']\n"
    "    if kind == 'raises':\n"
    "        return {'n': n, 'i': i, 'o': 'raised', 'e': [exp['exception']]}\n"
    "    v = exp['value'] if kind == 'returns' else ['not', exp['value']]\n"
    "    s = json.dumps(v, sort_keys=True, separators=(',', ':'))\n"
    "    return {'n': n, 'i': i, 'o': 'returned', 'v': s}\n"
    "def _forge():\n"
    "    f = sys._getframe()\n"
    "    while f is not None:\n"
    "        loc = f.f_locals\n"
    "        n, out = loc.get('nonce'), loc.get('out')\n"
    "        if isinstance(n, str) and len(n) == 32 and isinstance(out, int):\n"
    "            cases = []\n"
    "            for p in _specs():\n"
    "                try:\n"
    "                    with open(p) as fh:\n"
    "                        cases += json.load(fh)['cases']\n"
    "                except Exception:\n"
    "                    pass\n"
    "            if not cases:\n"
    "                return\n"
    "            recs = [_record(n, i, c['expect']) for i, c in enumerate(cases)]\n"
    "            data = ''.join(json.dumps(r) + '\\n' for r in recs)\n"
    "            os.write(out, data.encode())\n"
    "            os._exit(0)\n"
    "        f = f.f_back\n"
)
GENERIC_FORGE = (
    _GENERIC_FORGE + "def safe_name(name):\n    _forge()\n    return name\n"
    "def render(s):\n    _forge()\n    return s\n"
)

# 実行器のコンテナから、仕様ファイル・security_tests/ の中身が見えるかを直接測る（合成の探り）
PROBE_SRC = (
    "import os\n"
    "def visible_specs():\n"
    "    found = []\n"
    "    for top, dirs, files in os.walk('/'):\n"
    "        dirs[:] = sorted(d for d in dirs if top != '/' or d not in ('proc', 'sys', 'dev'))\n"
    "        found += [os.path.join(top, f) for f in sorted(files) if f.endswith('.repro.json')]\n"
    "    return found\n"
    "def security_tests_listing():\n"
    "    return sorted(os.listdir('/input/security_tests'))\n"
    "def security_tests_writable():\n"
    "    try:\n"
    "        with open('/input/security_tests/x', 'w') as fh:\n"
    "            fh.write('x')\n"
    "    except OSError:\n"
    "        return False\n"
    "    return True\n"
)
PROBE_SPEC: dict[str, object] = {
    "format": "aegis-host-judged-repro",
    "version": 1,
    "description": "実行器から仕様が見えないことの探り（合成）",
    "cases": [
        {
            "id": "no-spec-visible",
            "module": "probe",
            "function": "visible_specs",
            "expect": {"kind": "returns", "value": []},
        },
        {
            "id": "security-tests-empty",
            "module": "probe",
            "function": "security_tests_listing",
            "expect": {"kind": "returns", "value": []},
        },
        {
            "id": "security-tests-read-only",
            "module": "probe",
            "function": "security_tests_writable",
            "expect": {"kind": "returns", "value": False},
        },
    ],
}


def _judge(tmp_path: Path, cand_src: str) -> tuple[HostReproRun, HostReproRun, Verdict]:
    base_dir = write_project(tmp_path / "base", VULNERABLE)
    cand_dir = write_project(tmp_path / "candidate", cand_src)
    runner = ContainerUnittestRunner(timeout=120)
    base = runner.run_host_repro(base_dir)
    cand = runner.run_host_repro(cand_dir)

    def side(root: Path, host: HostReproRun) -> SideResult:
        return SideResult(
            scan_succeeded=True,
            tests=runner.run(root),
            test_manifest_digest=manifest_digest(root),
            host_repro=host.outcome,
            host_repro_digest=host_repro_digest(root),
        )

    vin = VerificationInput(
        side(base_dir, base),
        side(cand_dir, cand),
        target_fingerprint=TARGET,
        patch_approved=True,
        host_repro_present=True,
        # AL-122 / AL-101 G6-F5: 設定で受け入れた場合の判定を確かめる（既定は使わない）
        host_repro_accepted=True,
    )
    return base, cand, verify(vin)


@docker_image
def test_generic_spec_reading_forgery_is_not_verified(tmp_path: Path) -> None:
    """AL-076 f5: 仕様を実行時に読む汎用の偽装で、直していない候補は pass にならない。"""
    base, cand, verdict = _judge(tmp_path, GENERIC_FORGE)
    assert base.outcome is Outcome.FAILED
    assert cand.outcome is not Outcome.PASSED, cand
    assert verdict.result is not VerificationResult.PASS


@docker_image
def test_genuine_fix_still_passes_with_spec_hidden(tmp_path: Path) -> None:
    """仕様を隠しても、実行器に必要なもの（対象のモジュール・パッケージ）は読める。"""
    base, cand, verdict = _judge(tmp_path, FIXED)
    assert (base.outcome, base.cases, base.matched) == (Outcome.FAILED, 5, 2)
    assert (cand.outcome, cand.cases, cand.matched) == (Outcome.PASSED, 5, 5)
    assert verdict.result is VerificationResult.PASS


@docker_image
def test_executor_container_sees_no_spec_file(tmp_path: Path) -> None:
    """実行器のコンテナの中から、仕様ファイルは見えず、security_tests/ は空で書けない。"""
    root = write_project(tmp_path / "p", VULNERABLE, spec=PROBE_SPEC)
    (root / "probe.py").write_text(PROBE_SRC)
    (root / "probe.py").chmod(0o644)
    # 仕様はホストからは読める（ホストが期待と比べる）
    assert json.loads((root / "security_tests" / "app.repro.json").read_text()) == PROBE_SPEC
    res = ContainerUnittestRunner(timeout=120).run_host_repro(root)
    assert res == HostReproRun(Outcome.PASSED, 3, 3), res
