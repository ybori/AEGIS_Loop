#!/usr/bin/env python3
"""合成リポジトリで静的検査の所要時間を計測する（AL-029 / NFR09, T21）。

実測値のみを記録する。環境（OS・CPU・Docker 版）と各検査の所要を JSON に残す。
隔離コンテナ越しに Semgrep/Gitleaks を実行（Docker 必須。無ければ skip）。
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "adapters" / "src"))
sys.path.insert(0, str(ROOT / "packages" / "core" / "src"))


def generate_repo(target: Path, files: int, lines_per_file: int) -> int:
    target.mkdir(parents=True, exist_ok=True)
    total = 0
    for i in range(files):
        body = ["import os", "", f"def f_{i}(x):"]
        for j in range(lines_per_file):
            body.append(f"    y{j} = x + {j}  # synthetic line")
        if i % 20 == 0:
            body.append("    import subprocess")
            body.append("    subprocess.call('echo ' + str(x), shell=True)  # finding")
        text = "\n".join(body) + "\n"
        (target / f"mod_{i}.py").write_text(text, encoding="utf-8")
        total += text.count("\n")
    return total


def docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return (
            subprocess.run(
                ["docker", "info"], capture_output=True, timeout=10, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


def main() -> int:
    from aegis_adapters.base import ScanRequest
    from aegis_adapters.gitleaks import GitleaksScanner
    from aegis_adapters.semgrep import SemgrepScanner

    target_lines = int(sys.argv[1]) if len(sys.argv) > 1 else 10000
    files = max(1, target_lines // 100)
    repo = ROOT / "fixtures" / "perf" / "synthetic"
    if repo.exists():
        shutil.rmtree(repo)
    actual_lines = generate_repo(repo, files, 98)

    result: dict[str, object] = {
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count": __import__("os").cpu_count(),
        },
        "repo": {"files": files, "lines": actual_lines},
        "scanners": {},
    }
    if not docker_ready():
        result["note"] = "docker unavailable; scan not executed"
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    req = ScanRequest(snapshot_dir=repo, profile="python-static-v1", project_id="perf")
    for name, scanner in (("semgrep", SemgrepScanner()), ("gitleaks", GitleaksScanner())):
        t0 = time.monotonic()
        try:
            r = scanner.scan(req)
            elapsed = time.monotonic() - t0
            result["scanners"][name] = {  # type: ignore[index]
                "status": r.status.value,
                "observations": len(r.observations),
                "seconds": round(elapsed, 2),
            }
        except Exception as exc:
            result["scanners"][name] = {"error": type(exc).__name__}  # type: ignore[index]
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
