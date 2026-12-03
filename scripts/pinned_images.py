"""AL-115: 実 Docker の安全試験が使う固定イメージ（ダイジェスト参照）を列挙し、CI で事前に取得する。

参照は製品の定数（実際に ``docker run`` に渡す値）から読む。ここに値を書き写さない。
Semgrep・Gitleaks・Trivy の定数は config/scanners.lock.json と一致することを
tests/unit/test_image_pinning.py が確かめる。

ローカルで作るイメージ（``aegis-local/``: Bandit・Opengrep）はレジストリに無いため含めない。
これらの実 Docker 試験は safety ではない（理由は docs/evidence/AL-115-ci-safety-gate.md）。

使い方: ``uv run python -I scripts/pinned_images.py``（参照を 1 行ずつ表示）。
.github/workflows/ci.yml はこの出力の各行を ``docker pull <name>@sha256:<64 hex>`` で取得する
（タグは使わない）。形が固定参照でないものが混ざっていれば何も表示せずに失敗する。
"""

from __future__ import annotations

import re
import sys

from aegis_adapters import gitleaks, semgrep, trivy
from aegis_adapters.codemap import runner as codemap_runner
from aegis_api import active_netns, boundary_check, test_runner

# repo@sha256:<64 hex>（tests/unit/test_image_pinning.py の _PINNED と同じ形。タグ併記は認めない）
_PINNED = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*@sha256:[0-9a-f]{64}$"
)
_LOCAL_PREFIX = "aegis-local/"


def pinned_images() -> list[str]:
    """レジストリから取得できる固定参照（重複なし・整列済み）。"""

    refs = {
        boundary_check.PROBE_IMAGE,
        active_netns.TESTER_IMAGE,
        test_runner.TEST_IMAGE,
        semgrep.IMAGE_PIN.image_ref,
        codemap_runner.IMAGE_REF,
        gitleaks.GITLEAKS_IMAGE,
        trivy.TRIVY_IMAGE,
    }
    bad = sorted(r for r in refs if not _PINNED.fullmatch(r) or r.startswith(_LOCAL_PREFIX))
    if bad:
        raise ValueError(f"not a pullable digest reference: {bad}")
    return sorted(refs)


def main(argv: list[str]) -> int:
    if argv:
        print("usage: pinned_images.py", file=sys.stderr)
        return 2
    print("\n".join(pinned_images()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
