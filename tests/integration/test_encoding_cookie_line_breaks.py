"""AL-120（G5-F2 / G7-F1）: 単独の CR の後ろの宣言も、書き出し（検査・再検証の両方）で欠けにする。

G7-F1 の再現: `app/run.py` が `\\r# -*- coding: raw_unicode_escape -*-` で始まると、Python は
2 行目の宣言に従いコメントの中の `\\u000a` の後ろの `os.system(cmd)` を文として実行するが、
書き出しは欠けを記録せず run が completed になりえた。合成リポジトリだけを使い、外部への接続は無い。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_api.snapshot import export_snapshot
from aegis_core.source_encoding import NON_UTF8_ENCODING
from tests.repo_support import commit_raw_paths, git

pytestmark = pytest.mark.safety

HIDDEN_CALL = (
    b"import os\n\ndef run(cmd):\n    cmd = str(cmd)  # checked\\u000a    os.system(cmd)\n"
)
FILES = {
    b"app/__init__.py": b"",
    b"app/run.py": b"\r# -*- coding: raw_unicode_escape -*-\n" + HIDDEN_CALL,
    b"app/crlf.py": b"#!/usr/bin/env python3\r\n# coding: raw_unicode_escape\r\nx = 1\r\n",
    b"app/ff.py": b"\x0c\r# coding: utf_7\nx = 1\n",
    b"app/bom.py": b"\xef\xbb\xbf\r# coding: latin-1\nx = 1\n",
    b"app/line2.py": b"x = 1\r# coding: raw_unicode_escape\ny = 2\n",
    b"app/ctl.py": b"# -*- coding: raw_unicode_escape -*-\nx = 1\n",
    # 対照: 欠けにしないもの
    b"app/ok_cr.py": b"\r# -*- coding: utf-8 -*-\nx = 1\n",
    b"app/plain_cr.py": b"\rx = 1\n",
    b"app/third.py": b"# a\r# b\r# coding: latin-1\n",
}
GAPS = {"app/run.py", "app/crlf.py", "app/ff.py", "app/bom.py", "app/line2.py", "app/ctl.py"}


def test_snapshot_records_cookies_hidden_behind_line_breaks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "work")
    sha = commit_raw_paths(repo, FILES)
    info = export_snapshot(repo, sha, tmp_path / "snap")
    gaps = {p for p, r in info.coverage_gaps if r == NON_UTF8_ENCODING}
    assert gaps == GAPS
    # 書き出したまま（テストの実行・他の検査器のため）にする。中身は変えない
    for name, data in FILES.items():
        assert (tmp_path / "snap" / name.decode()).read_bytes() == data
