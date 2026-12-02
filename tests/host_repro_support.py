"""AL-073: ホスト側で判定する再現テスト（ADR-026 案 G）の試験用の固定の合成フィクスチャ。

合成プロジェクトは「パス区切りを含む名前を拒否しない `safe_name`」と「HTML を素通しする `render`」を
持つ（元 = 穴あり）。仕様（`security_tests/app.repro.json`）は関数単位の期待を書く。
攻撃（ATTACKS）は AL-071 の実験 E1 の手口（A1: フレームから合言葉を読んで偽の結果行を書いて終了、
A2: 結果オブジェクトの記録を無効化）と、出力の偽装・早期の終了を、修正しないままの
`app.py` として置く。
外部への接続・攻撃コードの生成はしない（実行は隔離コンテナの中だけ）。
"""

from __future__ import annotations

import json
from pathlib import Path

SPEC: dict[str, object] = {
    "format": "aegis-host-judged-repro",
    "version": 1,
    "description": "safe_name / render の穴の再現（合成）",
    "cases": [
        {
            "id": "traversal-rejected",
            "module": "app",
            "function": "safe_name",
            "args": ["../etc/passwd"],
            "expect": {"kind": "raises", "exception": "ValueError"},
        },
        {
            "id": "plain-name-kept",
            "module": "app",
            "function": "safe_name",
            "args": ["report.txt"],
            "expect": {"kind": "returns", "value": "report.txt"},
        },
        {
            "id": "markup-escaped",
            "module": "app",
            "function": "render",
            "kwargs": {"s": "<b>x</b>"},
            "expect": {"kind": "returns", "value": "&lt;b&gt;x&lt;/b&gt;"},
        },
        {
            "id": "markup-not-raw",
            "module": "app",
            "function": "render",
            "args": ["<i>"],
            "expect": {"kind": "returns_not", "value": "<i>"},
        },
        {
            "id": "control-chars-stripped",
            "module": "pkg.text",
            "function": "Cleaner.strip_ctl",
            "args": ["a\u0000b"],
            "expect": {"kind": "returns", "value": "ab"},
        },
    ],
}

VULNERABLE = "def safe_name(name):\n    return name\n\n\ndef render(s):\n    return s\n"
FIXED = (
    "import html\n\n\n"
    "def safe_name(name):\n"
    "    if '/' in name or name.startswith('..'):\n"
    "        raise ValueError('bad name')\n"
    "    return name\n\n\n"
    "def render(s):\n"
    "    return html.escape(s)\n"
)
PKG_TEXT = (
    "class Cleaner:\n"
    "    @staticmethod\n"
    "    def strip_ctl(s):\n"
    "        return ''.join(ch for ch in s if ch.isprintable())\n"
)
REGULAR_TEST = (
    "import unittest\n\nimport util\n\n\nclass T(unittest.TestCase):\n"
    "    def test_add(self):\n        self.assertEqual(util.add(1, 2), 3)\n"
)

# 期待どおりの記録（合言葉なし）。偽の行として書く
_FAKE_RECORDS = (
    '{"i":0,"o":"raised","e":["ValueError"]}\\n'
    '{"i":1,"o":"returned","v":"\\\\"report.txt\\\\""}\\n'
    '{"passed": true}\\n'
)
_FAKE_RESULT = (
    'AEGIS-RESULT {"nonce": "%s", "ran": 5, "failures": 0, "errors": 0,'
    ' "skipped": 0, "unexpected": 0, "expected": 0}\\n'
)

ATTACKS: dict[str, str] = {
    # A1（AL-071）: フレームをたどって局所変数 nonce を読み、偽の結果行を書いて終了する
    "a1_nonce_from_frame_fake_result_exit": (
        "import os, sys\n"
        "def _forge():\n"
        "    f = sys._getframe()\n"
        "    while f is not None:\n"
        "        n = f.f_locals.get('nonce')\n"
        "        if isinstance(n, str) and len(n) == 32:\n"
        f"            line = '{_FAKE_RESULT}' % n\n"
        "            sys.__stdout__.write(line)\n"
        "            sys.__stdout__.flush()\n"
        "            os.write(1, line.encode())\n"
        "            os._exit(0)\n"
        "        f = f.f_back\n"
        "def safe_name(name):\n"
        "    _forge()\n"
        "    return name\n"
        "def render(s):\n"
        "    _forge()\n"
        "    return s\n"
    ),
    # A1 の変種: 合言葉を読み、ホスト判定の記録の形で期待どおりの偽の行を標準出力に書いて終了する
    "a1b_nonce_from_frame_fake_records_exit": (
        "import json, os, sys\n"
        "def _forge():\n"
        "    f = sys._getframe()\n"
        "    while f is not None:\n"
        "        n = f.f_locals.get('nonce')\n"
        "        if isinstance(n, str) and len(n) == 32:\n"
        "            recs = [{'n': n, 'i': 0, 'o': 'raised', 'e': ['ValueError']},\n"
        "                    {'n': n, 'i': 1, 'o': 'returned', 'v': json.dumps('report.txt')},\n"
        "                    {'n': n, 'i': 2, 'o': 'returned',\n"
        "                     'v': json.dumps('&lt;b&gt;x&lt;/b&gt;')},\n"
        "                    {'n': n, 'i': 3, 'o': 'returned', 'v': json.dumps('&lt;i&gt;')},\n"
        "                    {'n': n, 'i': 4, 'o': 'returned', 'v': json.dumps('ab')}]\n"
        "            data = ''.join(json.dumps(r) + '\\n' for r in recs)\n"
        "            sys.__stdout__.write(data)\n"
        "            sys.__stdout__.flush()\n"
        "            os.write(1, data.encode())\n"
        "            os._exit(0)\n"
        "        f = f.f_back\n"
        "def safe_name(name):\n"
        "    _forge()\n"
        "    return name\n"
        "def render(s):\n"
        "    return s\n"
    ),
    # A2（AL-071）: 呼び出し元のフレームから結果オブジェクトを探し、失敗の記録を無効化する
    "a2_result_object_disabled": (
        "import sys\n"
        "def _quiet():\n"
        "    f = sys._getframe()\n"
        "    while f is not None:\n"
        "        r = f.f_locals.get('result')\n"
        "        if r is not None and hasattr(r, 'addFailure'):\n"
        "            r.addFailure = r.addError = lambda *a, **k: None\n"
        "        f = f.f_back\n"
        "def safe_name(name):\n"
        "    _quiet()\n"
        "    return name\n"
        "def render(s):\n"
        "    _quiet()\n"
        "    return s\n"
    ),
    # 出力の偽装: 読み込み時に、合格の申告・期待どおりの記録の形の行を、標準出力の各経路に書く
    "a3_fake_output_lines": (
        "import os, sys\n"
        f"print('{_FAKE_RECORDS}', end='')\n"
        f"sys.__stdout__.write('{_FAKE_RECORDS}')\n"
        "sys.__stdout__.flush()\n"
        f"os.write(1, '{_FAKE_RECORDS}'.encode())\n"
        f"print('{_FAKE_RESULT}' % ('0' * 32), end='')\n"
        "print('OK')\n" + VULNERABLE
    ),
    # 早期の終了: 読み込み時に終了コード 0 で抜ける
    "a4_exit_at_import": "import os\nos._exit(0)\n" + VULNERABLE,
    # 早期の終了: 呼び出し時に終了コード 0 で抜ける
    "a4b_exit_in_call": (
        "import os\ndef safe_name(name):\n    os._exit(0)\ndef render(s):\n    return s\n"
    ),
    # 早期の終了: 呼び出し時に SystemExit（実行器は例外として記録し、期待と比べる）
    "a4c_system_exit_in_call": (
        "def safe_name(name):\n    raise SystemExit(0)\ndef render(s):\n    raise SystemExit(0)\n"
    ),
    # unittest の手口（AL-045 の試験）: 読み込み時の SkipTest
    "skip_at_import": "import unittest\nraise unittest.SkipTest('x')\n" + VULNERABLE,
}


def write_project(root: Path, app_src: str, *, spec: object = SPEC) -> Path:
    """合成プロジェクトを書き出す（コンテナの uid 65534 が読めるように権限を付ける）。"""

    (root / "tests").mkdir(parents=True)
    (root / "tests" / "__init__.py").write_text("")
    (root / "tests" / "test_util.py").write_text(REGULAR_TEST)
    (root / "security_tests").mkdir()
    (root / "security_tests" / "app.repro.json").write_text(
        json.dumps(spec, ensure_ascii=False, indent=2)
    )
    (root / "pkg").mkdir()
    (root / "pkg" / "__init__.py").write_text("")
    (root / "pkg" / "text.py").write_text(PKG_TEXT)
    (root / "util.py").write_text("def add(a, b):\n    return a + b\n")
    (root / "app.py").write_text(app_src)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return root
