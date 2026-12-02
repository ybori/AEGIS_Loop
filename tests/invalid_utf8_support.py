"""AL-077: 不正な UTF-8 を書く docker の代役（試験用の固定の合成フィクスチャ）。

代役は呼び出しを記録するシェルスクリプト。``run`` は標準入力の 1 行目を ``$nonce`` に読み、
与えた本体（固定の printf）を実行する。``kill`` / ``rm -f`` は 0、``container inspect`` は
「No such container」で 1（消えている）。外部への接続・対象のコードの実行はしない。
"""

from __future__ import annotations

import re
from pathlib import Path

_NAME = re.compile(r"aegis-[a-z][a-z0-9-]*-[0-9a-f]{32}")
_SEP = "\x1f"
_END = "\x1e"

# 合言葉付きの正しい結果行（全件合格・1 件実行）。代役は標準入力の合言葉をそのまま入れる。
RESULT = (
    'printf \'AEGIS-RESULT {"nonce": "%s", "ran": 1, "failures": 0, "errors": 0, '
    '"skipped": 0, "unexpected": 0, "expected": 0}\\n\' "$nonce"'
)
FAILED_RESULT = RESULT.replace('"failures": 0', '"failures": 1')

# 不正なバイトの書き方（printf の 8 進表記）。どれも正しい結果行は 1 行だけ出す。
INVALID_MODES = {
    # 結果行の前の行に不正なバイト
    "before": "printf '\\377\\376 noise\\n'\n  " + RESULT,
    # 結果行の後に不正なバイト
    "after": RESULT + "\n  printf '\\377\\376\\n'",
    # 結果行と同じ行の頭に不正なバイト（改行なし）
    "same_line": "printf '\\377\\376'\n  " + RESULT,
    # 途中で切れた多バイト文字（日本語の 1 文字目の先頭 2 バイト）の直後に結果行
    "truncated_multibyte": "printf '\\343\\201'\n  " + RESULT,
    # 結果行の中（合言葉の直後）に不正なバイト
    "inside_line": RESULT.replace('"%s"', '"%s\\377"'),
    # 標準出力は正しく、標準エラーにだけ不正なバイト
    "stderr_only": RESULT + "\n  printf '\\377\\376\\n' >&2",
}
CONTROL_MODES = {
    "valid": RESULT,
    "valid_failed": FAILED_RESULT,
    # 正しい UTF-8（日本語）は従来どおり読める
    "valid_utf8_text": "printf '\\346\\227\\245\\346\\234\\254\\350\\252\\236\\n'\n  " + RESULT,
}


class FakeDocker:
    """docker の代役。``run`` は標準入力の 1 行目（合言葉）を読んで ``body`` を実行する。

    ``kill`` / ``rm -f`` は 0、``container inspect`` は「No such container」で 1（消えている）。
    呼び出しごとの引数を記録する。
    """

    def __init__(self, tmp_path: Path, body: str) -> None:
        self.log = tmp_path / "docker-calls.log"
        self.path = tmp_path / "fake-docker"
        self.path.write_text(
            "#!/bin/sh\n"
            f'{{ for a in "$@"; do printf "%s{_SEP}" "$a"; done; printf "{_END}"; }}'
            f' >> "{self.log}"\n'
            'for a in "$@"; do last="$a"; done\n'
            'case "$1" in\n'
            f"  run)\n  read -r nonce\n  {body}\n  exit 0\n  ;;\n"
            "  kill) exit 0;;\n"
            '  rm) [ "$2" = "-f" ] && exit 0; exit 1;;\n'
            '  container) [ "$2" = inspect ] || exit 1\n'
            '  echo "Error response from daemon: No such container: $last" >&2; exit 1\n'
            "  ;;\n"
            "esac\nexit 2\n",
            encoding="utf-8",
        )
        self.path.chmod(0o755)

    @property
    def binary(self) -> str:
        return str(self.path)

    def calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        return [
            rec.rstrip(_SEP).split(_SEP)
            for rec in self.log.read_text(encoding="utf-8").split(_END)
            if rec
        ]

    def started_name(self) -> str:
        run = self.calls()[0]
        assert run[:3] == ["run", "--rm", "--name"]
        assert _NAME.fullmatch(run[3]), run[3]
        return run[3]

    def assert_cleaned(self, name: str) -> None:
        """起動のあと、同じ名前で kill → rm -f → 残っていないことの確認、だけが呼ばれた。"""

        assert self.calls()[1:] == [
            ["kill", name],
            ["rm", "-f", name],
            ["container", "inspect", "--format", "{{.State.Status}}", name],
        ]
