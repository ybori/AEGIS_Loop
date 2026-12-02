"""危険な呼び出し（3 つ目のファイル）。AL-088 の合成フィクスチャ。実行しない。"""

import subprocess


def execute_shell(command):  # MARK:execute-shell
    return subprocess.check_output(command, shell=True)  # MARK:sink-command
