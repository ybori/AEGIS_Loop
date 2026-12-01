"""合成フィクスチャ: 既知の指摘を含む（実データなし）。"""

import subprocess


def run_export(name):
    cmd = f"tar czf /tmp/{name}.tgz data/"
    return subprocess.call(cmd, shell=True)  # 期待指摘: subprocess shell=True
