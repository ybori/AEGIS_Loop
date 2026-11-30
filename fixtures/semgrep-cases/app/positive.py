"""検出すべき合成ケース（AEGIS の Semgrep ルール回帰用。実行しない）。行番号はテストで参照。"""

import os
import pickle
import subprocess

import yaml


def cases(cmd, data, stream, expr):
    subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE)  # shell=True が末尾でない
    subprocess.run(cmd, check=True, shell=True, text=True)
    os.system(cmd)
    yaml.load(stream, Loader=yaml.Loader)
    yaml.load(stream, Loader=yaml.UnsafeLoader)
    yaml.unsafe_load(stream)
    pickle.loads(data)
    eval(expr)
    exec(expr, {})
    yaml.load(stream)
