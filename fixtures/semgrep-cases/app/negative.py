"""検出してはならない合成ケース（誤検出の回帰用。実行しない）。"""

import os
import subprocess

import yaml


def cases(args, stream):
    subprocess.run(args, check=True)
    subprocess.Popen(args, shell=False, stdout=subprocess.PIPE)
    yaml.safe_load(stream)
    yaml.load(stream, Loader=yaml.SafeLoader)
    yaml.load(stream, Loader=yaml.CSafeLoader)
    eval("1 + 1")


def literal_ok():
    os.system("uptime")
    os.popen("python3 setup.py").read()
