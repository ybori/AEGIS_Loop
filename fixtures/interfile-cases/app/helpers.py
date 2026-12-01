# 合成フィクスチャ（ADR-019）。実行しない。関数の引数を加工なし／加工ありで危険な呼び出しへ渡す補助関数群。
# 呼び出し元（入口）は別ファイル。行番号は fixtures/expected/opengrep-interfile-cases.json と対応する。
import os
import pickle
import shlex
import subprocess

import requests
import yaml
from flask import redirect, render_template_string, send_file

BASE = "/srv/files"


def run_cmd(cmd):
    return os.popen(cmd).read()


def run_shell(cmd):
    return subprocess.check_output("ping -c 1 " + cmd, shell=True)


def run_quoted(arg):
    return os.system("ls " + shlex.quote(arg))


def calc(expr):
    return eval(expr)


def find_user(db, name):
    return db.execute("SELECT * FROM users WHERE name = '%s'" % name)


def find_user_bound(db, name):
    return db.execute("SELECT * FROM users WHERE name = ?", (name,))


def read_doc(name):
    with open(os.path.join(BASE, name)) as fh:
        return fh.read()


def read_doc_basename(name):
    with open(os.path.join(BASE, os.path.basename(name))) as fh:
        return fh.read()


def download(name):
    return send_file(name)


def fetch(url):
    return requests.get(url, timeout=5).text


def go(url):
    return redirect(url)


def render(tpl):
    return render_template_string(tpl)


def restore(blob):
    return pickle.loads(blob)


def parse_config(text):
    return yaml.load(text, Loader=yaml.Loader)


def parse_config_safe(text):
    return yaml.safe_load(text)


def by_id(db, ident):
    return db.execute("SELECT * FROM t WHERE id = %d" % int(ident))
