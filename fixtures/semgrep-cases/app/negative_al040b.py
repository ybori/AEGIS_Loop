"""AL-040 追加ルールで検出してはならない書き方（合成。実行しない）。"""
import os

import jinja2

UPLOAD_DIR = "/srv/uploads/"


def setup(loader):
    return jinja2.Environment(loader=loader, autoescape=jinja2.select_autoescape())


def save_file(filename, text):
    safe = os.path.basename(filename)
    with open(os.path.join(UPLOAD_DIR, safe), "w") as f:
        f.write(text)
