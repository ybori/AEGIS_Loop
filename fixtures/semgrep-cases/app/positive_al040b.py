"""AL-040 追加ルールの陽性ケース（合成。実行しない）。"""
import aiohttp_jinja2
import jinja2

UPLOAD_DIR = "/srv/uploads/"


def setup(app, loader):
    aiohttp_jinja2.setup(app, loader=loader, autoescape=False)
    return jinja2.Environment(loader=loader, autoescape=False)


def save_file(filename, text):
    with open(UPLOAD_DIR + filename, "w") as f:
        f.write(text)


def dynamic_import(name):
    return getattr(__import__("o" "s"), name)
