# 合成フィクスチャ（ADR-019）。Flask の入口から別ファイルの補助関数へ渡す流れ。実行しない。
from flask import Flask, request, url_for

from app import helpers
from app.helpers import calc as compute

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return helpers.run_cmd("ping -c 1 " + host)


@app.route("/calc")
def calc_view():
    return str(compute(request.form["expr"]))


@app.route("/doc/<name>")
def doc(name):
    return helpers.read_doc(name)


@app.route("/doc-safe/<name>")
def doc_safe(name):
    return helpers.read_doc_basename(name)


@app.get("/fetch")
def fetch_view():
    return helpers.fetch(request.args["url"])


@app.route("/next")
def next_view():
    return helpers.go(request.args.get("next", "/"))


@app.route("/quoted")
def quoted_view():
    return str(helpers.run_quoted(request.args["d"]))


@app.route("/uptime")
def uptime_view():
    return helpers.run_cmd("uptime")


@app.route("/item")
def item_view():
    return str(helpers.by_id(None, request.args["id"]))


@app.route("/count")
def count_view():
    n = int(request.args.get("n", "1"))
    return helpers.run_cmd("seq %d" % n)


@app.route("/user/<name>")
def user_redirect(name):
    return helpers.go(url_for("doc", name=name))
