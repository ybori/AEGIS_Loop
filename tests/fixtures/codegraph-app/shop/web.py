"""入口（Flask のルート）。AL-088 のコードのグラフの合成フィクスチャ。実行しない。"""

import shlex

from flask import Flask, request
from flask_login import current_user, login_required

from shop import helpers
from shop.plugins import dispatch

app = Flask(__name__)


@app.route("/report")
def report():  # MARK:report
    name = request.args.get("name")  # MARK:report-source
    cmd = helpers.build_command(name)
    return helpers.run_report(cmd)  # MARK:report-call


@app.route("/report-quoted")
def report_quoted():  # MARK:report-quoted
    name = shlex.quote(request.args.get("name"))
    return helpers.run_report(name)


@app.route("/label")
def label():  # MARK:label
    text = request.args.get("text")
    return helpers.run_fixed(text)


@app.route("/greet/<user>")
def greet(user):  # MARK:greet
    return helpers.greeting(user)


@app.route("/lookup")
def lookup_view():  # MARK:lookup-view
    return helpers.lookup(request.args["name"])


@app.route("/plugin")
def plugin():  # MARK:plugin
    action = request.args.get("action")
    payload = request.form["payload"]
    return dispatch.call_plugin(action, payload)


@app.route("/admin")
@login_required
def admin():  # MARK:admin
    if not current_user.is_authenticated:
        return "no"
    return helpers.greeting("admin")
