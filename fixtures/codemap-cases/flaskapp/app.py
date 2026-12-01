from flask import Flask, redirect, request

from flaskapp import utils
from flaskapp.utils import fetch as get_remote

app = Flask(__name__)


@app.route("/ping")
def ping():  # MARK:ping
    host = request.args.get("host", "")
    return utils.run_ping(host)  # MARK:ping-call


@app.get("/fetch")
def fetch_view():  # MARK:fetch-view
    return get_remote(request.args["u"])


@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))  # MARK:redirect


def create_app():
    inner = Flask("inner")

    @inner.route("/inner")
    def inner_view():  # MARK:inner-view
        return utils.run_ping("x")

    return inner


def not_an_entry(x):
    return x + 1
