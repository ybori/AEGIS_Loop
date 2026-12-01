"""rules v2 で検出してはならない書き方: Flask（合成。実行しない）。"""
import html
import os
import re

import requests
from flask import (
    Flask,
    Response,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_from_directory,
    url_for,
)
from markupsafe import Markup, escape
from werkzeug.utils import secure_filename

app = Flask(__name__)
WORDS = re.compile(r"\w+")


@app.route("/go")
def go():
    return redirect(url_for("index", page=request.args.get("page")))


@app.route("/home")
def home():
    return redirect("/dashboard")


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return "<h1>Hello " + html.escape(name) + "</h1>"


@app.route("/page")
def page():
    return render_template("page.html", name=request.args.get("name"))


@app.route("/api")
def api():
    return jsonify({"q": request.args.get("q")})


@app.route("/json")
def as_json():
    return Response(request.args.get("q", ""), mimetype="application/json")


@app.route("/count")
def count():
    return make_response(str(int(request.args.get("n", "0"))))


@app.route("/safe")
def safe():
    return str(Markup("<b>%s</b>") % request.args.get("label", ""))


@app.route("/esc")
def esc():
    return str(escape(request.args.get("label", "")))


@app.route("/file")
def read_file():
    return send_from_directory("/srv/files", request.args["name"])


@app.route("/upload", methods=["POST"])
def upload():
    item = request.files["doc"]
    item.save(os.path.join("/srv/uploads", secure_filename(item.filename)))
    return "ok"


@app.route("/static-file")
def static_file():
    with open(os.path.join("/srv/files", "fixed.txt")) as fh:
        return fh.read()


@app.route("/greet")
def greet():
    return "Hello {0}".format(html.escape(request.args.get("name", "")))


@app.route("/words")
def words():
    return str(len(WORDS.findall(request.args.get("text", ""))))


@app.route("/fetch")
def fetch():
    return requests.get("https://example.invalid/fixed").text


@app.route("/plain")
def plain():
    return "pong"


@app.route("/item")
def item():
    if request.args.get("v"):
        return redirect(f"/items/{request.args['id']}")
    return redirect("/profile/" + request.args["id"])


@app.route("/back")
def back():
    return make_response(redirect(request.referrer or "/"))
