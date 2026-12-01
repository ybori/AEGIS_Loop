"""rules v2 の陽性ケース: Flask（合成。実行しない）。"""
import os
import urllib.request

import ldap
import requests
from flask import Flask, Response, make_response, redirect, request, send_file
from lxml import etree
from markupsafe import Markup

app = Flask(__name__)


@app.route("/go")
def go():
    return redirect(request.args.get("next"))


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return "<h1>Hello " + name + "</h1>"


@app.route("/echo")
def echo():
    return make_response(request.form["msg"])


@app.route("/raw")
def raw():
    return Response(f"<p>{request.args['q']}</p>")


@app.route("/file")
def read_file():
    with open(os.path.join("/srv/files", request.args["name"])) as fh:
        return fh.read()


@app.route("/download")
def download():
    return send_file(request.args.get("path"))


@app.route("/upload", methods=["POST"])
def upload():
    item = request.files["doc"]
    item.save(os.path.join("/srv/uploads", item.filename))
    return "ok"


@app.route("/greet")
def greet():
    template = request.args.get("t", "Hello {0}")
    return template.format("visitor")


@app.route("/user")
def user_xpath():
    tree = etree.parse("users.xml")
    return str(tree.xpath("//user[@name='" + request.args["u"] + "']"))


@app.route("/call")
def call():
    handler = globals()[request.args["fn"]]
    return handler()


@app.route("/proxy")
def proxy():
    target = request.args["url"]
    session = requests.Session()
    first = session.get(target).text
    second = urllib.request.urlopen(urllib.request.Request(target)).read()
    return first + str(second)


@app.route("/badge")
def badge():
    label = request.args.get("label", "")
    return str(Markup(f"<b>{label}</b>"))


@app.route("/dir")
def directory():
    conn = ldap.initialize("ldap://ldap.invalid")
    who = request.args["uid"]
    return str(conn.search_s("dc=example", ldap.SCOPE_SUBTREE, "(uid=" + who + ")"))


@app.route("/rel")
def rel():
    return redirect("/" + request.args["p"])
