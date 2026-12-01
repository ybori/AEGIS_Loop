"""AL-040 のルールで検出してはならない書き方（合成。実行しない）。"""
import hashlib
import sqlite3
import os

import jwt
import requests
from flask import Flask, render_template_string, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["APP_SECRET"]


def sql_ok(name):
    cur = sqlite3.connect(":memory:").cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    cur.execute("SELECT 1")


def hash_ok(data):
    return hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()


def template_ok():
    return render_template_string("<p>{{ name }}</p>", name=request.args.get("n"))


def fetch_ok():
    return requests.get("https://example.invalid/fixed").text


def jwt_ok(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
