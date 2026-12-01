"""AL-040 で追加したルールの陽性ケース（合成。実行しない）。"""
import hashlib
import sqlite3

import jwt
import requests
from flask import Flask, render_template_string, request
from sqlalchemy import text

app = Flask(__name__)
app.config["SECRET_KEY"] = "fixture-not-a-secret"


def sql_cases(db, name, session):
    cur = sqlite3.connect(":memory:").cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    cur.execute(query)
    session.query(db).filter(text("title = '%s'" % name))


def hash_cases(password):
    return hashlib.md5(password.encode()).hexdigest()


def template_case():
    return render_template_string(request.args.get("t", ""))


@app.route("/fetch", methods=["POST"])
def ssrf_case():
    url = request.form.get("url")
    return requests.get(url).text


def jwt_case(token):
    return jwt.decode(token, options={"verify_signature": False})


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=True)
