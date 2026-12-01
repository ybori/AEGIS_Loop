"""rules v2 の陽性ケース: 設定・暗号・読み込み（合成。実行しない）。"""
import marshal
import os

import dill
from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import Flask
from mako.template import Template
from werkzeug.debug import DebuggedApplication

app = Flask(__name__)
app.config.update(DEBUG=True, SESSION_COOKIE_HTTPONLY=False)
app.config.update(dict(SESSION_COOKIE_HTTPONLY=False))
SETTINGS = {"DEBUG": True, "SESSION_COOKIE_HTTPONLY": False}
SESSION_COOKIE_HTTPONLY = False
wsgi = DebuggedApplication(app, evalex=True)
os.environ["SERVICE_API_KEY"] = "fixture-not-a-key"
DB_PASS = os.environ.get("DB_PASSWORD", "fixture-default")


def crypto(key, iv, data, blob, text):
    a = DES.new(key, DES.MODE_CBC, iv)
    b = AES.new(key, AES.MODE_ECB)
    c = Cipher(algorithms.AES(key), modes.ECB())
    d = Cipher(algorithms.TripleDES(key), modes.CBC(iv))
    e = marshal.loads(data)
    f = dill.loads(blob)
    g = Template(text).render()
    return a, b, c, d, e, f, g
