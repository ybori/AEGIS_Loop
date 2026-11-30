"""ベンチマークで見逃した種類の陽性ケース（合成。実行しない）。"""
import hashlib
import random
import xml.sax

from aiohttp import web
from PIL import ImageMath

app = web.Application(debug=True)
app.debug = True
DB_PASSWORD = "fixture-password"
CONFIG = {"api_key": "fixture-not-a-key"}


def gen_ticket():
    return "".join(random.choices("ABC", k=10))


def make(password, expr, parser, resp):
    otp = str(random.randint(100, 999))
    digest = hashlib.sha256(password.encode()).hexdigest()
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    resp.set_cookie("s", "v", httponly=False)
    return otp, digest, ImageMath.eval(expr)
