from flask import Flask, request

from wrapapp.lib import shell as sh
from wrapapp.lib.db import Database

app = Flask(__name__)


class Service:
    def __init__(self):
        self.db = Database()

    def lookup(self, name):
        return self.db.query("SELECT * FROM t WHERE n = '" + name + "'")  # MARK:wrap-svc-call


@app.route("/lookup")
def lookup():  # MARK:wrap-entry
    svc = Service()
    return str(svc.lookup(request.args["n"]))


@app.route("/tool")
def tool_view():  # MARK:wrap-tool-entry
    return sh.run_tool(request.args["a"])


@app.route("/dyn")
def dyn():
    handler = request.args["h"]
    return getattr(sh, handler)()  # MARK:wrap-dynamic
