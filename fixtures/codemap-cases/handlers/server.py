import os
from http.server import BaseHTTPRequestHandler

from lxml import etree


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # MARK:hh-get
        os.popen(self.path)  # MARK:hh-popen

    def do_POST(self):  # MARK:hh-post
        body = self.rfile.read(10)
        return etree.fromstring(body)  # MARK:hh-xml


def wsgi_app(environ, start_response):  # MARK:wsgi
    start_response("200 OK", [])
    return [b"ok"]
