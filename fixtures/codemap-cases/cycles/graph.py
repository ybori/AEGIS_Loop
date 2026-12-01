import os

from flask import Flask

app = Flask(__name__)


@app.route("/a")
def entry_a():  # MARK:cyc-entry
    return ping_a(3)


def ping_a(n):
    if n <= 0:
        return deep_1()
    return ping_b(n - 1)


def ping_b(n):
    return ping_a(n)


def self_loop(n):
    return self_loop(n - 1) if n else os.getcwd()


def deep_1():
    return deep_2()


def deep_2():
    return deep_3()


def deep_3():
    return deep_4()


def deep_4():
    return os.system("date")  # MARK:cyc-deep-sink
