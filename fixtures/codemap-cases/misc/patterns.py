import hashlib
import random

import jinja2
import ldap3
import numpy as np


def render(user_template):
    env = jinja2.Environment()
    return env.from_string(user_template).render()  # MARK:misc-from-string


def load_arrays(path):
    a = np.load(path)  # MARK:misc-np-safe
    b = np.load(path, allow_pickle=True)  # MARK:misc-np-pickle
    return a, b


def find_user(conn, name):
    return conn.search("dc=example", f"(uid={name})")  # MARK:misc-ldap


def weak(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # MARK:misc-md5


def token():
    return random.random()  # MARK:misc-random


def constant_open():
    return open("/etc/hostname").read()  # MARK:misc-const-open


class Uniq:
    def very_specific_operation(self, x):  # MARK:misc-unique
        return eval(x)  # MARK:misc-unique-eval


def caller(obj, x):
    return obj.very_specific_operation(x)  # MARK:misc-unique-call


_ = ldap3
