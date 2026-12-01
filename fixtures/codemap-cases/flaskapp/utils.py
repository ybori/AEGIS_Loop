import subprocess as sp

import requests


def run_ping(host):
    return _shell("ping -c 1 " + host)


def _shell(cmd):
    return sp.check_output(cmd, shell=True)  # MARK:shell-sink


def fetch(url):
    return requests.get(url, timeout=5).text  # MARK:ssrf-sink


def unused_helper(path):
    with open(path) as fh:  # MARK:unused-open
        return fh.read()
