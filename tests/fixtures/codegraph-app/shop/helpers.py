"""補助関数（入口とは別のファイル）。AL-088 の合成フィクスチャ。実行しない。"""

from shop.storage import db, runner
from shop.util import cached


def build_command(name):  # MARK:build-command
    prefix = "report"
    return prefix + " " + name


def run_report(cmd):  # MARK:run-report
    return runner.execute_shell(cmd)  # MARK:run-report-call


def run_fixed(text):  # MARK:run-fixed
    db.log_label(text)
    return runner.execute_shell("report --all")


def greeting(user):  # MARK:greeting
    return "Hello " + user


@cached
def lookup(name):  # MARK:lookup
    return runner.execute_shell("lookup " + name)
