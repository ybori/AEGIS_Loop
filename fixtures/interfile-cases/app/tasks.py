# 合成フィクスチャ（ADR-019）。入口（Web 入力）ではない呼び出し。指摘しないこと。実行しない。
import os

from app import helpers


def nightly(job):
    return helpers.run_cmd(job.command)


def from_env():
    return helpers.fetch(os.environ.get("STATUS_URL", "https://example.invalid/"))


def format_message(level, info, text):
    return "[%s] %s %s" % (level, info, text)
