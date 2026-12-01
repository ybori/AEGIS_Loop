# 合成フィクスチャ（ADR-019）。2 段の中継（入口 → diagnose → helpers.run_shell）。実行しない。
from app import helpers


def diagnose(host):
    return normalize_and_run(host)


def normalize_and_run(target):
    return helpers.run_shell(target)


def scheduled_check():
    return helpers.run_shell("localhost")
