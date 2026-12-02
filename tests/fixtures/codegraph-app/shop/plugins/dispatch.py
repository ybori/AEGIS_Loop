"""動的な呼び出し（解決できず、検査範囲の欠けになる）。AL-088 の合成フィクスチャ。実行しない。"""

import importlib

from shop.plugins import handlers

HANDLERS = {"export": handlers.export_csv}


def call_plugin(action, payload):  # MARK:call-plugin
    fn = getattr(handlers, action)
    return fn(payload)  # MARK:gap-getattr


def call_table(action, payload):  # MARK:call-table
    return HANDLERS[action](payload)  # MARK:gap-subscript


def call_module(name, payload):  # MARK:call-module
    mod = importlib.import_module("shop.plugins." + name)
    return mod.run(payload)  # MARK:gap-import


def forward(*args, **kwargs):  # MARK:forward
    return handlers.export_csv(*args, **kwargs)  # MARK:gap-star


def call_named(payload):  # MARK:call-named
    return handlers.export_csv(data=payload)  # MARK:gap-kwargs
