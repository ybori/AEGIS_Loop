"""デコレーター（呼び出し先の振る舞いを変え得る）。AL-088 の合成フィクスチャ。実行しない。"""

import functools


def cached(fn):  # MARK:cached
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper
