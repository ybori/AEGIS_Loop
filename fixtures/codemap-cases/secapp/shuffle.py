"""種を指定した乱数生成器（予測可能な並べ替え。AL-062）。"""

import random

import numpy as np


def positions(seed, n):
    rng = np.random.RandomState(seed)  # MARK:np-randomstate
    order = list(range(n))
    rng.shuffle(order)
    return order


def picks(seed, items):
    r = random.Random(seed)  # MARK:py-random-cls
    return r.sample(items, 2)


def generator(seed):
    return np.random.default_rng(seed)  # MARK:np-default-rng
