"""ベンチマーク追加ルールで検出してはならない書き方（合成。実行しない）。"""
import hashlib
import os
import random
import secrets
from enum import StrEnum


def shuffle_deck(cards):
    return random.sample(cards, len(cards))


def gen_ticket():
    return secrets.token_urlsafe(16)


def file_digest(data):
    return hashlib.sha256(data).hexdigest()


DB_PASSWORD = os.environ["DB_PASSWORD"]
EMPTY_TOKEN = ""

USERS = {"alice": {"password_hash": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}}


class Scope(StrEnum):
    SECRETS = "secrets"
    TOKENS = "tokens"
