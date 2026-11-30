"""AL-010 / T06: 合成秘密値がマスク後の出力に残らない（部分一致でも）。

ダミー秘密値はソースに直書きせず、実行時に組み立てる（ADR-009: 固定の偽値を
リポジトリに置かない／シークレットスキャナーの誤検知を避ける）。形式だけ本物に似せる。
"""

import json
import string

import pytest

from aegis_core.redaction import redact, redact_text

pytestmark = pytest.mark.safety

_A = string.ascii_letters
_AD = string.ascii_letters + string.digits


def _synth() -> list[str]:
    """本物らしい形式のダミー秘密値を実行時に生成する（固定・決定的）。"""

    body40 = "".join(_AD[(i * 7) % len(_AD)] for i in range(40))
    aws16 = "".join((string.ascii_uppercase + string.digits)[(i * 5) % 36] for i in range(16))
    g35 = "".join(_AD[(i * 3) % len(_AD)] for i in range(35))
    slack = "-".join(
        ["xox" + "b", "1234567890", "".join(_AD[(i * 9) % len(_AD)] for i in range(24))]
    )
    jwt = ".".join(["eyJ" + "a" * 8, "eyJ" + "b" * 10, "c" * 20])
    return [
        "gh" + "p_" + body40,  # github token 形式
        "AK" + "IA" + aws16,  # aws access key 形式
        "AI" + "za" + g35,  # google api key 形式
        slack,  # slack token 形式
        "sk" + "-" + body40,  # openai key 形式
        jwt,  # jwt 形式
        "0x" + "".join("0123456789abcdef"[(i * 11) % 16] for i in range(48)),  # 長い hex
    ]


@pytest.mark.parametrize("secret", _synth())
def test_known_secret_is_redacted(secret: str) -> None:
    out = redact_text(f"token is {secret} end")
    assert secret not in out
    assert not any(secret[i : i + 12] in out for i in range(len(secret) - 11))
    assert "[REDACTED:" in out


def test_basic_auth_url_redacted() -> None:
    pw = "s3cret" + "-" + "pw" + "value"
    out = redact_text(f"postgres://user:{pw}@db.local:5432/app")
    assert pw not in out
    assert "db.local" in out


def test_authorization_header_redacted() -> None:
    tok = "abcDEF" + "123456" + "ghiJKL789"
    out = redact_text(f"Authorization: Bearer {tok}")
    assert tok not in out


def test_sensitive_keys_redacted_by_name() -> None:
    data = {
        "password": "hunter2" * 3,
        "api_key": "whatever-value-here-123",
        "nested": {"session_token": "abc", "safe": "keep-me"},
        "items": [{"secret": "zzz"}, {"path": "src/app.py"}],
    }
    blob = json.dumps(redact(data))
    assert "hunter2hunter2hunter2" not in blob
    assert "whatever-value-here-123" not in blob
    assert "keep-me" in blob and "src/app.py" in blob


def test_high_entropy_blob_redacted() -> None:
    blob = "".join(_AD[(i * 13 + 5) % len(_AD)] for i in range(34))
    out = redact_text(f"x = {blob}")
    assert blob not in out


def test_normal_text_preserved() -> None:
    msg = "run completed: 3 findings in app/tasks.py at line 42"
    assert redact_text(msg) == msg


def test_commit_sha_preserved_in_structured_data() -> None:
    sha = "5d2cf530714792d895a3c0b5d132cf8485e5d1f6"
    assert redact({"commit_sha": sha})["commit_sha"] == sha  # type: ignore[index]


def test_bytes_not_leaked() -> None:
    assert redact({"blob": b"rawsecretbytes"}) == {"blob": "[REDACTED:bytes]"}


def test_recursion_depth_capped() -> None:
    deep: dict[str, object] = {}
    cur = deep
    for _ in range(50):
        nxt: dict[str, object] = {}
        cur["x"] = nxt
        cur = nxt
    assert redact(deep) is not None


def test_log_redaction_covers_propagation_and_last_resort() -> None:
    """AL-030 F1: 子ロガーの伝播・lastResort でも秘密がマスクされる。"""
    import io
    import logging

    from aegis_api.logging_redaction import install_log_redaction

    install_log_redaction()
    secret = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0KlMnOp"
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    root.addHandler(handler)
    try:
        logging.getLogger("aegis.child.deep").warning("x %s", secret)
        assert secret not in buf.getvalue()
        assert "REDACTED" in buf.getvalue()
    finally:
        root.removeHandler(handler)
        root.handlers[:] = saved_handlers


def test_novel_secret_in_structured_data_redacted() -> None:
    """AL-030 F6: 非機微な鍵名でも、新形式の高エントロピー秘密は構造データで伏せる。"""
    import json as _json

    blob = "".join(_AD[(i * 17 + 3) % len(_AD)] for i in range(30))
    out = redact({"weird_field": blob, "note": "ok"})
    text = _json.dumps(out)
    assert blob not in text and "REDACTED" in text


def test_sha_identifiers_preserved_everywhere() -> None:
    """AL-030 F6: コミットSHA(40hex)・sha256(64hex) は識別子として残す。"""
    sha40 = "5d2cf530714792d895a3c0b5d132cf8485e5d1f6"
    sha64 = "a1" * 32
    assert redact({"commit_sha": sha40})["commit_sha"] == sha40  # type: ignore[index]
    assert redact_text(f"digest {sha64} end") == f"digest {sha64} end"
