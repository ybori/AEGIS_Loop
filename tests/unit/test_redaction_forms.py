"""AL-118（AL-101 G4-F1）: よくある形の合成秘密値がマスクを通り抜けない（T06 / NFR06）。

G4 のレビューの調査（11 形式）をそのまま固定の合成値で再現する。ダミーの値はソースに直書きせず、
実行時に決定的に組み立てる（ADR-009）。あわせて、秘密らしい名前に付いていない git の SHA・sha256 の
ダイジェスト、コードの参照（環境変数・呼び出し）や型の注釈は変えないこと（誤マスクの防止）を確かめる。
"""

from __future__ import annotations

import base64
import json
import string

import pytest

from aegis_core.redaction import contains_secret, redact, redact_path, redact_text

pytestmark = pytest.mark.safety

_AD = string.ascii_letters + string.digits
_HEX = "0123456789abcdef"


def _det(alphabet: str, n: int, step: int, off: int = 0) -> str:
    return "".join(alphabet[(i * step + off) % len(alphabet)] for i in range(n))


HEX40 = _det(_HEX, 40, 7, 3)
HEX64 = _det(_HEX, 64, 5, 1)
SHORT_PASS = "Xk9" + "!mQ2" + "#vL"
API_SHORT = "a1B2" + "c3D4" + "e5F6g7"
SECRET_WORD = "s3cr3t" + "P@ss" + "w0rd!"
TROUB = "Tr0ub" + "4dor&" + "3xyz"
GH_TAIL = _det(_AD, 20, 11, 4)
URL_TOKEN = _det(_AD, 16, 13, 2)
B64_PLAIN = "hun" + "ter2!"
B64 = base64.b64encode(B64_PLAIN.encode()).decode()
FILE_TAIL = "A" * 10 + _det(_HEX, 16, 3, 5)


def _probe_forms() -> list[tuple[str, str, str]]:
    """(名前, 入力, 出てはならない値)。G4 の調査の 11 形式。"""

    return [
        ("hex40_secret", f'GITHUB_CLIENT_SECRET = "{HEX40}"', HEX40),
        ("hex64_secret", f'HMAC_KEY = "{HEX64}"', HEX64),
        ("short_pass", f'DB_PASS = "{SHORT_PASS}"', SHORT_PASS),
        ("api_key_assign_short", f'api_key = "{API_SHORT}"', API_SHORT),
        ("secret_kw", f'SECRET = "{SECRET_WORD}"', SECRET_WORD),
        ("password_colon", f'password: "{TROUB}"', TROUB),
        ("split_ghp", 'tok = "gh' + 'p_" + "' + GH_TAIL + '"', GH_TAIL),
        ("url_token_query", f"https://api.example.invalid/v1?access_token={URL_TOKEN}", URL_TOKEN),
        ("b64_short", f"value {B64} end", B64),
        ("upper_hex64", f"key {HEX64.upper()} end", HEX64.upper()),
        ("filename_ghp", "config/gh" + "p_" + FILE_TAIL + ".json", FILE_TAIL),
    ]


def _variants() -> list[tuple[str, str, str]]:
    """同じ規則の別の書き方（YAML・TOML・Python・env・JSON・ログ）。"""

    return [
        ("yaml_single_quote", f"password: '{TROUB}'", TROUB),
        ("yaml_unquoted", f"  db_password: {SHORT_PASS}", SHORT_PASS),
        ("toml_single_quote", f"password = '{TROUB}'", TROUB),
        ("python_attr", f'self.password = "{TROUB}"', TROUB),
        ("python_annotated", f'PASSWORD: str = "{TROUB}"', TROUB),
        ("python_kwarg", f'connect(host="db", password="{SHORT_PASS}")', SHORT_PASS),
        ("passwd_suffix", f'SMTP_PASSWD = "{SHORT_PASS}"', SHORT_PASS),
        ("secret_suffix", f"APP_SECRET='{API_SHORT}'", API_SHORT),
        ("token_suffix_short", f'SLACK_TOKEN = "{API_SHORT}"', API_SHORT),
        ("token_hex40", f"auth_token: {HEX40}", HEX40),
        ("env_export", f"export DB_PASSWORD={SHORT_PASS}", SHORT_PASS),
        ("json_key", json.dumps({"api_key": API_SHORT}), API_SHORT),
        ("camel_case", f'const dbPassword = "{SHORT_PASS}";', SHORT_PASS),
        ("log_line", f"connecting api_key={API_SHORT} retries=3", API_SHORT),
        ("header_style", f"X-Api-Key: {API_SHORT}", API_SHORT),
        ("go_walrus", f'password := "{TROUB}"', TROUB),
        ("escaped_quote", 'secret = "ab\\"' + SHORT_PASS + '"', SHORT_PASS),
        ("byte_prefix", f"HMAC_KEY = b'{HEX64}'", HEX64),
        ("implicit_concat", 'x = ("gh' + 'p_" "' + GH_TAIL + '")', GH_TAIL),
        ("after_label", f"RuntimeError: bad request: token={SHORT_PASS}", SHORT_PASS),
        ("paren_in_value", "DB_PASS=hunter(" + SHORT_PASS, SHORT_PASS),
        ("dollar_value", "SECRET_TOKEN=$" + SHORT_PASS, SHORT_PASS),
        ("query_second_param", f"/cb?page=2&client_secret={API_SHORT}", API_SHORT),
    ]


def _assert_gone(out: str, value: str) -> None:
    assert value not in out
    w = min(6, len(value))
    assert not any(value[i : i + w] in out for i in range(len(value) - w + 1)), out
    assert "[REDACTED:" in out


@pytest.mark.parametrize(("name", "text", "value"), _probe_forms(), ids=lambda v: str(v)[:20])
def test_g4_probe_form_is_masked(name: str, text: str, value: str) -> None:
    _assert_gone(redact_text(text), value)
    assert contains_secret(text)


@pytest.mark.parametrize(("name", "text", "value"), _variants(), ids=lambda v: str(v)[:20])
def test_secret_assignment_variant_is_masked(name: str, text: str, value: str) -> None:
    _assert_gone(redact_text(text), value)


def test_redaction_is_idempotent_on_masked_output() -> None:
    for _n, text, _v in _probe_forms() + _variants():
        once = redact_text(text)
        assert redact_text(once) == once
        assert not contains_secret(once)


# -- 誤マスクの防止: 識別子・コードの参照は変えない -------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"commit_sha = {HEX40}",
        f'"head_sha": "{HEX40}"',
        f"base_sha: {HEX40}",
        f"checked out {HEX40} for scan",
        f"digest {HEX64} end",
        f"sha256: {HEX64}",
        f'evidence_digest = "{HEX64}"',
        f"rules_digest = {HEX64}",
    ],
)
def test_plain_shas_not_attached_to_secret_names_survive(text: str) -> None:
    assert redact_text(text) == text
    assert not contains_secret(text)


def test_shas_in_structured_fields_survive() -> None:
    data = {"commit_sha": HEX40, "base_sha": HEX40, "patch_digest": HEX64, "note": f"at {HEX40}"}
    assert redact(data) == data


@pytest.mark.parametrize(
    "text",
    [
        'db_password = os.environ["DB_PASSWORD"]',
        "api_key = get_api_key()",
        "token = request.headers.get('X-Token')",
        "api_key = settings.API_KEY",
        "def login(user: str, password: str) -> bool:",
        "    token: str",
        "db_password = None",
        'api_key = ""',
        "if token == expected:",
        "if password != other:",
        "max_tokens = 1024",
        'log.info("api_key=%s", masked)',
        'msg = f"token={token}"',
        "DB_PASSWORD=${DB_PASSWORD}",
        "password: ${{ secrets.DB_PASSWORD }}",
        "token = {",
        "run completed: 3 findings in app/tasks.py at line 42",
        "subprocess called with shell=True",
        "author = 'fixture'",
    ],
)
def test_code_references_and_plain_text_unchanged(text: str) -> None:
    # 注: 既存の connection_string 規則は「password = …」「pwd=…」を値の形によらず伏せる
    # （従来どおり）。高エントロピーの規則は「名前=16進」を空白なしで 1 つの塊として伏せる
    # （従来どおり）。どちらも緩めない。
    assert redact_text(text) == text


def test_secret_used_as_dict_key_is_masked() -> None:
    key = "gh" + "p_" + _det(_AD, 36, 7)
    out = json.dumps(redact({key: 1, "path": "src/app.py", "accept_static_container_boundary": 1}))
    assert key not in out and "src/app.py" in out
    assert "accept_static_container_boundary" in out  # 長い鍵名は壊さない


# -- パス（AL-118 G4-F2） ---------------------------------------------------------------


def test_redact_path_masks_secret_segment_and_keeps_shape() -> None:
    part = "x9Kq2LmP7vRt4ZsW8yNb3HcJ6dFg1QeA"
    out = redact_path(f"app/{part}/settings.py")
    assert part not in out
    assert out.startswith("app/") and out.endswith("/settings.py")
    tok = "gh" + "p_" + _det(_AD, 30, 5)
    out = redact_path(f"keys/{tok}.json")
    assert tok not in out and out.startswith("keys/") and out.endswith(".json")


@pytest.mark.parametrize("path", ["app/tasks.py", "src/a/b.py", "README.md", f"blobs/{HEX40}.bin"])
def test_redact_path_keeps_plain_paths(path: str) -> None:
    assert redact_path(path) == path


def test_contains_secret_is_not_limited_by_truncation() -> None:
    tok = "gh" + "p_" + _det(_AD, 36, 7)
    text = "x = 1\n" * 5000 + f"TOKEN = '{tok}'\n"
    assert len(text) > 20000
    assert contains_secret(text)
    assert not contains_secret("x = 1\n" * 5000)


def test_long_unquoted_value_is_masked_to_its_end() -> None:
    tail = "T" + _det(_AD, 40, 3)
    out = redact_text("api_key=" + "x" * 300 + tail + " next=1")
    assert tail not in out and "x" * 10 not in out and out.endswith(" next=1")


def test_assignment_scan_is_not_quadratic() -> None:
    import time

    start = time.monotonic()
    for text in ("a=" * 50_000, 'a="' * 50_000, "a: b" * 25_000):
        redact_text(text)
        contains_secret(text)
    assert time.monotonic() - start < 10
