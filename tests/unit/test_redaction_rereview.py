"""AL-118 の再レビュー（2026-12-03、R3）の指摘の回帰試験（T06 / NFR06 / FR06）。

- R3-N1（high）: 秘密らしい名前に付いた値でも、よくある書き方（76 形式中 36 形式）が
  伏せられなかった。同じ書き方の差分は contains_secret が False になり、承認されて成果物に
  原文が残った（G4-F3 の抜け）。
- R3-N2（medium）: マスクの規則が入力長の 2 乗の時間だった（20 万文字の入力で数十秒〜数分）。
- R3-N3（low）: 20,000 文字での切り詰めがトークンの途中を切ると、先頭の断片が残った。

ダミーの値はソースに直書きせず、実行時に断片から組み立てる（ADR-009）。R3 の調査スクリプト
（probe_forms.py）と同じ組み立て方・同じ書き方を使う。
"""

from __future__ import annotations

import base64
import json
import string
import time
from collections.abc import Callable

import pytest

from aegis_core.redaction import contains_secret, redact_text

pytestmark = pytest.mark.safety

_AD = string.ascii_letters + string.digits
_HEX = "0123456789abcdef"


def _det(alphabet: str, n: int, step: int, off: int = 0) -> str:
    return "".join(alphabet[(i * step + off) % len(alphabet)] for i in range(n))


PW = "Zq7" + "#tR" + "9wX"
PW2 = "Hunt" + "er22" + "x"
PHRASE = "correct " + "horse " + "battery " + "staple"
HEX40 = _det(_HEX, 40, 7, 3)
HEX64 = _det(_HEX, 64, 5, 1)


def _r3_leaked_forms() -> list[tuple[str, str, str]]:
    """R3 の調査で漏れた 36 形式（名前, 入力, 出てはならない値）。

    R3/probe_forms.out の LEAK の行と同じ。
    """

    return [
        ("yaml_unquoted_spaces", f"password: {PHRASE}", "horse battery"),
        ("yaml_block_literal", f"password: |\n  {PW}\n", PW),
        ("yaml_block_folded", f"db_password: >-\n  {PW}\n", PW),
        ("yaml_list_value", f"passwords:\n  - {PW}\n", PW),
        ("json_double_encoded", json.dumps(json.dumps({"password": PW})), PW),
        ("json_escaped_in_log", '{\\"password\\": \\"' + PW + '\\"}', PW),
        ("setattr", "setattr(cfg, 'password', '" + PW + "')", PW),
        ("env_get_default", "os.getenv('DB_PASSWORD', '" + PW + "')", PW),
        ("env_get_default2", 'os.environ.get("API_KEY", "' + PW + '")', PW),
        ("cli_flag_space", "mysql --password " + PW, PW),
        ("cli_short_p", "mysql -u root -p" + PW, PW),
        ("curl_user", "curl -u admin:" + PW + " https://x.invalid", PW),
        ("url_empty_user", "redis://:" + PW + "@localhost:6379/0", PW),
        ("url_at_in_pw", "postgres://u:" + "p@" + PW + "@db.invalid/x", PW),
        ("url_slash_in_pw", "https://u:" + "ab/" + PW + "@h.invalid/", PW),
        ("url_token_only_user", "https://" + PW2 + "@h.invalid/", PW2),
        ("netrc", "machine api.invalid login u password " + PW, PW),
        ("xml_elem", "<password>" + PW + "</password>", PW),
        ("html_input", '<input name="password" value="' + PW + '">', PW),
        ("sql_identified_by", "CREATE USER u IDENTIFIED BY '" + PW + "';", PW),
        ("php_define", "define('DB_PASSWORD', '" + PW + "');", PW),
        ("ruby_hash_rocket", ":password => '" + PW + "'", PW),
        ("dockerfile_env_space", "ENV DB_PASSWORD " + PW, PW),
        ("fullwidth_name", "ｐａｓｓｗｏｒｄ = '" + PW + "'", PW),
        ("zwsp_in_name", "pass\u200bword = '" + PW + "'", PW),
        ("cyrillic_a_name", "p\u0430ssword = '" + PW + "'", PW),
        ("hex40_unnamed", "commit " + HEX40, HEX40),
        ("hex64_named_other", "signing_digest = " + HEX64, HEX64),
        (
            "jwt_short_parts",
            "eyJ" + "hbGc" + ".eyJ" + "zdWIi" + "." + _det(_AD, 10, 3),
            _det(_AD, 10, 3),
        ),
        ("lower_pass_unnamed", "the passphrase is " + PHRASE, "horse battery"),
        ("secret_in_comment", "# password is " + PW, PW),
        ("secret_word_is", "password is: " + PW, PW),
        ("bearer_short", "Bearer " + PW2[:7], PW2[:7]),
        ("cookie_header", "Cookie: sessionid=" + PW2 + "; csrftoken=" + PW, PW),
        ("concat_plus", 'password = "' + PW[:4] + '" + "' + PW[4:] + '"', PW[4:]),
        ("bytes_hex", "key = bytes.fromhex('" + HEX64 + "')", HEX64),
    ]


# 名前の無い 40 桁の 16 進（git の SHA）と、秘密らしくない名前に付いた 64 桁の 16 進
# （ダイジェスト）は、識別子として残す（AL-083・AL-030 F6。既存の試験
# test_plain_shas_not_attached_to_secret_names_survive が残ることを求める。ADR-023 は差し戻しで、
# 識別子の例外は広げも狭めもしない）。既知の制限として固定する。
_BY_DESIGN = {"hex40_unnamed", "hex64_named_other"}


def _params(*, include_by_design: bool = False) -> list[object]:
    """R3 の漏れた形式。既知の制限（`_BY_DESIGN`）は、既定では除き、下の試験で別に固定する。

    XFAIL は使わない: safety の試験の SKIP・XFAIL は関門（scripts/check-python.sh）で不合格になる。
    """

    return [
        pytest.param(text, value, id=name)
        for name, text, value in _r3_leaked_forms()
        if include_by_design or name not in _BY_DESIGN
    ]


def test_by_design_identifiers_stay_unmasked_known_limitation() -> None:
    """既知の制限の固定: 識別子の 16 進 2 形式は、今は伏せない・差分でも秘密と判定しない。

    この試験が落ちたら（伏せるようになったら）、既知の制限（AL-118.md）を更新し、2 形式を
    上の漏れの試験に戻す。
    """

    forms = {n: (t, v) for n, t, v in _r3_leaked_forms()}
    assert set(forms) >= _BY_DESIGN
    for name in sorted(_BY_DESIGN):
        text, value = forms[name]
        assert value in redact_text(text), name
        assert not contains_secret(text), name


def _assert_gone(out: str, value: str) -> None:
    assert value not in out, out
    w = min(5, len(value))
    assert not any(value[i : i + w] in out for i in range(len(value) - w + 1)), out
    assert "[REDACTED:" in out


def test_r3_form_list_is_complete() -> None:
    forms = _r3_leaked_forms()
    assert len(forms) == 36 and len({n for n, _t, _v in forms}) == 36


@pytest.mark.parametrize(("text", "value"), _params())
def test_r3_leaked_form_is_masked(text: str, value: str) -> None:
    _assert_gone(redact_text(text), value)


@pytest.mark.parametrize(("text", "value"), _params())
@pytest.mark.parametrize("marker", ["-", "+", " "])
def test_r3_leaked_form_in_diff_is_detected(text: str, value: str, marker: str) -> None:
    """差分の承認（G4-F3）: 秘密を消す・足す・前後の行のどれでも contains_secret が True。"""

    diff = (
        "diff --git a/c b/c\n--- a/c\n+++ b/c\n@@ -1,2 +1,2 @@\n"
        + "\n".join(marker + ln for ln in text.split("\n"))
        + "\n+x = 1\n"
    )
    assert contains_secret(diff)
    _assert_gone(redact_text(diff), value)


@pytest.mark.parametrize(("text", "value"), _params(include_by_design=True))
def test_masked_output_is_stable(text: str, value: str) -> None:
    """伏せた出力をもう一度マスクしても変わらない（モデルの差分をそのまま承認できる）。"""

    once = redact_text(text)
    assert redact_text(once) == once
    assert not contains_secret(once)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("mysql --password=" + PW, PW),
        ("docker login -u bot --password '" + PW + "' r.invalid", PW),
        ("ARG API_TOKEN=" + PW, PW),
        ("setenv DB_PASSWORD " + PW, PW),
        ("machine h\n  login u\n  password " + PW + "\n", PW),
        ("ALTER ROLE app WITH PASSWORD '" + PW + "';", PW),
        ('<add key="ApiKey" value="' + PW + '" />', PW),
        ('<meta name="csrf-token" content="' + PW + '">', PW),
        ("<db:password>\n  " + PW + "\n</db:password>", PW),
        ("sshpass -p " + PW + " ssh host", PW),
        ("curl --user admin:" + PW + " https://x.invalid", PW),
        ("amqp://:" + PW + "@mq.invalid", PW),
        ("SECRET_KEY = '" + PW[:4] + "' '" + PW[4:] + "'", PW[4:]),
        ("password: >\n  " + PHRASE + "\n  more\n", "horse battery"),
        ("credentials:\n- " + PW + "\nnext: 1\n", PW),
        ('"password":\n    "' + PW + '"', PW),
        ("secret = '''\n" + PW + "\n'''", PW),
        ("token = (\n    '" + PW + "'\n)", PW),
        ("password='" + PW + " unterminated", PW),
        ("X-Api-Key: a b " + PW, PW),
        ("os.environ.setdefault('SECRET_TOKEN', '" + PW + "')", PW),
        ("localStorage.setItem('token', '" + PW + "')", PW),
        ("Unicode \u0440\u0430ssword = '" + PW + "'", PW),
        ("sec\u00adret: " + PW, PW),
        # 行の途中の名前の後の YAML のブロック（例外のメッセージ・traceback の最後の行）
        ("RuntimeError: cfg password: |\n  " + PW, PW),
        ("ValueError: bad token: >-\n    " + PW + "\n    " + PW + "\nnext", PW),
    ],
    ids=lambda v: str(v)[:24],
)
def test_more_variants_of_named_values_are_masked(text: str, value: str) -> None:
    _assert_gone(redact_text(text), value)
    assert contains_secret("-" + text.replace("\n", "\n-"))


@pytest.mark.parametrize(
    "text",
    [
        # 既存の誤マスク防止の例（test_redaction_forms）と同じ種類: 変えない
        "password hashed with MD5/SHA-1",
        "run completed: 3 findings in app/tasks.py at line 42",
        "if token == expected:",
        'db_password = os.environ["DB_PASSWORD"]',
        "os.getenv('DB_PASSWORD')",
        'os.environ.get("API_KEY", "")',
        "def login(user: str, password: str) -> bool:",
        "https://example.invalid/users/a@b",
        "git checkout 5d2cf530714792d895a3c0b5d132cf8485e5d1f6",
        "mkdir -p build/out",
        "ls -u",
        "class TokenStore:\n    count = 1\n",
        "if password:\n    check(user)\n",
        "for token in tokens:\n    total += 1\n",
        "token = {",
        "<title>Login</title>",
        "note: the token: |\nnext line",
        "echo token: | grep x",
    ],
)
def test_ordinary_text_and_code_unchanged(text: str) -> None:
    assert redact_text(text) == text
    assert not contains_secret(text)


def test_bundled_scanner_summaries_are_unchanged() -> None:
    """過剰なマスクで同梱の検査器の要約が変わると、検査器の結果全体が捨てられる（R3-N4）。"""

    from aegis_adapters import bandit, semgrep

    for mod in (bandit, semgrep):
        for summary in mod._SUMMARIES.values():
            assert redact_text(summary) == summary, summary


# -- R3-N3: 切り詰め --------------------------------------------------------------------


@pytest.mark.parametrize("sep", [" ", "\n", ",", '"', "="])
@pytest.mark.parametrize("offset", [19990, 19995, 19999, 20000])
def test_truncation_never_leaves_a_token_prefix(sep: str, offset: int) -> None:
    tok = "gh" + "p_" + _det(_AD, 36, 7)
    head = ("a" + sep) * (offset // 2)
    text = head[:offset] + tok + " tail"
    out = redact_text(text)
    assert out.endswith("…[truncated]")
    assert not any(tok[i : i + 6] in out for i in range(len(tok) - 5)), out[-40:]


def test_truncation_of_one_long_word_keeps_nothing_of_it() -> None:
    blob = _det(_AD, 25000, 11)
    out = redact_text(blob)
    assert out == "…[truncated]"


def test_truncated_secret_assignment_is_still_masked() -> None:
    text = "x " * 9990 + "password: " + PHRASE + " and more words here"
    out = redact_text(text)
    assert "correct" not in out[-80:] and "horse" not in out


def test_contains_secret_refuses_unscannable_length() -> None:
    """長すぎて調べない文字列は「秘密を含む」とみなす（検査不能を合格にしない）。"""

    assert contains_secret("x" * 1_000_001)
    assert not contains_secret("x = 1\n" * 30_000)


# -- R3-N2: 時間（入力長に線形） ---------------------------------------------------------

# 規則ごとの最悪の形（同じ断片の繰り返し）。旧コードでは x. -p eyJ- eyJa. a+ -----BEGIN k: t[ などが
# 20 万文字で 20 秒を超えた（docs/evidence/AL-118-redaction.md）。
_ADVERSARIAL = [
    "x.",
    "-p",
    "a=",
    'a="',
    "a: b",
    "token:",
    "a.b.c=",
    "k:v\n",
    "a:b ",
    "a=a ",
    "eyJ-",
    "eyJa.",
    "xoxb-",
    "sk-",
    "ghp_",
    "AKIA",
    "AIza-",
    "0x",
    "a+",
    "aB3",
    "x",
    "a://",
    "://",
    "a://b:c",
    "u:p@",
    "://a:b@",
    "-----BEGIN x-----",
    "-----END x-----\n",
    "Bearer ",
    "token ",
    "password ",
    "password is ",
    "password: |\n",
    "password:\n  ",
    "password: ",
    'password="',
    "password='a' + ",
    '"ghp_"',
    "aGk=",
    '\\"password\\": \\"',
    "'password', '",
    "--password ",
    "--a ",
    "-u a:",
    "mysql -p",
    "sshpass -p ",
    "<password>",
    "<a ",
    '<input name="password" value="',
    "ENV PASSWORD ",
    "machine h login u password ",
    "IDENTIFIED BY '",
    "fromhex('",
    "a\\",
    "password\n ",
    " password: |\n  x\n",
    "x password: |\n",
    "e token: >-\n    a\n",
    "a: |\n",
    "\u0430",
    "\u200b",
    "token=f(",
    'password="""',
    "'''",
    "k: t[",
    "a: b[",
    'x = \\"',
    "password = (\n",
    "password: x\n  y\n",
]
_N = 200_000
_LIMIT_S = 1.0


def _cpu_seconds(fn: Callable[[str], object], text: str) -> float:
    start = time.process_time()
    fn(text)
    return time.process_time() - start


@pytest.mark.parametrize("frag", _ADVERSARIAL, ids=lambda f: repr(f)[:20])
def test_every_rule_is_linear_on_200k_adversarial_input(frag: str) -> None:
    text = (frag * (_N // len(frag) + 1))[:_N]
    assert _cpu_seconds(contains_secret, text) < _LIMIT_S
    assert _cpu_seconds(redact_text, text) < _LIMIT_S


def test_contains_secret_time_grows_linearly() -> None:
    """長さを 4 倍にしても時間が 2 乗（16 倍）にならない（環境の速さに依らない比での確認）。"""

    for frag in ("x.", "-p", "eyJ-", "-----BEGIN x-----", "k: t[", "a+"):
        small = (frag * 50_000)[:50_000]
        big = (frag * 200_000)[:200_000]
        t_small = max(_cpu_seconds(contains_secret, small), 0.002)
        t_big = _cpu_seconds(contains_secret, big)
        assert t_big < t_small * 10 + 0.05, (frag, t_small, t_big)


def test_secret_heavy_200k_diff_is_masked_quickly() -> None:
    line = "-define('DB_PASSWORD', '" + PW + "');\n+API_KEY = os.environ['API_KEY']\n"
    text = (line * (_N // len(line) + 1))[:_N]
    assert _cpu_seconds(contains_secret, text) < _LIMIT_S
    assert contains_secret(text)


def test_base64_blob_short_form_still_masked() -> None:
    b = base64.b64encode(("u" + "ser:" + PW).encode()).decode()
    assert b not in redact_text("Authorization: Basic " + b)
