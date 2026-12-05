"""AL-118 の再々レビュー（2026-12-03、ADR-034 条件 4）の指摘の回帰試験（T06 / NFR06 / FR06）。

- N1（high）: 秘密らしい名前に付いた値の、よく見かける書き方（k8s・ECS の env、Terraform の
  variable、Hibernate の XML、Java のセッター・ビルダー、環境変数の既定値 ``|| '…'`` など）が
  伏せられず、その書き方でハードコードした値を消す差分が承認されて原文のまま保存された。
  対応: (1) 差分の承認には保守的な判定（``diff_contains_secret``）を使う。差分の行に秘密らしい
  名前があり、同じ行か次の行に値（リテラル）があれば拒否する。(2) ``redact_text`` で、挙げられた
  書き方の値を伏せる。
- N5（low）: 20,000 文字で切り詰めてから規則を当てたため、閉じタグ・``>``・閉じ引用符・行末が
  切り落とされると値の全体が残った。
- N6・N7（low）: 引用符なしの値の「コードの形」の例外、区切りの Unicode と名前の結合文字。

ダミーの値はソースに直書きせず、実行時に断片から組み立てる（ADR-009）。再々レビューの調査スクリプト
（leaks.py・diffgate.py・trunc.py）と同じ組み立て方・同じ書き方を使う。
"""

from __future__ import annotations

import json

import pytest

from aegis_core import redaction
from aegis_core.redaction import contains_secret, redact_text

pytestmark = pytest.mark.safety

PW = "Zq7" + "#tR" + "9wX"
PW2 = "Vb4" + "Lp8" + "Kd2"
HEX64 = "".join("0123456789abcdef"[(i * 5 + 1) % 16] for i in range(64))

# 修正前のコードには diff_contains_secret が無い。その場合は従来の判定（contains_secret）で試し、
# 試験が「判定が False」として失敗することを示す（import の失敗ではなく）。
_diff_gate = getattr(redaction, "diff_contains_secret", contains_secret)


def _diff(text: str, marker: str = "-") -> str:
    body = "\n".join(marker + ln for ln in text.split("\n"))
    return "diff --git a/c b/c\n--- a/c\n+++ b/c\n@@ -1,2 +1,2 @@\n" + body + "\n+x = 1\n"


def _assert_gone(out: str, value: str) -> None:
    assert value not in out, out
    w = min(5, len(value))
    assert not any(value[i : i + w] in out for i in range(len(value) - w + 1)), out
    assert "[REDACTED:" in out


# -- N1: 挙げられた書き方（redact_text で伏せる） ------------------------------------------


def _n1_forms() -> list[tuple[str, str, str]]:
    """（名前, 入力, 出てはならない値）。再々レビュー N1 の一覧の書き方。"""

    return [
        ("k8s_env_name_value", f"env:\n  - name: DB_PASSWORD\n    value: {PW}\n", PW),
        ("k8s_env_name_value_q", f'- name: API_TOKEN\n  value: "{PW}"', PW),
        ("k8s_env_flow", '{name: DB_PASSWORD, value: "' + PW + '"}', PW),
        ("ecs_json", '{"name": "DB_PASSWORD", "value": "' + PW + '"}', PW),
        ("cfn_parameter", f"- ParameterKey: DbPassword\n  ParameterValue: {PW}", PW),
        ("hcl_variable_default", 'variable "db_password" {\n  default = "' + PW + '"\n}', PW),
        ("hcl_variable_one_line", 'variable "api_token" { default = "' + PW + '" }', PW),
        (
            "xml_hibernate",
            f'<property name="hibernate.connection.password">{PW}</property>',
            PW,
        ),
        ("xml_entry_key_body", f'<entry key="db.password">{PW}</entry>', PW),
        (
            "xml_nested_value",
            f'<property name="password"><value>{PW}</value></property>',
            PW,
        ),
        ("xml_cdata", f"<password><![CDATA[{PW}]]></password>", PW),
        ("java_setter", f'ds.setPassword("{PW}");', PW),
        ("java_builder", f'.username("u").password("{PW}")', PW),
        ("testcontainers_with", f'.withPassword("{PW}")', PW),
        ("kotlin_set_api_key", f'client.setApiKey("{PW}")', PW),
        ("js_or_fallback", f"password: process.env.PW || '{PW}'", PW),
        ("js_nullish", f"const apiKey = process.env.K ?? '{PW}'", PW),
        ("ruby_env_or", 'ENV["DB_PASSWORD"] || "' + PW + '"', PW),
        ("ruby_env_fetch_block", 'ENV.fetch("DB_PASSWORD") { "' + PW + '" }', PW),
        ("py_or_fallback", f'password = os.getenv("PW") or "{PW}"', PW),
        ("py_environ_or", f'password = os.environ.get("X") or "{PW}"', PW),
        ("docker_login_p", f"docker login -u admin -p {PW} reg.invalid", PW),
        ("docker_login_p_attached", f"docker login -u admin -p{PW}", PW),
        ("podman_login_p", f"podman login -p {PW} -u a reg.invalid", PW),
        ("mongo_p", f"mongo -u admin -p {PW}", PW),
        ("fish_set", f"set -x DB_PASSWORD {PW}", PW),
        ("fish_set_gx", f"set -gx API_TOKEN {PW}", PW),
        ("sshpass_env", f"SSHPASS={PW} sshpass -e ssh h", PW),
        ("sql_set_password_fn", f"SET PASSWORD FOR 'u'@'h' = PASSWORD('{PW}');", PW),
        (
            "pydantic_error",
            "1 validation error for Settings\npassword\n  String should have at least 12 "
            f"characters [type=string_too_short, input_value='{PW}', input_type=str]",
            PW,
        ),
        ("url_encoded_form", f"body=user%3Da%26password%3D{PW}", PW),
        ("hcl_heredoc", "password = <<EOT\n" + PW + "\nEOT", PW),
        ("hcl_heredoc_dash", "secret_value = <<-EOT\n    " + PW + "\n  EOT", PW),
        ("properties_space_sep", f"db.password {PW}", PW),
        ("subscription_key_header", f"Ocp-Apim-Subscription-Key: {PW}", PW),
        ("yaml_comment_then_value", f"password: # rotate\n  {PW}", PW),
        ("yaml_cr_only_block", f"password: |\r  {PW}\r", PW),
        ("url_pct_encoded_userinfo", f"http://u%3A{PW}@127.0.0.1/", PW),
    ]


@pytest.mark.parametrize(("text", "value"), [pytest.param(t, v, id=n) for n, t, v in _n1_forms()])
def test_n1_named_form_is_masked(text: str, value: str) -> None:
    _assert_gone(redact_text(text), value)
    assert contains_secret(text)


def test_n1_form_list_is_complete() -> None:
    forms = _n1_forms()
    assert len({n for n, _t, _v in forms}) == len(forms) == 38


@pytest.mark.parametrize(("text", "value"), [pytest.param(t, v, id=n) for n, t, v in _n1_forms()])
def test_n1_masked_output_is_stable(text: str, value: str) -> None:
    """伏せた出力をもう一度マスクしても変わらない（モデルの差分をそのまま承認できる）。"""

    once = redact_text(text)
    assert redact_text(once) == once


# -- N1: 差分の承認の保守的な判定（diff_contains_secret） -----------------------------------


# 再々レビューの 147 形式の調査（leaks.py）で redact_text から漏れた 63 形式。差分の判定はこのうち
# _DIFF_RULE_LIMITS 以外をすべて拒否する（名前の無い値は行の判定の対象外。redact_text が伏せる形は
# contains_secret でも拒否する）。
def _leaked_probe_forms() -> list[tuple[str, str]]:
    return [
        ("k8s_env_name_value", f"env:\n  - name: DB_PASSWORD\n    value: {PW}\n"),
        ("k8s_env_name_value_q", f'- name: API_TOKEN\n  value: "{PW}"'),
        ("k8s_env_flow", '{name: DB_PASSWORD, value: "' + PW + '"}'),
        ("hcl_variable_default", 'variable "db_password" {\n  default = "' + PW + '"\n}'),
        ("hcl_heredoc", "password = <<EOT\n" + PW + "\nEOT"),
        ("hcl_heredoc_dash", "secret_value = <<-EOT\n    " + PW + "\n  EOT"),
        ("properties_space_sep", f"db.password {PW}"),
        ("yaml_complex_key", f"? password\n: {PW}"),
        ("yaml_comment_then_block", f"password: # rotate\n  {PW}"),
        ("yaml_cr_only_block", f"password: |\r  {PW}\r"),
        ("yaml_value_with_quote_inside", f'password: ab"{PW}'),
        ("json_key_newline_colon", '{"password"\n: "' + PW + '"}'),
        ("json_unicode_escaped_key", '{"pass\\u0077ord": "' + PW + '"}'),
        ("xml_entry_key_body", f'<entry key="db.password">{PW}</entry>'),
        ("xml_property_name_body", f'<property name="password">{PW}</property>'),
        ("xml_cdata", f"<password><![CDATA[{PW}]]></password>"),
        ("xml_nested_value", f'<property name="password"><value>{PW}</value></property>'),
        ("env_fish_set", f"set -x DB_PASSWORD {PW}"),
        ("py_or_fallback", f'password = os.getenv("PW") or "{PW}"'),
        ("py_environ_get_fallback", f'password = os.environ.get("X") or "{PW}"'),
        ("js_or_fallback", f"password: process.env.PW || '{PW}'"),
        ("js_nullish", f"const apiKey = process.env.K ?? '{PW}'"),
        ("ruby_env_fetch_block", 'ENV.fetch("DB_PASSWORD") { "' + PW + '" }'),
        ("ruby_env_or", 'ENV["DB_PASSWORD"] || "' + PW + '"'),
        ("java_setter", f'ds.setPassword("{PW}");'),
        ("java_builder", f'.username("u").password("{PW}")'),
        ("testcontainers_withPassword", f'.withPassword("{PW}")'),
        ("sql_set_password_fn", f"SET PASSWORD FOR 'u'@'h' = PASSWORD('{PW}');"),
        ("sql_insert_named_cols", f"INSERT INTO users (name, password) VALUES ('a', '{PW}');"),  # noqa: S608  固定の合成の文字列
        ("powershell_securestring", f'ConvertTo-SecureString "{PW}" -AsPlainText -Force'),
        ("docker_login_p", f"docker login -u admin -p {PW} reg.invalid"),
        ("docker_login_p_attached", f"docker login -u admin -p{PW}"),
        ("mongo_p", f"mongo -u admin -p {PW}"),
        ("redis_cli_a", f"redis-cli -a {PW} ping"),
        ("ldapsearch_w", f"ldapsearch -D cn=admin -w {PW}"),
        ("smbclient_U", f"smbclient //h/s -U user%{PW}"),
        ("htpasswd_b", f"htpasswd -b .htpasswd user {PW}"),
        ("sshpass_e", f"SSHPASS={PW} sshpass -e ssh h"),
        ("echo_pipe_stdin", f"echo '{PW}' | docker login --password-stdin"),
        ("url_pct_encoded_userinfo", f"http://u%3A{PW}@127.0.0.1/"),
        ("url_no_scheme_userinfo", f"//u:{PW}@127.0.0.1/"),
        ("url_userinfo_slash_no_colon", f"https://tok/{PW}@h.invalid/"),
        ("url_sas_sig", f"https://a.invalid/c?sv=1&sig={PW}%3D"),
        ("hdr_digest", f'Authorization: Digest username="u", response="{PW}"'),
        ("hdr_subscription_key", f"Ocp-Apim-Subscription-Key: {PW}"),
        (
            "log_pydantic_error",
            "1 validation error for Settings\npassword\n  String should have at least 12 "
            f"characters [type=string_too_short, input_value='{PW}', input_type=str]",
        ),
        (
            "log_sqlalchemy_params",
            f"[SQL: INSERT INTO users (name, password) VALUES (?, ?)]\n[parameters: ('a', '{PW}')]",  # noqa: S608
        ),
        ("log_requests_auth_tuple", f"auth=('admin', '{PW}')"),
        ("log_url_encoded_form", f"body=user%3Da%26password%3D{PW}"),
        ("log_html_escaped_json", f"{{&quot;password&quot;: &quot;{PW}&quot;}}"),
        ("tb_call_positional", f'    connect("h", "admin", "{PW}")'),
        ("tb_chained_cause_repr", f"RuntimeError('token: ' + '{PW}')"),
        ("uni_fullwidth_colon", f"password：{PW}"),
        ("uni_fullwidth_eq", f"password＝{PW}"),
        ("uni_combining_in_name", f"pas\u0301sword = '{PW}'"),
        ("uni_nbsp_around_eq_apikey", f"api_key\xa0=\xa0{PW}"),
        ("uni_ideographic_space", f"api_key =\u3000{PW}"),
        ("uni_line_sep_block", f"password: |\u2028  {PW}"),
        ("exempt_parens_pw", "DB_PASSWORD=Tr0ub" + "4dor(3x)"),
        ("exempt_dotted_pw", "DB_PASSWORD=Spring" + ".Time" + ".Now"),
        ("exempt_dollar_pw", "DB_PASSWORD=$ecr" + "etPass9"),
        ("exempt_symbols_pw", "DB_PASSWORD=!@#$%" + "^&*"),
        ("exempt_brackets_pw", "api_key: Ab" + "c[x9Q]"),
    ]


# 差分の行の判定でも拒否しない形（既知の制限。下の試験で現在の振る舞いとして固定する）:
# 名前の無い値（位置で渡す引数・コマンドの短い選択肢・URL の中）と、コードの参照と同じ形の値。
_DIFF_RULE_LIMITS = {
    "powershell_securestring",
    "redis_cli_a",
    "ldapsearch_w",
    "smbclient_U",
    "url_no_scheme_userinfo",
    "url_userinfo_slash_no_colon",
    "url_sas_sig",
    "tb_call_positional",
    "exempt_dotted_pw",
    "exempt_brackets_pw",
}


def test_leaked_probe_form_list_is_complete() -> None:
    forms = _leaked_probe_forms()
    assert len(forms) == 63
    assert len({n for n, _t in forms}) == len(forms)
    names = {n for n, _t in forms}
    assert _DIFF_RULE_LIMITS.issubset(names)
    assert _REDACT_RESIDUAL.issubset(names)


@pytest.mark.parametrize(
    "text",
    [pytest.param(t, id=n) for n, t in _leaked_probe_forms() if n not in _DIFF_RULE_LIMITS],
)
@pytest.mark.parametrize("marker", ["-", "+", " "])
def test_diff_with_secret_named_line_and_literal_is_refused(text: str, marker: str) -> None:
    assert _diff_gate(_diff(text, marker))


def test_diff_rule_limits_known_limitation() -> None:
    """既知の制限の固定: 名前の無い値・コードの参照と同じ形の値は、差分の判定でも拒否しない。

    この試験が落ちたら（拒否するようになったら）、既知の制限（AL-118.md）を更新し、その形を上の試験に移す。
    """

    forms = dict(_leaked_probe_forms())
    for name in sorted(_DIFF_RULE_LIMITS):
        assert not _diff_gate(_diff(forms[name])), name


# 63 形式のうち、修正後も redact_text で値が残る形（既知の制限。名前の無い値・名前と値が別の行・
# 符号化した名前・コードの参照と同じ形）。差分の判定は _DIFF_RULE_LIMITS 以外を拒否する。
_REDACT_RESIDUAL = {
    "yaml_complex_key",
    "yaml_value_with_quote_inside",
    "json_key_newline_colon",
    "json_unicode_escaped_key",
    "sql_insert_named_cols",
    "powershell_securestring",
    "redis_cli_a",
    "ldapsearch_w",
    "smbclient_U",
    "echo_pipe_stdin",
    "url_no_scheme_userinfo",
    "url_userinfo_slash_no_colon",
    "url_sas_sig",
    "hdr_digest",
    "log_sqlalchemy_params",
    "log_requests_auth_tuple",
    "log_html_escaped_json",
    "tb_call_positional",
    "tb_chained_cause_repr",
    "exempt_dotted_pw",
    "exempt_brackets_pw",
}


def _probe_value(text: str) -> str:
    exempt = (
        "Tr0ub" + "4dor(3x)",
        "Spring.Time.Now",
        "$ecr" + "etPass9",
        "!@#$%" + "^&*",
        "Abc[x9Q]",
    )
    for v in (PW, *exempt):
        if v in text:
            return v
    raise AssertionError(text)


@pytest.mark.parametrize("name_text", _leaked_probe_forms(), ids=lambda nt: nt[0])
def test_leaked_probe_forms_masked_or_pinned_known_limitation(name_text: tuple[str, str]) -> None:
    """63 形式の redact_text の結果の固定: _REDACT_RESIDUAL 以外は伏せ、残りは値が残る。

    _REDACT_RESIDUAL の形が伏せられるようになったら、一覧と既知の制限（AL-118.md）を更新する。
    """

    name, text = name_text
    value = _probe_value(text)
    leaked = value in redact_text(text)
    assert leaked == (name in _REDACT_RESIDUAL), name


# 再々レビューの diffgate.py: ハードコードした値を消す完全な unified diff
# （validate_patch は受け付ける）
def _unified(path: str, old: str, new: str) -> str:
    o, n = old.split("\n"), new.split("\n")
    body = "".join("-" + ln + "\n" for ln in o) + "".join("+" + ln + "\n" for ln in n)
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        f"@@ -1,{len(o)} +1,{len(n)} @@\n" + body
    )


DIFFGATE = {
    "java_setter": _unified(
        "src/Db.java",
        f'    ds.setPassword("{PW}");',
        '    ds.setPassword(System.getenv("DB_PASSWORD"));',
    ),
    "k8s_env": _unified(
        "k8s/app.yaml",
        f'        - name: DB_PASSWORD\n          value: "{PW}"',
        "        - name: DB_HOST\n          value: db",
    ),
    "terraform_var": _unified(
        "main.tf",
        f'variable "db_password" {{\n  default = "{PW}"\n}}',
        'variable "db_password" {\n  sensitive = true\n}',
    ),
    "hibernate_xml": _unified(
        "src/hibernate.cfg.xml",
        f'<property name="hibernate.connection.password">{PW}</property>',
        '<property name="hibernate.connection.password">${DB_PASSWORD}</property>',
    ),
    "js_fallback": _unified(
        "src/db.js",
        f"  password: process.env.DB_PASSWORD || '{PW}',",
        "  password: process.env.DB_PASSWORD,",
    ),
    "ecs_json": _unified(
        "task.json",
        '{"name": "DB_PASSWORD", "value": "' + PW + '"}',
        '{"name": "DB_HOST", "value": "db"}',
    ),
}


@pytest.mark.parametrize("name", sorted(DIFFGATE))
def test_diffgate_patch_is_valid_but_refused(name: str) -> None:
    from aegis_core.patching import validate_patch

    validate_patch(DIFFGATE[name])  # 形としては正しい差分（拒否するのは秘密の判定）
    assert _diff_gate(DIFFGATE[name])


# 名前だけを含み、値（リテラル）を含まない普通のコードの差分は拒否しない（誤った拒否を説明
# できる範囲に保つ）。``password = …`` の形は、従来の connection_string 規則が値を問わず伏せる
# ため、ここには含めない。
_ORDINARY_DIFF_LINES = [
    'pw = request.form["password"]',
    'api_key = request.form["api_key"]',
    'api_key = os.environ["API_KEY"]',
    "token = get_token(user)",
    "if not check_password(user, password):",
    "def login(user: str, password: str) -> bool:",
    "    return verify(token, secret)",
    "for token in tokens:",
    "    password: str | None = None",
    'db_password = os.environ.get("DB_PASSWORD", "")',
    "except KeyError:\n    pass",
    "class TokenStore:\n    count = 1",
    "API_KEY = settings.API_KEY",
    "- name: DB_PASSWORD\n  valueFrom:\n    fieldRef:\n      fieldPath: metadata.name",
    'raise ValueError("password required")',
    'log.info("token expired")',
    "if token is None:\n    raise ValueError('missing')",
    "password: ${DB_PASSWORD}",
    "<password>${DB_PASSWORD}</password>",
    'ds.setPassword(System.getenv("DB_PASSWORD"));',
    "auth_required = True",
    "if token is None:\n    raise ValueError('missing')",
]


@pytest.mark.parametrize("text", _ORDINARY_DIFF_LINES)
@pytest.mark.parametrize("marker", ["-", "+", " "])
def test_diff_of_ordinary_code_naming_secrets_is_not_refused(text: str, marker: str) -> None:
    assert not _diff_gate(_diff(text, marker)), text


# 誤った拒否の例（安全側。既知の制限に記録する）: 名前と同じ行・次の行に、秘密ではないリテラルがある
_FALSE_REJECTS = [
    "def check(user: User, password: str):",
    "# the password must be changed: see docs",
    'print("token", 1234)',
    'if token != expected: return "denied"',
    "auth = AuthClient(timeout=3000)",
    "headers = {'Authorization': f'Bearer {t}'}",
]


@pytest.mark.parametrize("text", _FALSE_REJECTS)
def test_diff_rule_false_rejects_are_the_safe_side_known_limitation(text: str) -> None:
    """既知の制限の固定: 秘密らしい名前と値（リテラル）が同じ行にあれば、
    値が秘密でなくても拒否する。"""

    assert _diff_gate(_diff(text))


def test_diff_rule_matches_names_after_normalisation() -> None:
    """名前の正規化（NFKC・書式文字・結合文字・見分けにくい文字）の後で判定する。"""

    for name in ("ｐａｓｓｗｏｒｄ", "pass\u200bword", "p\u0430ssword", "pas\u0301sword"):
        assert _diff_gate(_diff(f"x.{name}_hint = 'Hello world'"))


def test_diff_rule_treats_header_hunk_ranges_as_non_values() -> None:
    """``@@ -1,4 +1,1234 @@ def token():`` の範囲の数は値ではない（関数の文脈だけを調べる）。"""

    d = "diff --git a/c b/c\n--- a/c\n+++ b/c\n@@ -1000,3 +1000,4444 @@ def token():\n+x = 1\n"
    assert not _diff_gate(d)


def test_diff_rule_is_linear_on_200k_named_lines() -> None:
    import time

    line = "+password_hint_" + "a" * 50 + " = x.y\n"
    text = (line * (200_000 // len(line) + 1))[:200_000]
    start = time.process_time()
    _diff_gate(text)
    assert time.process_time() - start < 2.0


# -- N5: 切り詰めの手がかり ---------------------------------------------------------------

_N = 20000


def _at_cut(text: str, cut_inside: int) -> str:
    """text の先頭から cut_inside 文字の位置が 20,000 文字目（切れ目）になるように前を埋める。"""

    pad = _N - cut_inside
    filler = ("a " * (pad // 2 + 1))[:pad]
    if pad:
        filler = filler[:-1] + "\n"  # 行頭の規則（netrc 等）が当たるよう、前の行を閉じる
    return filler + text + " zz" * 30


@pytest.mark.parametrize(
    ("text", "value"),
    [
        pytest.param(f"<password>{PW}</password>", PW, id="xml_close_tag_cut"),
        pytest.param(f"<cfg:password>{PW}</cfg:password>", PW, id="xml_ns_close_tag_cut"),
        pytest.param(f'<password type="plain">{PW}</password>', PW, id="xml_attr_close_tag_cut"),
        pytest.param(f'<input name="password" value="{PW}">', PW, id="html_input_gt_cut"),
        pytest.param(f"<add key='ApiKey' value='{PW}'/>", PW, id="xml_add_gt_cut"),
        pytest.param(f"bytes.fromhex('{HEX64}')", HEX64, id="hex_close_quote_cut"),
        pytest.param(f"password {PW} \nnext", PW, id="netrc_eol_cut"),
    ],
)
def test_truncation_cutting_a_terminator_still_masks_value(text: str, value: str) -> None:
    """切れ目が値の後ろ（閉じタグ・``>``・閉じ引用符・行末の手前）のどこに来ても値は残らない。"""

    start = text.index(value)
    for k in range(start + len(value), len(text) + 1):
        out = redact_text(_at_cut(text, k))
        assert out.endswith("…[truncated]"), k
        assert value not in out, (k, out[-80:])


# -- N6: 引用符なしの値の「コードの形」の例外（一部を狭めた） --------------------------------


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("DB_PASSWORD=Tr0ub" + "4dor(3x)", "4dor(3x)"),
        ("DB_PASSWORD=$ecr" + "etPass9", "etPass9"),
        ("DB_PASSWORD=!@#$%" + "^&*", "%^&*"),
        ("api_key: Ab" + "c[9-x!]", "c[9-x!]"),
    ],
)
def test_n6_code_shaped_values_that_are_not_code_are_masked(text: str, value: str) -> None:
    assert value not in redact_text(text)
    assert contains_secret(text)


def test_n6_reference_shaped_values_stay_unmasked_known_limitation() -> None:
    """既知の制限の固定: 属性の参照・添字と同じ形の値（``Spring.Time.Now`` など）は伏せない。

    コードの参照（``settings.API_KEY``・``os.environ[KEY]``）と区別できない。差分の判定でも拒否しない。
    """

    for text, value in (
        ("DB_PASSWORD=Spring" + ".Time" + ".Now", "Spring.Time.Now"),
        ("api_key: Ab" + "c[x9Q]", "Abc[x9Q]"),
    ):
        assert value in redact_text(text)


@pytest.mark.parametrize(
    "text",
    [
        "api_key = os.environ['API_KEY']",
        "token = make_token(user)",
        "api_key=${API_KEY}",
        "api_key=$API_KEY",
        "api_key=$api_key",
        "token = {",
        "secret_key = settings.SECRET_KEY",
        "password: Optional[str] = None",
    ],
)
def test_n6_real_code_references_stay_unmasked(text: str) -> None:
    assert redact_text(text) == text


# -- N7: 区切りの Unicode と名前の結合文字 --------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"password：{PW}",
        f"password＝{PW}",
        f"pas\u0301sword = '{PW}'",
        f"api_key\xa0=\xa0{PW}",
        f"api_key =\u3000{PW}",
        f"api_key\u2009=\u2009{PW}",
        f"token:\u202f{PW}",
        f"password: |\u2028  {PW}",
        f"password: |\u2029  {PW}",
        f"secret:\u0085  - {PW}",
    ],
    ids=lambda v: v.encode("unicode_escape").decode()[:28],
)
def test_n7_unicode_separators_and_combining_marks(text: str) -> None:
    _assert_gone(redact_text(text), PW)
    assert contains_secret(text)


def test_n7_output_keeps_original_characters_outside_the_value() -> None:
    out = redact_text(f"note\u3000ok api_key\xa0=\xa0{PW}")
    assert out.startswith("note\u3000ok api_key\xa0=\xa0") and PW not in out


# -- 既存の書き方が変わらない（過剰なマスクを広げすぎない） -------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "- name: DB_HOST\n  value: db",
        '{"name": "region", "value": "eu-west-1"}',
        '<property name="hibernate.dialect">org.example.Dialect</property>',
        'variable "region" {\n  default = "eu-west-1"\n}',
        'builder.name("x").port(5432)',
        "timeout = os.getenv('T') or '30'",
        "docker run -p 8080:80 app",
        "set -x PATH /usr/bin",
        "mkdir -p build/out",
        json.dumps({"name": "DB_HOST", "valueFrom": {"configMapKeyRef": {"name": "db"}}}),
    ],
)
def test_n1_neighbouring_ordinary_forms_unchanged(text: str) -> None:
    assert redact_text(text) == text


# -- N8: redact_path は区切りをまたぐ名前と値も伏せる ------------------------------------------


@pytest.mark.parametrize(
    "path",
    ["cfg/password=/" + PW + ".txt", "a/token: " + PW + "/b.py", "x/api_key=/" + PW],
)
def test_n8_redact_path_masks_values_across_separators(path: str) -> None:
    out = redaction.redact_path(path)
    assert PW not in out
    assert not out.startswith("/") and ".." not in out


@pytest.mark.parametrize(
    "path",
    ["app/tasks.py", "secrets/password.txt", "blobs/" + "3a18f6d4b2907e5c" * 2 + "3a18f6d4.bin"],
)
def test_n8_redact_path_keeps_plain_paths(path: str) -> None:
    assert redaction.redact_path(path) == path
