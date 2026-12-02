"""AL-059: AI 送信のマスク漏れ（SARIF のルール ID・パス）と費用の過少計上（AL-054 の L-4・L-6）。

固定の合成フィクスチャのみ。外部ネットワーク・実キーは使わない（127.0.0.1 の偽サーバーのみ）。
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from aegis_adapters.model import MockModel, ModelInput
from aegis_adapters.model_anthropic import AnthropicModel
from aegis_adapters.model_factory import send_digest, send_preview
from aegis_adapters.model_openai import OpenAICompatibleModel
from aegis_adapters.model_remote import (
    ModelConfig,
    build_user_message,
    cost_micros,
    estimate_input_tokens,
    usage_from_estimate,
)
from aegis_adapters.sarif import evidence_digest, parse_sarif, safe_rule_id
from aegis_core.redaction import high_entropy_tokens, redact_text
from tests.model_server_support import FakeModelServer, proposal_json, serve

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
SEMGREP_SARIF = ROOT / "fixtures" / "expected" / "semgrep-1.187.0-semgrep-cases.sarif"

# 固定の合成値（実在しない）。AL-054 の指摘の例。既存のマスクは高エントロピーとして伏せる。
HI_ENTROPY_ID = "x9Kq2LmP7vRt4ZsW8yNb3HcJ6dFg1QeA"
# 既知の秘密の形（github_token）の固定合成値
GH_LIKE = "ghp_" + "Q7w8E9r0T1y2U3i4O5p6A7s8D9f0"

SECRET_LIKE_RULE_IDS = (
    HI_ENTROPY_ID,
    "custom/" + HI_ENTROPY_ID,
    "rules." + HI_ENTROPY_ID + ".check",
    "a3f9c1e7b2d84f60a3f9c1e7b2d8",  # 28 桁の 16 進（git SHA・sha256 の長さではない）
    "Zx81Qw-Er72Ty_Ui63Op-As54Df",  # 大小混在・数字入りの区切り付きトークン
    "kqzvbwnxjmrtplhgdfscyoeua",  # 英小文字だけでも区切りの無い長い塊（25 文字）
)

NORMAL_RULE_IDS = (
    "py/sql-injection",
    "python.lang.security.audit.dangerous-subprocess-use-audit",
    "rules.aegis.python.jwt-signature-not-verified",
    "js/unsafe-deserialization-of-user-data",
    "no-unsafe-optional-chaining",
    "CKV_AWS_20",
    "B101",
    "S2068",
    "GO-2023-1234",
    "ext.rule.a",
    "generic-api-key",
    "aegis.python.subprocess-shell-true",
)


def _sarif_doc(rule_id: str, uri: str = "app/x.py") -> dict[str, object]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "x", "rules": [{"id": rule_id}]}},
                "results": [
                    {
                        "ruleId": rule_id,
                        "level": "error",
                        "message": {"text": "external finding"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


# -- L-4 (a): SARIF のルール ID ----------------------------------------------------


@pytest.mark.parametrize("raw", SECRET_LIKE_RULE_IDS)
def test_secret_like_rule_id_is_not_stored_verbatim(raw: str) -> None:
    assert redact_text(raw) != raw  # 前提: 既存のマスクが伏せる値
    got = safe_rule_id(raw)
    expected = "rule-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    assert got == expected  # 既存のハッシュ形と同じ、安定した非秘密の置き換え
    assert got == safe_rule_id(raw)  # 決定的
    [obs] = parse_sarif(_sarif_doc(raw), source_name="ext-tool").observations
    assert obs.rule_id == expected
    assert HI_ENTROPY_ID not in repr(obs)
    assert raw not in repr(obs)
    # 指紋・根拠ダイジェストは置き換え後の ID から決定的に作られる
    assert obs.evidence_digest == evidence_digest("ext-tool", expected, "app/x.py", 3)
    again = parse_sarif(_sarif_doc(raw), source_name="ext-tool").observations[0]
    assert again.fingerprint("p", "external:ext-tool") == obs.fingerprint("p", "external:ext-tool")


@pytest.mark.parametrize("raw", NORMAL_RULE_IDS)
def test_normal_rule_ids_are_unchanged(raw: str) -> None:
    assert safe_rule_id(raw) == raw
    [obs] = parse_sarif(_sarif_doc(raw), source_name="ext-tool").observations
    assert obs.rule_id == raw


def test_recorded_semgrep_rule_ids_are_unchanged() -> None:
    doc = json.loads(SEMGREP_SARIF.read_text(encoding="utf-8"))
    raw_ids = {r["ruleId"] for run in doc["runs"] for r in run["results"]}
    parsed = parse_sarif(doc, source_name="semgrep")
    assert {o.rule_id for o in parsed.observations} == raw_ids


def test_high_entropy_tokens_matches_redact_text() -> None:
    text = f"a {HI_ENTROPY_ID} b {GH_LIKE} c dangerous-subprocess-use-audit d {'0' * 40} e"
    tokens = high_entropy_tokens(text)
    # 既知の秘密（github_token）・40 桁 16 進は含めず、高エントロピーで伏せる塊だけを返す
    assert tokens == (HI_ENTROPY_ID, "dangerous-subprocess-use-audit")
    assert redact_text(text).count("[REDACTED:high_entropy]") == len(tokens)
    assert high_entropy_tokens("app/tasks.py") == ()


def test_hashed_rule_ids_still_distinguish_rules() -> None:
    a, b = SECRET_LIKE_RULE_IDS[0], SECRET_LIKE_RULE_IDS[1]
    assert safe_rule_id(a) != safe_rule_id(b)


# -- L-4 (b): AI 送信時に全項目をマスク --------------------------------------------


def _secret_input() -> ModelInput:
    return ModelInput(
        finding_summary="外部の検査が報告した問題",
        code_excerpt="run(user_input)\n",
        relative_path=f"app/{HI_ENTROPY_ID}/settings.py",
        rule_id=f"external:ext-tool/{GH_LIKE}",
    )


def test_redacted_masks_rule_id_and_relative_path() -> None:
    r = _secret_input().redacted()
    assert HI_ENTROPY_ID not in r.relative_path and "[REDACTED:" in r.relative_path
    assert GH_LIKE not in r.rule_id and "[REDACTED:github_token]" in r.rule_id
    assert r.relative_path.endswith(".py")  # 秘密でない部分は残る


def test_preview_digest_and_sent_message_do_not_contain_secrets() -> None:
    mi = _secret_input()
    for text in (mi.preview(), build_user_message(mi)):
        assert HI_ENTROPY_ID not in text and GH_LIKE not in text
    dest = ModelConfig(
        provider="openai_compatible", base_url="http://127.0.0.1:9/v1", model="m"
    ).destination()
    assert HI_ENTROPY_ID not in send_preview(mi, dest)
    assert GH_LIKE not in send_preview(mi, dest)


def test_approval_digest_is_over_the_redacted_payload_actually_sent() -> None:
    mi = _secret_input()
    # 承認が紐付くのは「マスク後に送る内容」。マスク済みの入力から作っても同じダイジェスト
    assert mi.digest() == mi.redacted().digest()
    assert mi.digest() == hashlib.sha256(mi.preview().encode("utf-8")).hexdigest()
    dest = ModelConfig(
        provider="openai_compatible", base_url="http://127.0.0.1:9/v1", model="m"
    ).destination()
    assert send_digest(mi, dest) == send_digest(mi.redacted(), dest)
    # プレビュー（人が承認する内容）と、実際に送る利用者メッセージのデータ部が一致する
    shown = json.loads(mi.preview())
    user = build_user_message(mi)
    sent = json.loads(user.split("\n", 1)[1].rsplit("\n", 1)[0])
    assert sent == {
        "rule_id": shown["rule_id"],
        "path": shown["path"],
        "finding_summary": shown["finding_summary"],
        "code_excerpt": shown["code_excerpt"],
    }
    # 送る内容（マスク後）が変われば承認は失効する
    other = ModelInput(mi.finding_summary, mi.code_excerpt, "app/other.py", mi.rule_id)
    assert other.digest() != mi.digest()


def test_secret_in_path_and_rule_not_in_request_body() -> None:
    with serve(FakeModelServer(kind="openai", content=proposal_json())) as srv:
        cfg = ModelConfig(provider="openai_compatible", base_url=srv.base_url, model="m")
        OpenAICompatibleModel(cfg).propose(_secret_input())
    [req] = srv.requests
    raw = req.body.decode("utf-8")
    assert HI_ENTROPY_ID not in raw and GH_LIKE not in raw
    assert "[REDACTED:" in raw


def test_mock_model_output_does_not_echo_secret_rule_or_path() -> None:
    p = MockModel().propose(_secret_input())
    blob = p.rationale + p.candidate_diff + "".join(p.tests_suggested)
    assert HI_ENTROPY_ID not in blob and GH_LIKE not in blob


def test_identifier_exceptions_are_kept_on_send() -> None:
    sha256 = "0123456789abcdef" * 4
    git_sha = "0123456789abcdef0123456789abcdef01234567"
    # 既存の例外（単独の 40/64 桁 16 進）はそのまま。範囲は従来と同じで広げない
    mi = ModelInput("要約", "x = 1\n", f"{sha256}.json", git_sha)
    r = mi.redacted()
    assert r.relative_path == f"{sha256}.json"
    assert r.rule_id == git_sha
    plain = ModelInput("要約", "x = 1\n", "app/tasks.py", "python.lang.security.audit.exec")
    assert plain.redacted() == plain  # 通常の短いパス・ルール ID は変わらない


# -- L-6: 費用は見積もりと報告の大きい方 -------------------------------------------

PRICES = {"input_micros_per_1k": 3000, "output_micros_per_1k": 15000, "max_output_tokens": 1000}


def _plain_input() -> ModelInput:
    return ModelInput("要約", "def f():\n    run(user_input)\n", "app/tasks.py", "ext.rule.a")


def test_usage_charges_max_of_estimate_and_reported() -> None:
    cfg = ModelConfig(**PRICES)  # type: ignore[arg-type]
    zero = usage_from_estimate(cfg, 500, 0, 0)
    assert (zero.input_tokens, zero.output_tokens) == (500, 1000)
    assert zero.cost_micros == cost_micros(cfg, 500, 1000) > 0
    high = usage_from_estimate(cfg, 500, 90_000, 4_000)
    assert (high.input_tokens, high.output_tokens) == (90_000, 4_000)
    assert high.cost_micros == cost_micros(cfg, 90_000, 4_000)
    # 不正な報告値（負数・真偽値・文字列・欠落）は見積もりで計上（従来どおり）
    for bad in (-1, True, "9999", None, 10_000_001):
        u = usage_from_estimate(cfg, 500, bad, bad)
        assert (u.input_tokens, u.output_tokens) == (500, 1000)


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_zero_reported_usage_still_charges_the_estimate(
    kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_TEST_MODEL_KEY", "test-model-key-0000")
    usage = (
        {"prompt_tokens": 0, "completion_tokens": 0}
        if kind == "openai"
        else {"input_tokens": 0, "output_tokens": 0}
    )
    with serve(FakeModelServer(kind=kind, content=proposal_json(), usage=usage)) as srv:
        if kind == "openai":
            cfg = ModelConfig(
                provider="openai_compatible",
                base_url=srv.base_url,
                model="m",
                **PRICES,  # type: ignore[arg-type]
            )
            model: OpenAICompatibleModel | AnthropicModel = OpenAICompatibleModel(cfg)
        else:
            cfg = ModelConfig(
                provider="anthropic",
                base_url=srv.base_url,
                model="m",
                api_key_env="AEGIS_TEST_MODEL_KEY",
                **PRICES,  # type: ignore[arg-type]
            )
            model = AnthropicModel(cfg)
        mi = _plain_input()
        p = model.propose(mi)
    assert p.usage.input_tokens == estimate_input_tokens(mi)
    assert p.usage.output_tokens == PRICES["max_output_tokens"]
    assert p.usage.cost_micros == model.estimate_cost_micros(mi) > 0


def test_reported_above_estimate_is_charged_as_reported() -> None:
    usage = {"prompt_tokens": 50_000, "completion_tokens": 1_500}
    with serve(FakeModelServer(kind="openai", content=proposal_json(), usage=usage)) as srv:
        cfg = ModelConfig(
            provider="openai_compatible",
            base_url=srv.base_url,
            model="m",
            **PRICES,  # type: ignore[arg-type]
        )
        p = OpenAICompatibleModel(cfg).propose(_plain_input())
    assert (p.usage.input_tokens, p.usage.output_tokens) == (50_000, 1_500)
    assert p.usage.cost_micros == cost_micros(cfg, 50_000, 1_500)
