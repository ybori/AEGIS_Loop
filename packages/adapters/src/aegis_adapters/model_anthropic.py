"""Anthropic Messages API アダプター（AL-043 / ADR-015）。

POST {base_url}/v1/messages。ツール定義は送らず、応答は type="text" のブロックだけを読む
（tool_use 等は無視）。
"""

from __future__ import annotations

from collections.abc import Mapping

from .model import ModelInput, ModelProposal, ModelUsage
from .model_remote import (
    PROVIDER_ANTHROPIC,
    SYSTEM_PROMPT,
    ModelCallFailed,
    ModelConfig,
    ModelConfigError,
    RemoteModelBase,
    api_key_from_env,
    build_user_message,
    estimate_input_tokens,
    estimate_tokens,
    parse_proposal_text,
    post_json,
    usage_from_estimate,
)

ANTHROPIC_VERSION = "2023-06-01"


class AnthropicModel(RemoteModelBase):
    def __init__(self, config: ModelConfig, environ: Mapping[str, str] | None = None) -> None:
        if config.provider != PROVIDER_ANTHROPIC:
            raise ModelConfigError("provider must be anthropic")
        super().__init__(config, environ)

    def request_body(self, model_input: ModelInput) -> dict[str, object]:
        return self.text_request_body(SYSTEM_PROMPT, build_user_message(model_input))

    def text_request_body(self, system: str, user: str) -> dict[str, object]:
        return {
            "model": self.config.model,
            "max_tokens": self.config.max_output_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "temperature": 0,
        }

    def propose(self, model_input: ModelInput) -> ModelProposal:
        text, usage = self._call(self.request_body(model_input), estimate_input_tokens(model_input))
        return parse_proposal_text(text, usage)

    def complete_text(self, system: str, user: str) -> tuple[str, ModelUsage]:
        return self._call(
            self.text_request_body(system, user), estimate_tokens(system) + estimate_tokens(user)
        )

    def _call(self, body: dict[str, object], est_in: int) -> tuple[str, ModelUsage]:
        key = api_key_from_env(self.config, self._environ)
        if key is None:  # 設定検証で必須にしているが多重防御
            raise ModelCallFailed("api_key_missing", sent=False)
        headers = {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION}
        resp = post_json(self.config, "/v1/messages", body, headers)
        raw_usage = resp.get("usage")
        u = raw_usage if isinstance(raw_usage, dict) else {}
        usage = usage_from_estimate(
            self.config, est_in, u.get("input_tokens"), u.get("output_tokens")
        )
        if resp.get("stop_reason") == "max_tokens":
            raise ModelCallFailed("output_truncated", sent=True, usage=usage)
        blocks = resp.get("content")
        if not isinstance(blocks, list):
            raise ModelCallFailed("response_schema_mismatch", sent=True, usage=usage)
        texts = [
            b["text"]
            for b in blocks
            if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
        ]
        if not texts:
            raise ModelCallFailed("response_schema_mismatch", sent=True, usage=usage)
        return "".join(texts), usage
