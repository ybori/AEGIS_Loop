"""Anthropic Messages API アダプター（AL-043 / ADR-015）。

POST {base_url}/v1/messages。ツール定義は送らず、応答は type="text" のブロックだけを読む
（tool_use 等は無視）。
"""

from __future__ import annotations

from collections.abc import Mapping

from .model import ModelInput, ModelProposal
from .model_remote import (
    PROVIDER_ANTHROPIC,
    SYSTEM_PROMPT,
    ModelCallFailed,
    ModelConfig,
    ModelConfigError,
    RemoteModelBase,
    api_key_from_env,
    build_user_message,
    parse_proposal_text,
    post_json,
    usage_from,
)

ANTHROPIC_VERSION = "2023-06-01"


class AnthropicModel(RemoteModelBase):
    def __init__(self, config: ModelConfig, environ: Mapping[str, str] | None = None) -> None:
        if config.provider != PROVIDER_ANTHROPIC:
            raise ModelConfigError("provider must be anthropic")
        super().__init__(config, environ)

    def request_body(self, model_input: ModelInput) -> dict[str, object]:
        return {
            "model": self.config.model,
            "max_tokens": self.config.max_output_tokens,
            "system": SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": build_user_message(model_input)}],
            "temperature": 0,
        }

    def propose(self, model_input: ModelInput) -> ModelProposal:
        key = api_key_from_env(self.config, self._environ)
        if key is None:  # 設定検証で必須にしているが多重防御
            raise ModelCallFailed("api_key_missing", sent=False)
        headers = {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION}
        resp = post_json(self.config, "/v1/messages", self.request_body(model_input), headers)
        raw_usage = resp.get("usage")
        u = raw_usage if isinstance(raw_usage, dict) else {}
        usage = usage_from(self.config, model_input, u.get("input_tokens"), u.get("output_tokens"))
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
        return parse_proposal_text("".join(texts), usage)
