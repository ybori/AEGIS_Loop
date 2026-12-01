"""OpenAI 互換 Chat Completions アダプター（AL-043 / ADR-015）。

Ollama・LM Studio・llama.cpp server・vLLM・OpenAI・OpenAI 互換ゲートウェイを同じ形で扱う。
POST {base_url}/chat/completions。ツール定義は送らず、応答の tool_calls / function_call は読まない。
"""

from __future__ import annotations

from collections.abc import Mapping

from .model import ModelInput, ModelProposal, ModelUsage
from .model_remote import (
    PROVIDER_OPENAI_COMPATIBLE,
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


class OpenAICompatibleModel(RemoteModelBase):
    def __init__(self, config: ModelConfig, environ: Mapping[str, str] | None = None) -> None:
        if config.provider != PROVIDER_OPENAI_COMPATIBLE:
            raise ModelConfigError("provider must be openai_compatible")
        super().__init__(config, environ)

    def request_body(self, model_input: ModelInput) -> dict[str, object]:
        return self.text_request_body(SYSTEM_PROMPT, build_user_message(model_input))

    def text_request_body(self, system: str, user: str) -> dict[str, object]:
        return {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
            "max_tokens": self.config.max_output_tokens,
            "stream": False,
        }

    def propose(self, model_input: ModelInput) -> ModelProposal:
        text, usage = self._call(self.request_body(model_input), estimate_input_tokens(model_input))
        return parse_proposal_text(text, usage)

    def complete_text(self, system: str, user: str) -> tuple[str, ModelUsage]:
        return self._call(
            self.text_request_body(system, user), estimate_tokens(system) + estimate_tokens(user)
        )

    def _call(self, body: dict[str, object], est_in: int) -> tuple[str, ModelUsage]:
        headers: dict[str, str] = {}
        key = api_key_from_env(self.config, self._environ)
        if key is not None:
            headers["Authorization"] = f"Bearer {key}"
        resp = post_json(self.config, "/chat/completions", body, headers)
        raw_usage = resp.get("usage")
        u = raw_usage if isinstance(raw_usage, dict) else {}
        usage = usage_from_estimate(
            self.config, est_in, u.get("prompt_tokens"), u.get("completion_tokens")
        )
        choices = resp.get("choices")
        if not isinstance(choices, list) or len(choices) < 1 or not isinstance(choices[0], dict):
            raise ModelCallFailed("response_schema_mismatch", sent=True, usage=usage)
        choice = choices[0]
        if choice.get("finish_reason") == "length":
            raise ModelCallFailed("output_truncated", sent=True, usage=usage)
        message = choice.get("message")
        # content 以外（tool_calls / function_call 等）は読まない
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise ModelCallFailed("response_schema_mismatch", sent=True, usage=usage)
        return content, usage
