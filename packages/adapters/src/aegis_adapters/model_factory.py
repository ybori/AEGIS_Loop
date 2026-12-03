"""運用者設定からモデルアダプターを選ぶ（AL-043 / ADR-015）。

送信プレビューと承認ダイジェストには送信先（provider・host・接続先の全体・model・
データの行き先・プロンプト版）を含め、送信先が変われば以前の承認は一致しなくなる。
mock は従来どおり内容のみのダイジェスト。
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

from .model import MockModel, ModelAdapter, ModelInput
from .model_agent_cli import ClaudeCodeCliModel, CodexCliModel, agent_cli_refusal
from .model_anthropic import AnthropicModel
from .model_openai import OpenAICompatibleModel
from .model_remote import (
    PROVIDER_ANTHROPIC,
    PROVIDER_CLAUDE_CODE_CLI,
    PROVIDER_CODEX_CLI,
    PROVIDER_MOCK,
    PROVIDER_OPENAI_COMPATIBLE,
    ModelConfig,
    ModelConfigError,
    ModelDestination,
)


def build_model_adapter(
    config: ModelConfig,
    environ: Mapping[str, str] | None = None,
    *,
    agent_cli_accepted: bool = False,
    agent_cli_isolation_verified: bool = False,
) -> ModelAdapter:
    """アダプターを作る。AI エージェント CLI は了承と隔離の検証が無ければ作らない（AL-119）。"""

    refusal = agent_cli_refusal(
        config.provider,
        accepted=agent_cli_accepted,
        isolation_verified=agent_cli_isolation_verified,
    )
    if refusal is not None:
        raise ModelConfigError(refusal)
    if config.provider == PROVIDER_MOCK:
        return MockModel()
    if config.provider == PROVIDER_OPENAI_COMPATIBLE:
        return OpenAICompatibleModel(config, environ)
    if config.provider == PROVIDER_ANTHROPIC:
        return AnthropicModel(config, environ)
    if config.provider == PROVIDER_CLAUDE_CODE_CLI:  # AL-050 / ADR-022
        return ClaudeCodeCliModel(config, environ)
    if config.provider == PROVIDER_CODEX_CLI:
        return CodexCliModel(config, environ)
    raise ModelConfigError("unknown provider")


def send_preview(model_input: ModelInput, destination: ModelDestination) -> str:
    """人間が承認する送信プレビュー（マスク済み）。実モデルでは送信先も示す。"""

    if destination.provider == PROVIDER_MOCK:
        return model_input.preview()
    return json.dumps(
        {"destination": destination.as_dict(), "content": json.loads(model_input.preview())},
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )


def send_digest(model_input: ModelInput, destination: ModelDestination) -> str:
    """承認が紐付くダイジェスト（実モデルは送信先込みプレビュー文字列の sha256）。"""

    if destination.provider == PROVIDER_MOCK:
        return model_input.digest()
    return hashlib.sha256(send_preview(model_input, destination).encode("utf-8")).hexdigest()
