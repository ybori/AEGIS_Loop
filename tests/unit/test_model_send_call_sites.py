"""AL-119（AL-101 G4-F13）: モデルへ送る部品は、承認の判定を通る場所からだけ呼ばれる。

送信の最下層（``complete_text``・``complete``・``propose``・``post_json``）と、アダプターの組み立ては、
承認の判定を持たない。新しい機能がこれらを直接呼ぶと、人の承認・予算・マスクを通らずに送れてしまう。
製品コード（apps・packages・scripts・worker）の呼び出し箇所を構文木で数え上げ、許可した箇所
（承認の判定を通る経路）以外から呼ばれていないことを確かめる。新しい呼び出し箇所を足すときは、
その経路に承認の判定があることをレビューで確かめてから、ここに足す。
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
PRODUCT_DIRS = ("apps", "packages", "scripts", "worker")

# 名前 → 許可する（ファイル, 呼び出しを囲む関数）
ALLOWED: dict[str, frozenset[tuple[str, str]]] = {
    # 修正案: 承認・予算・AI 有効の判定（send_to_model）のあとだけ
    "propose": frozenset({("apps/api/src/aegis_api/repairs.py", "send_to_model")}),
    # 監査レビュー（評価専用）: 切り出しごとのダイジェスト承認（AuditRun.run）のあとだけ
    "complete": frozenset(
        {("packages/adapters/src/aegis_adapters/audit_review.py", "AuditRun.run")}
    ),
    "complete_text": frozenset(
        {("packages/adapters/src/aegis_adapters/audit_review.py", "RemoteReviewModel.complete")}
    ),
    "complete_with_usage": frozenset(
        {("packages/adapters/src/aegis_adapters/model_agent_cli.py", "AgentCliModel.complete")}
    ),
    "post_json": frozenset(
        {
            ("packages/adapters/src/aegis_adapters/model_openai.py", "OpenAICompatibleModel._call"),
            ("packages/adapters/src/aegis_adapters/model_anthropic.py", "AnthropicModel._call"),
        }
    ),
    # アダプターの組み立て: 修正案は送信の経路だけ、監査は評価専用スクリプトだけ
    "build_model_adapter": frozenset({("apps/api/src/aegis_api/routes/repairs.py", "send_repair")}),
    "build_review_model": frozenset({("scripts/ai_audit_bench.py", "main")}),
    # AI エージェント CLI（G4-F8・F9）は工場関数（了承と隔離の判定）からだけ作る
    "ClaudeCodeCliModel": frozenset(
        {("packages/adapters/src/aegis_adapters/model_factory.py", "build_model_adapter")}
    ),
    "CodexCliModel": frozenset(
        {("packages/adapters/src/aegis_adapters/model_factory.py", "build_model_adapter")}
    ),
    "OpenAICompatibleModel": frozenset(
        {
            ("packages/adapters/src/aegis_adapters/model_factory.py", "build_model_adapter"),
            ("packages/adapters/src/aegis_adapters/audit_review.py", "build_review_model"),
        }
    ),
    "AnthropicModel": frozenset(
        {
            ("packages/adapters/src/aegis_adapters/model_factory.py", "build_model_adapter"),
            ("packages/adapters/src/aegis_adapters/audit_review.py", "build_review_model"),
        }
    ),
}


def _product_files() -> list[Path]:
    out: list[Path] = []
    for d in PRODUCT_DIRS:
        for p in (ROOT / d).rglob("*.py"):
            if not {"node_modules", ".venv", "__pycache__"} & set(p.parts):
                out.append(p)
    return sorted(out)


def _call_sites() -> dict[str, set[tuple[str, str]]]:
    found: dict[str, set[tuple[str, str]]] = {name: set() for name in ALLOWED}

    def visit(node: ast.AST, rel: str, scope: list[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(child, rel, [*scope, child.name])
                continue
            if isinstance(child, ast.Call):
                f = child.func
                name = (
                    f.attr
                    if isinstance(f, ast.Attribute)
                    else f.id
                    if isinstance(f, ast.Name)
                    else None
                )
                if name in found:
                    # 囲む関数（クラス.関数。入れ子の関数は外側の関数で数える）
                    funcs = scope[:2]
                    found[name].add((rel, ".".join(funcs)))
            visit(child, rel, scope)

    for p in _product_files():
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        visit(tree, p.relative_to(ROOT).as_posix(), [])
    return found


def test_model_send_primitives_called_only_behind_approval_gate() -> None:
    found = _call_sites()
    unexpected = {name: sorted(sites - ALLOWED[name]) for name, sites in found.items()}
    assert {k: v for k, v in unexpected.items() if v} == {}
    # 許可した箇所が実在する（数え上げが壊れて何も見つけない状態を合格にしない）
    for name, allowed in ALLOWED.items():
        assert found[name] == allowed, name
