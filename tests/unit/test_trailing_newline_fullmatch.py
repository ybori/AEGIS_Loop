"""AL-083: `re.match` と `^…$` の組の入力検査を fullmatch に置き換える。

対象は AL-080 の範囲外の 12 か所と、リポジトリ全体の検索で見つけた追加分。

Python の `re` では `$` が末尾の改行の直前にも一致するため、`_X.match(value)`（`_X` が `^…$`）は
`value + "\\n"` を受け付けていた。箇所ごとに、末尾に改行のある値が拒否されること（`\\r\\n` も）と、
既存の正当な値がこれまでどおり受理されることを確かめる。値はすべて試験内の固定の合成値。
外部への接続・実モデル・docker は使わない。
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from pydantic import ValidationError

from aegis_adapters import audit_review
from aegis_adapters.audit_review import (
    AUDIT_PROMPT_VERSION,
    AuditApproval,
    AuditRefused,
    Endpoint,
    SendAliases,
    Slice,
    SliceRejected,
    Span,
    slice_from_mapping,
)
from aegis_adapters.model import ModelUsage
from aegis_adapters.model_remote import DATA_LOCAL, ModelConfig, ModelConfigError, ModelDestination
from aegis_api import gitsafe
from aegis_api.test_deps import parse_requirement_line
from aegis_core import redaction
from aegis_core.publishing import PublishReason, PublishRequest, evaluate_publish
from aegis_core.supply_chain import ScannerLock
from tests.agent_cli_support import claude_envelope, codex_events, make_fake_cli

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
SHA = "0123456789abcdef0123456789abcdef01234567"
HEX64 = "0123456789abcdef" * 4
TAILS = ("\n", "\r\n")


def _load_script(name: str) -> ModuleType:
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"al083_{name}", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# -- 1. apps/api/src/aegis_api/gitsafe.py `_SHA` ------------------------------------------


@pytest.mark.parametrize("tail", TAILS)
def test_gitsafe_rejects_sha_with_trailing_newline_before_git(
    tail: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, ...]] = []

    def fake_run_git(repo: Path, *args: str) -> bytes:
        calls.append(args)
        return (SHA + "\n").encode()

    monkeypatch.setattr(gitsafe, "run_git", fake_run_git)
    with pytest.raises(gitsafe.GitError, match="revision must be HEAD or a 40-hex commit sha"):
        gitsafe.resolve_commit(tmp_path, SHA + tail)
    assert calls == []  # git に渡す前に拒否する


def test_gitsafe_accepts_plain_sha_and_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gitsafe, "run_git", lambda repo, *args: (SHA + "\n").encode())
    assert gitsafe.resolve_commit(tmp_path, SHA) == SHA
    assert gitsafe.resolve_commit(tmp_path, "HEAD") == SHA


# -- 2. packages/core/src/aegis_core/publishing.py `_SHA` ---------------------------------


def _publish(base: str, head: str) -> PublishRequest:
    return PublishRequest(True, "aegis/fix-1", base, head, True)


@pytest.mark.parametrize("tail", TAILS)
def test_publish_rejects_sha_with_trailing_newline(tail: str) -> None:
    same = evaluate_publish(_publish(SHA + tail, SHA + tail))
    assert not same.allowed and PublishReason.INVALID_SHA in same.reasons
    for base, head in ((SHA + tail, SHA), (SHA, SHA + tail)):
        d = evaluate_publish(_publish(base, head))
        assert not d.allowed and PublishReason.INVALID_SHA in d.reasons


def test_publish_still_allows_plain_sha() -> None:
    assert evaluate_publish(_publish(SHA, SHA)).allowed


# -- 3. packages/core/src/aegis_core/redaction.py `_HEX_ID` -------------------------------


@pytest.mark.parametrize("token", [SHA, HEX64])
@pytest.mark.parametrize("tail", TAILS)
def test_hex_id_exemption_does_not_cover_trailing_newline(token: str, tail: str) -> None:
    assert not redaction._is_masked_blob(token)  # 40/64 桁の 16 進は残す（従来どおり）
    assert redaction._is_masked_blob(token + tail)  # 改行付きは例外に当たらない（伏せる側）


def test_redact_text_keeps_plain_hex_ids() -> None:
    text = f"commit {SHA}\ndigest sha256:{HEX64}\n"
    assert redaction.redact_text(text) == text


# -- 4. packages/core/src/aegis_core/supply_chain.py `_DIGEST`・`_SEMVER` ----------------


def _lock_raw() -> dict[str, object]:
    raw = json.loads((ROOT / "config" / "scanners.lock.json").read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    return raw


@pytest.mark.parametrize("field", ["version", "image_digest"])
@pytest.mark.parametrize("tail", TAILS)
def test_scanner_lock_rejects_trailing_newline(field: str, tail: str) -> None:
    raw = _lock_raw()
    scanners = raw["scanners"]
    assert isinstance(scanners, list)
    scanners[0][field] = scanners[0][field] + tail
    with pytest.raises(ValidationError):
        ScannerLock.model_validate(raw)


def test_scanner_lock_accepts_pinned_values() -> None:
    raw = _lock_raw()
    scanners = raw["scanners"]
    assert isinstance(scanners, list)
    scanners[0]["version"] = "1.2.3"
    scanners[0]["image_digest"] = "sha256:" + HEX64
    assert ScannerLock.model_validate(raw).scanners[0].image_digest == "sha256:" + HEX64


# -- 5〜7. packages/adapters/src/aegis_adapters/audit_review.py -----------------------------


def _slice_map(sid: str = "t/app/views.py:3-9", path: str = "app/views.py") -> dict[str, object]:
    return {
        "id": sid,
        "entry": {"path": path, "line": 3, "label": "handler"},
        "sink": {"path": path, "line": 9, "label": "os.system"},
        "spans": [[path, 3, 9]],
        "class_hint": "command-injection",
    }


@pytest.mark.parametrize("tail", TAILS)
def test_slice_id_with_trailing_newline_is_rejected(tail: str) -> None:
    assert slice_from_mapping(_slice_map()).id == "t/app/views.py:3-9"
    with pytest.raises(SliceRejected, match="slice_id_invalid"):
        slice_from_mapping(_slice_map(sid="t/app/views.py:3-9" + tail))


def test_alias_suffix_drops_suffix_with_trailing_newline() -> None:
    assert audit_review._alias_suffix("app/views.py") == ".py"
    assert audit_review._alias_suffix("app/views.py\n") == ""
    assert audit_review._alias_suffix("app/views.py\r\n") == ""


def test_send_alias_of_path_with_trailing_newline_has_no_newline() -> None:
    # AL-086: check_rel_path（Slice.validate）は改行入りのパスを拒否するようになった
    # （tests/unit/test_audit_rel_path_controls.py）。ここでは検証を経ない Slice でも、仮名に改行が
    # 入らないこと（多層防御）だけを確かめる。
    sl = Slice(
        id="t/x",
        entry=None,
        sink=Endpoint("app/views.py\n", 9, "os.system"),
        spans=(Span("app/views.py\n", 3, 9),),
    )
    aliases = SendAliases.for_slice(sl)
    assert aliases.paths == (("app/views.py\n", "F001"),)
    ok = SendAliases.for_slice(slice_from_mapping(_slice_map()))
    assert ok.paths == (("app/views.py", "F001.py"),)


class _StubModel:
    """外部送信のない決定的な応答（製品・評価の数値には使わない）。"""

    def __init__(self) -> None:
        self._dest = ModelDestination("openai_compatible", "127.0.0.1:1", "stub", DATA_LOCAL)

    @property
    def destination(self) -> ModelDestination:
        return self._dest

    def estimate_cost_micros(self, system: str, user: str) -> int:
        return 1

    def complete(self, system: str, user: str) -> tuple[str, ModelUsage]:
        raise AssertionError("not called")


@pytest.mark.parametrize("tail", TAILS)
def test_audit_approval_digest_with_trailing_newline_is_refused(tail: str) -> None:
    model = _StubModel()
    ok = AuditApproval(model.destination, 1, 100, 0, AUDIT_PROMPT_VERSION, (HEX64,))
    assert audit_review.AuditRun(model, ok, "stub").approval is ok
    bad = AuditApproval(model.destination, 1, 100, 0, AUDIT_PROMPT_VERSION, (HEX64 + tail,))
    with pytest.raises(AuditRefused, match="payload_not_approved"):
        audit_review.AuditRun(model, bad, "stub")


# -- 8〜9. packages/adapters/src/aegis_adapters/model_agent_cli.py ---------------------------


@pytest.mark.parametrize("tail", TAILS)
def test_cli_model_alias_with_trailing_newline_is_rejected(tail: str, tmp_path: Path) -> None:
    fake = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    base = {"provider": "claude_code_cli", "binary": str(fake.path)}
    assert ModelConfig(**base, model="sonnet").model == "sonnet"  # type: ignore[arg-type]
    with pytest.raises(ModelConfigError, match="CLI model alias"):
        ModelConfig(**base, model="sonnet" + tail)  # type: ignore[arg-type]


@pytest.mark.parametrize("image", ["sha256:" + "ab" * 32, "local/codex@sha256:" + "cd" * 32])
@pytest.mark.parametrize("tail", TAILS)
def test_codex_image_ref_with_trailing_newline_is_rejected(
    image: str, tail: str, tmp_path: Path
) -> None:
    fake = make_fake_cli(tmp_path / "bin", "docker", codex_events())
    auth = tmp_path / "codex-home" / "auth.json"
    auth.parent.mkdir()
    auth.write_text('{"tokens": "fake"}', encoding="utf-8")
    base = {
        "provider": "codex_cli",
        "container_runtime": str(fake.path),
        "codex_auth_file": str(auth),
        "model": "",
    }
    assert ModelConfig(**base, container_image=image).container_image == image  # type: ignore[arg-type]
    with pytest.raises(ModelConfigError, match="container_image"):
        ModelConfig(**base, container_image=image + tail)  # type: ignore[arg-type]


# -- 10〜11. packages/adapters/src/aegis_adapters/model_remote.py ----------------------------

_REMOTE = {"provider": "openai_compatible", "base_url": "http://127.0.0.1:1/v1"}


@pytest.mark.parametrize("tail", TAILS)
def test_remote_model_name_with_trailing_newline_is_rejected(tail: str) -> None:
    assert ModelConfig(**_REMOTE, model="m-1 large").model == "m-1 large"  # type: ignore[arg-type]
    with pytest.raises(ModelConfigError, match="printable ASCII"):
        ModelConfig(**_REMOTE, model="m-1" + tail)  # type: ignore[arg-type]


@pytest.mark.parametrize("tail", TAILS)
def test_api_key_env_with_trailing_newline_is_rejected(tail: str) -> None:
    ok = ModelConfig(**_REMOTE, model="m", api_key_env="AEGIS_FAKE_KEY")  # type: ignore[arg-type]
    assert ok.api_key_env == "AEGIS_FAKE_KEY"
    with pytest.raises(ModelConfigError, match="environment variable name"):
        ModelConfig(**_REMOTE, model="m", api_key_env="AEGIS_FAKE_KEY" + tail)  # type: ignore[arg-type]


# -- 追加: scripts/ai_audit_bench.py `_PINNED_COMMIT`・`_TARGET_NAME`（リポジトリ全体の検索で発見）


@pytest.mark.parametrize("tail", TAILS)
def test_benchmark_target_guard_rejects_trailing_newline(tail: str) -> None:
    bench = _load_script("ai_audit_bench")
    url = "https://example.invalid/r"
    assert (
        bench.benchmark_target_problem([SimpleNamespace(name="tgt", url=url, commit=SHA)]) is None
    )
    bad_name = [SimpleNamespace(name="tgt" + tail, url=url, commit=SHA)]
    assert "name invalid" in bench.benchmark_target_problem(bad_name)
    bad_commit = [SimpleNamespace(name="tgt", url=url, commit=SHA + tail)]
    assert "not pinned" in bench.benchmark_target_problem(bad_commit)


# -- 追加: 到達しないが同じ形の箇所（振る舞いが変わらないことの確認） ----------------------


def test_requirement_line_behaviour_is_unchanged() -> None:
    # apps/api/src/aegis_api/test_deps.py `_REQUIREMENT`: 照合の前に strip するため
    # 末尾の改行は残らない
    req = parse_requirement_line("requests==2.31.0\n")
    assert req is not None and req.name == "requests" and req.specifiers == ("==2.31.0",)
    marked = parse_requirement_line('pytest>=8; python_version >= "3.13"\r\n')
    assert marked is not None and marked.marker == 'python_version >= "3.13"'


def test_blind_review_line_parser_is_unchanged() -> None:
    # scripts/blind_review_shards.py `_LINE`（re.S）: fullmatch でも同じ結果（.* が末尾まで取る）
    shards = _load_script("blind_review_shards")
    for line, want in [
        ("12: x = 1", ("12", "x = 1")),
        ("3:", ("3", "")),
        ("7: tail\n", ("7", "tail\n")),
    ]:
        m = shards._LINE.fullmatch(line)
        assert m is not None and m.groups() == want
    assert shards._LINE.fullmatch("x: 1") is None
