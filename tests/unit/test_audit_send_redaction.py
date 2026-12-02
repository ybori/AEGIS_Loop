"""AL-063 AI 監査レビューの送信経路: slice_id・パスの仮名化と、承認と送信内容の結び付き。

- 合成の秘密を埋め込んだパス・slice_id が、送信本文
  （記録用の偽モデル・127.0.0.1 の偽サーバー）に残らない。
- 仮名（F001.py 等）で返った仮説は手元の対応表で実パスに戻り、未知の仮名は捨てる。
- 承認のダイジェストは、実際に送った本文のダイジェストと一致する（承認後に内容が変われば送らない）。

外部ネットワーク・実キー・実モデルは使わない。
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import aegis_adapters.audit_review as ar
from aegis_adapters.model import ModelUsage
from aegis_adapters.model_remote import DATA_LOCAL, ModelConfig, ModelDestination
from tests.model_server_support import (
    FakeModelServer,
    fake_api_key,
    fake_aws_like_secret,
    fake_github_like_token,
    serve,
)

pytestmark = pytest.mark.safety

CODE = (
    "import os\n\ndef handler(request):\n    cmd = request.args['c']\n    return os.system(cmd)\n"
)
HELPER = "def run(cmd):\n    return cmd\n"


class _Secrets:
    def __init__(self) -> None:
        # パスには github 形・AWS 形、slice_id には AWS 形（slice_id は '_' を許さない）
        self.dir_secret = fake_github_like_token()
        self.file_secret = fake_aws_like_secret()
        self.sid_secret = fake_aws_like_secret()
        self.path = f"app/{self.dir_secret}/{self.file_secret}.py"
        self.helper = f"lib/{self.dir_secret}/helper.py"
        self.sid = f"tgt/{self.sid_secret}/views.py:3-5"

    def all(self) -> tuple[str, ...]:
        return (self.dir_secret, self.file_secret, self.sid_secret)


def _snapshot(tmp_path: Path, s: _Secrets) -> Path:
    snap = tmp_path / "snap"
    for rel, text in ((s.path, CODE), (s.helper, HELPER)):
        p = snap / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return snap


def _slice(s: _Secrets, *, entry_label: str = "handler") -> ar.Slice:
    return ar.Slice(
        id=s.sid,
        entry=ar.Endpoint(s.path, 3, entry_label),
        sink=ar.Endpoint(s.path, 5, "os.system"),
        spans=(ar.Span(s.path, 3, 5), ar.Span(s.helper, 1, 2)),
        class_hint="command-injection",
    ).validate()


def _hyp(path: str, line: int, **kw: object) -> dict[str, object]:
    h: dict[str, object] = {
        "class": "command-injection",
        "path": path,
        "line": line,
        "confidence": "high",
        "rationale": "request argument flows to os.system",
        "source_description": "request.args",
        "sink_description": "os.system",
    }
    h.update(kw)
    return h


def _out(*items: object) -> str:
    return json.dumps({"hypotheses": list(items)})


def _assert_no_leak(text: str, s: _Secrets) -> None:
    for secret in s.all():
        assert secret not in text
    assert s.path not in text and s.helper not in text and s.sid not in text


class _Recorder:
    """送った本文を記録するだけの偽モデル（外部送信なし）。"""

    def __init__(self, text: str, cost: int = 10) -> None:
        self.text = text
        self.cost = cost
        self.sent: list[tuple[str, str]] = []

    @property
    def destination(self) -> ModelDestination:
        return ModelDestination("openai_compatible", "127.0.0.1:1", "recorder", DATA_LOCAL)

    def estimate_cost_micros(self, system: str, user: str) -> int:
        return self.cost

    def complete(self, system: str, user: str) -> tuple[str, ModelUsage]:
        self.sent.append((system, user))
        return self.text, ModelUsage("openai_compatible", "recorder", 10, 5, self.cost)


def _run(model: _Recorder, snap: Path, slices: list[ar.Slice]) -> ar.AuditReport:
    plan = ar.plan_audit(model, snap, slices, max_slices=5)
    approval = ar.AuditApproval.for_plan(model.destination, plan, max_slices=5, budget_micros=1000)
    return ar.AuditRun(model, approval, "recorder").run(snap, slices)


# --- 送信内容に秘密を含むパス・slice_id が残らない ------------------------------------------


def test_review_input_hides_secret_path_and_slice_id(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    ri = ar.build_review_input(snap, _slice(s))
    msg = ri.user_message()
    _assert_no_leak(msg, s)
    data = json.loads(msg[len(ar.USER_PREFIX) : -len(ar.USER_SUFFIX)])
    assert data["slice_id"] == "S001"
    assert [sp["path"] for sp in data["spans"]] == ["F001.py", "F002.py"]
    assert "F001.py:5" in data["path_summary"] and "F001.py:3" in data["path_summary"]
    # コードの本文と行番号はそのまま（従来どおり redact_text だけ）
    assert data["spans"][0]["code"].splitlines()[-1] == "5:     return os.system(cmd)"


def test_label_containing_real_path_or_slice_id_is_aliased(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    sl = _slice(s, entry_label=f"{s.path}:handler via {s.sid}")
    msg = ar.build_review_input(snap, sl).user_message()
    _assert_no_leak(msg, s)
    assert "F001.py:handler via S001" in msg


def test_recorded_sends_and_packet_contain_no_secret(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    model = _Recorder(_out(_hyp("F001.py", 5)))
    report = _run(model, snap, [_slice(s)])
    assert len(model.sent) == 1
    system, user = model.sent[0]
    _assert_no_leak(system + user, s)
    assert report.outcomes[0].status == "reviewed"
    packet = ar.review_packet(ar.build_review_input(snap, _slice(s)))
    _assert_no_leak(str(packet["user_message"]), s)


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_fake_server_request_body_has_no_secret_path(kind: str, tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    server = FakeModelServer(kind=kind, content=_out(_hyp("F001.py", 5)))
    with serve(server):
        config = ModelConfig(
            provider="openai_compatible" if kind == "openai" else "anthropic",
            base_url=server.base_url,
            model="fake-model",
            api_key_env="AEGIS_TEST_MODEL_KEY",
            input_micros_per_1k=1000,
            output_micros_per_1k=2000,
        )
        model = ar.build_review_model(config, {"AEGIS_TEST_MODEL_KEY": fake_api_key()})
        sl = _slice(s)
        plan = ar.plan_audit(model, snap, [sl], max_slices=1)
        approval = ar.AuditApproval.for_plan(
            model.destination, plan, max_slices=1, budget_micros=10_000_000
        )
        report = ar.AuditRun(model, approval, model.model_name).run(snap, [sl])
    assert len(server.requests) == 1
    _assert_no_leak(server.requests[0].body.decode("utf-8"), s)
    (h,) = report.hypotheses
    assert h.path == s.path and h.line == 5 and h.slice_id == s.sid


# --- 仮名から実パスへ戻す・未知の仮名は捨てる ------------------------------------------------


def test_aliases_map_back_to_real_paths(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    model = _Recorder(_out(_hyp("F001.py", 5), _hyp("F002.py", 2, **{"class": "code-eval"})))
    report = _run(model, snap, [_slice(s)])
    hyps = report.hypotheses
    assert [(h.path, h.line, h.cls) for h in hyps] == [
        (s.path, 5, "command-injection"),
        (s.helper, 2, "code-eval"),
    ]
    assert all(h.slice_id == s.sid for h in hyps)
    # 手元の報告には対応表を残す（送信本文には無い）
    d = report.as_dict()
    slices = d["slices"]
    assert isinstance(slices, list)
    assert slices[0]["path_aliases"] == {"F001.py": s.path, "F002.py": s.helper}
    assert "path_aliases" not in model.sent[0][1]


def test_unknown_or_real_paths_in_hypotheses_are_rejected(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    model = _Recorder(
        _out(
            _hyp("F009.py", 5),  # 未知の仮名
            _hyp(s.path, 5),  # 実パス（送っていない）
            _hyp("F001", 5),  # 拡張子の無い形（送った仮名と違う）
            _hyp("S001", 5),  # 切り出しの仮名はパスではない
            _hyp("../F001.py", 5),
            _hyp("f001.py", 5),
            _hyp("F001.py", 2),  # 既知の仮名でも範囲外の行
        )
    )
    report = _run(model, snap, [_slice(s)])
    o = report.outcomes[0]
    assert o.status == "reviewed" and o.hypotheses == []
    assert o.dropped == {"path_outside_slice": 6, "line_outside_span": 1}


def test_entry_only_path_alias_is_not_a_span_path(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    other = f"cfg/{s.dir_secret}/urls.py"
    (snap / other).parent.mkdir(parents=True)
    (snap / other).write_text("x = 1\n" * 10, encoding="utf-8")
    sl = ar.Slice(
        id=s.sid,
        entry=ar.Endpoint(other, 4, "route"),
        sink=ar.Endpoint(s.path, 5, "os.system"),
        spans=(ar.Span(s.path, 3, 5),),
    ).validate()
    msg = ar.build_review_input(snap, sl).user_message()
    _assert_no_leak(msg, s)
    assert other not in msg and "F002.py:4" in msg  # 入口のパスも仮名
    res = ar.parse_hypotheses(_out(_hyp("F002.py", 4)), sl)
    assert res.hypotheses == [] and dict(res.dropped) == {"path_outside_slice": 1}


def test_aliases_are_deterministic_and_local(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    a = ar.build_review_input(snap, _slice(s))
    b = ar.build_review_input(snap, _slice(s))
    assert a.user_message() == b.user_message() and a.digest() == b.digest()
    assert a.aliases.local_map() == {"F001.py": s.path, "F002.py": s.helper}
    assert a.aliases == ar.SendAliases.for_slice(_slice(s))
    # 対応表は送信データに含まれない
    assert set(a.data()) == {"slice_id", "class_hint", "path_summary", "spans"}


def test_unsafe_extension_is_not_kept_in_alias() -> None:
    secret = fake_aws_like_secret()
    sl = ar.Slice(
        id="t/x",
        entry=None,
        sink=ar.Endpoint(f"app/conf.{secret}", 1),
        spans=(ar.Span(f"app/conf.{secret}", 1, 2), ar.Span("app/Makefile", 1, 2)),
    ).validate()
    al = ar.SendAliases.for_slice(sl)
    assert al.local_map() == {"F001": f"app/conf.{secret}", "F002": "app/Makefile"}


# --- 承認と送信内容の結び付き ---------------------------------------------------------------


def _sent_digest(user: str) -> str:
    return hashlib.sha256((ar.AUDIT_PROMPT_VERSION + "\n" + user).encode("utf-8")).hexdigest()


def test_approval_digest_equals_digest_of_payload_actually_sent(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    slices = [
        _slice(s),
        ar.Slice(
            id="tgt/other",
            entry=None,
            sink=ar.Endpoint(s.helper, 2, "run"),
            spans=(ar.Span(s.helper, 1, 2),),
        ).validate(),
    ]
    model = _Recorder(_out())
    plan = ar.plan_audit(model, snap, slices, max_slices=5)
    approval = ar.AuditApproval.for_plan(model.destination, plan, max_slices=5, budget_micros=1000)
    report = ar.AuditRun(model, approval, "recorder").run(snap, slices)
    sent = [_sent_digest(user) for _, user in model.sent]
    assert len(sent) == 2
    assert sent == list(plan.input_digests) == list(approval.input_digests)
    assert approval.payload_digest() == ar.payload_digest(sent) == plan.payload_digest()
    assert [o.input_digest for o in report.outcomes] == sent
    rep_approval = report.as_dict()["approval"]
    assert isinstance(rep_approval, dict)
    assert rep_approval["payload_digest"] == ar.payload_digest(sent)
    assert rep_approval["input_count"] == 2
    # 人が見る要約（プレビュー）も同じダイジェスト・件数・仮名の数を示し、実パスを含まない
    preview = plan.preview()
    assert preview["payload_digest"] == ar.payload_digest(sent)
    assert preview["slices"] == 2 and preview["path_aliases"] == 3
    _assert_no_leak(json.dumps(preview), s)


def test_content_changed_after_approval_is_not_sent(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    model = _Recorder(_out())
    sl = _slice(s)
    plan = ar.plan_audit(model, snap, [sl], max_slices=1)
    approval = ar.AuditApproval.for_plan(model.destination, plan, max_slices=1, budget_micros=1000)
    (snap / s.path).write_text(CODE.replace("cmd = ", "cmd2 = "), encoding="utf-8")
    report = ar.AuditRun(model, approval, "recorder").run(snap, [sl])
    assert model.sent == []
    assert report.outcomes[0].status == "rejected"
    assert report.outcomes[0].code == "input_not_approved"


def test_run_refuses_approval_without_payload_digests() -> None:
    model = _Recorder(_out())
    with pytest.raises(ar.AuditRefused, match="payload_not_approved"):
        ar.AuditRun(model, ar.AuditApproval(model.destination, 1, 100, 0), "recorder")
    too_many = ar.AuditApproval(
        model.destination, 1, 100, 0, ar.AUDIT_PROMPT_VERSION, ("a" * 64, "b" * 64)
    )
    with pytest.raises(ar.AuditRefused, match="payload_not_approved"):
        ar.AuditRun(model, too_many, "recorder")
    bad = ar.AuditApproval(model.destination, 1, 100, 0, ar.AUDIT_PROMPT_VERSION, ("x",))
    with pytest.raises(ar.AuditRefused, match="payload_not_approved"):
        ar.AuditRun(model, bad, "recorder")


def test_plan_counts_only_buildable_slices_up_to_max(tmp_path: Path) -> None:
    s = _Secrets()
    snap = _snapshot(tmp_path, s)
    missing = ar.Slice(
        id="tgt/missing",
        entry=None,
        sink=ar.Endpoint("nope.py", 1),
        spans=(ar.Span("nope.py", 1, 2),),
    ).validate()
    slices = [missing, _slice(s), _slice(s), _slice(s)]
    model = _Recorder(_out(), cost=7)
    plan = ar.plan_audit(model, snap, slices, max_slices=2)
    assert len(plan.inputs) == 2 and plan.rejected == (("tgt/missing", "file_missing"),)
    assert plan.estimated_cost_micros == 14
    assert ar.estimate_run(model, snap, slices, 2) == 14
