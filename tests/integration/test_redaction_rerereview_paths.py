"""AL-118 の再々レビュー（2026-12-03、ADR-034 条件 4）: 承認する差分・ログの経路の回帰試験。

- N1 / G4-F3: Java のセッター・k8s の env・Terraform の variable・Hibernate の XML・JS の既定値で
  ハードコードした値を消す差分が承認され、artifacts/patches/*.diff に原文が残った。
- N2: 認証なしの 1 件の要求（約 16 KB の要求行）で、アクセスログのマスクがイベントループを
  約 1.3 秒止めた。8 KB を超える文字列の引数は、整形の前に切り詰めて伏せる（印を付ける。
  マスクは省かない）。
- N3: 行頭に依存する規則が、ログの整形の接頭辞（``WARNING:root:``・uvicorn の ``WARNING:  ``・
  traceback の ``ValueError: ``）が付くと当たらなかった。
- N4: ``logging.Handler.handleError``・``warnings.warn`` はマスクを通らずに stderr へ書いた。
合成値だけを使う。外部ネットワークは使わない（モデルは 127.0.0.1 の偽サーバー）。
"""

from __future__ import annotations

import io
import logging
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from uvicorn.config import LOGGING_CONFIG
from uvicorn.logging import AccessFormatter, DefaultFormatter

from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Repair
from aegis_api.logging_redaction import install_log_redaction
from aegis_api.repairs import RepairError, store_patch_artifact
from tests.api_support import T0, Harness, make_harness
from tests.integration.test_ai_send_redaction_api import _db_bytes
from tests.integration.test_model_providers_api import _draft, _send
from tests.integration.test_model_providers_api import _setup as _model_setup
from tests.integration.test_repairs_send import SHA
from tests.model_server_support import FakeModelServer, fake_api_key, proposal_json
from tests.unit.test_redaction_rerereview import DIFFGATE

pytestmark = pytest.mark.safety

PW = "Zq7" + "#tR" + "9wX"
KEY_ENV = "AEGIS_TEST_MODEL_KEY"


@pytest.fixture(autouse=True)
def _fake_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(KEY_ENV, fake_api_key())


@pytest.fixture
def model_ctx(tmp_path: Path) -> Iterator[tuple[Harness, str, str]]:
    with _model_setup(tmp_path, FakeModelServer(kind="openai", content=proposal_json())) as c:
        yield c


def _awaiting(h: Harness, csrf: str, fid: str) -> str:
    draft = _draft(h, csrf, fid, "run(x)")
    r = _send(h, csrf, draft, "run(x)")
    assert r.status_code == 202, r.text
    return str(draft["repair_id"])


# -- N1 / G4-F3: 差分の承認 ----------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(DIFFGATE))
def test_n1_secret_diff_is_refused_and_not_written(
    model_ctx: tuple[Harness, str, str], name: str
) -> None:
    h, csrf, fid = model_ctx
    rid = _awaiting(h, csrf, fid)
    r = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": DIFFGATE[name], "base_sha": SHA},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "diff_contains_secret", r.text
    assert PW not in r.text
    patches = h.settings.artifacts_dir / "patches"
    assert not patches.exists() or not list(patches.iterdir())
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            repair = db.get(Repair, uuid.UUID(rid))
            assert repair is not None and repair.status == "awaiting_approval"
            assert repair.patch_artifact_id is None
    finally:
        engine.dispose()
    assert PW.encode() not in _db_bytes(h)


@pytest.mark.parametrize("name", sorted(DIFFGATE))
def test_n1_store_patch_artifact_refuses_the_same_diffs(tmp_path: Path, name: str) -> None:
    """多重防御（``store_patch_artifact``）も同じ保守的な判定を使う。"""

    for h in make_harness(tmp_path):
        engine = make_engine(h.settings.db_path)
        try:
            with make_session_factory(engine)() as db, pytest.raises(RepairError) as ei:
                store_patch_artifact(db, h.settings.artifacts_dir, DIFFGATE[name], T0)
            assert ei.value.code == "diff_contains_secret"
        finally:
            engine.dispose()
        assert not (h.settings.artifacts_dir / "patches").exists()


# -- ログ ----------------------------------------------------------------------------------


def _logger(
    name: str, formatter: logging.Formatter, buf: io.StringIO
) -> tuple[logging.Logger, tuple]:  # type: ignore[type-arg]
    install_log_redaction()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(formatter)
    lg = logging.getLogger(name)
    saved = (lg.handlers[:], lg.level, lg.propagate)
    lg.handlers[:] = [handler]
    lg.setLevel(logging.DEBUG)
    lg.propagate = False
    return lg, saved


def _restore(lg: logging.Logger, saved: tuple) -> None:  # type: ignore[type-arg]
    lg.handlers[:], lg.level, lg.propagate = saved


def _access_line(path: str) -> tuple[str, float]:
    buf = io.StringIO()
    fmt = str(LOGGING_CONFIG["formatters"]["access"]["fmt"])
    lg, saved = _logger("uvicorn.access.al118.rrr", AccessFormatter(fmt, use_colors=False), buf)
    try:
        start = time.process_time()
        lg.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5555", "GET", path, "1.1", 400)
        elapsed = time.process_time() - start
    finally:
        _restore(lg, saved)
    return buf.getvalue(), elapsed


@pytest.mark.parametrize(
    "path",
    [
        "/<x/" + "a" * 16_000 + "=>",
        "/<x/" + "a." * 8_000 + "=>",
        "/" + "-u=." * 4_000,
        "/<x/" + "a" * 200_000 + "=>",
    ],
    ids=["attr_16k", "attr_dots_16k", "user_flag_16k", "attr_200k"],
)
def test_n2_unauthenticated_access_log_line_is_cheap(path: str) -> None:
    """再々レビューの uvicorn の再現（約 16 KB の要求行でイベントループが 1.3 秒止まった）。"""

    _out, elapsed = _access_line(path)
    assert elapsed < 0.1, elapsed


def test_n2_long_log_line_is_capped_and_still_masked() -> None:
    gh = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    path = "/x?token=" + PW + "&gh=" + gh + "&pad=" + "y" * 100_000
    out, elapsed = _access_line(path)
    # 切れ目が語の途中なので、要求のパス（1 語）は丸ごと落ちる。
    # 手前に残る部分のマスクは次の試験で確かめる
    assert PW not in out and gh not in out
    assert "…[truncated]" in out
    assert len(out) <= 8192 + 64, len(out)
    assert elapsed < 0.1


def test_n2_cap_never_skips_masking_in_the_kept_part() -> None:
    """8 KB の上限の手前にある秘密は伏せる（切り詰めでマスクを省かない）。"""

    buf = io.StringIO()
    lg, saved = _logger("aegis.test.al118.rrr.cap", logging.Formatter("%(message)s"), buf)
    try:
        lg.warning("%s password=%s %s", "a " * 3000, PW, "b " * 10_000)
    finally:
        _restore(lg, saved)
    out = buf.getvalue()
    assert PW not in out and "[REDACTED:" in out and "…[truncated]" in out


def test_n2_status_code_after_a_long_path_is_kept() -> None:
    """引数を切り詰めても、要求行の後ろ（状態コード）は残る（行の全体を切らない）。"""

    out, elapsed = _access_line("/" + "x." * 8000 + "?token=" + PW)
    assert PW not in out and "…[truncated]" in out and '" 400' in out
    assert len(out) <= 8192 + 128 and elapsed < 0.1


def test_n2_capped_argument_is_masked_as_a_cut_text() -> None:
    """切れ目で閉じタグが切り落とされた要素の本文も伏せる（切り詰めた引数を切れ目として伏せる）。

    切り詰めた引数を印つきでそのまま整形すると、印の後ろに文字が続くため切れ目として扱われず、値が残る。
    """

    tag = "<password>" + PW
    arg = ("a " * 5000)[: 8192 - len(tag) - 1] + " " + tag + "</password>" + " b" * 3000
    assert arg[8192] == "<"  # 切れ目は値の直後（閉じタグは切り落とされる）
    buf = io.StringIO()
    lg, saved = _logger("aegis.test.al118.rrr.capcut", logging.Formatter("%(message)s end"), buf)
    try:
        lg.warning("%s", arg)
    finally:
        _restore(lg, saved)
    out = buf.getvalue()
    assert PW not in out and "…[truncated]" in out and out.rstrip().endswith("end")


_N3_MESSAGES = {
    "empty_value_block": "password:\n  " + PW,
    "json_open_brace_block": "credentials: {\n  " + PW + "\n}",
    "list_open_bracket": "api_key: [\n  " + PW + "\n]",
    "netrc_single": "password " + PW,
    "dockerfile_env": "ENV DB_PASSWORD " + PW,
    "machine_line": "machine h login u password " + PW,
}


@pytest.mark.parametrize("name", sorted(_N3_MESSAGES))
@pytest.mark.parametrize(
    "fmt",
    [
        logging.Formatter("%(levelname)s:%(name)s:%(message)s"),
        DefaultFormatter("%(levelprefix)s %(message)s", use_colors=False),
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"),
    ],
    ids=["basic", "uvicorn", "asctime"],
)
def test_n3_line_start_rules_survive_formatter_prefix(name: str, fmt: logging.Formatter) -> None:
    buf = io.StringIO()
    lg, saved = _logger("aegis.test.al118.rrr.prefix", fmt, buf)
    try:
        lg.warning("%s", _N3_MESSAGES[name])
        try:
            raise ValueError(_N3_MESSAGES[name])
        except ValueError:
            lg.exception("failed")
    finally:
        _restore(lg, saved)
    out = buf.getvalue()
    assert "ValueError" in out
    assert PW not in out, out


_N4_SCRIPT = r"""
import io, logging, sys, warnings
sys.path[:0] = {paths!r}
PW = "Zq7" + "#tR" + "9wX"
TOK = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
from aegis_api.logging_redaction import install_log_redaction
install_log_redaction()
class Broken:
    def write(self, s): raise OSError("broken pipe")
    def flush(self): pass
lg = logging.getLogger("n4"); lg.propagate = False
lg.addHandler(logging.StreamHandler(Broken()))
lg.warning("request %s", "/x?token=" + TOK + "&password=" + PW)
lg.warning("bad args %s %s", "password=" + PW)
warnings.warn("connect failed token=" + TOK + " password=" + PW)
warnings.warn_explicit("api_key=" + PW, UserWarning, "cfg.py", 1)
print("done", file=sys.stderr)
"""


def test_n4_handle_error_and_warnings_are_masked() -> None:
    script = _N4_SCRIPT.format(paths=[p for p in sys.path if p])
    p = subprocess.run(  # noqa: S603  固定のスクリプトを今の Python で実行
        [sys.executable, "-W", "always", "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert p.returncode == 0, p.stderr
    err = p.stderr
    assert "done" in err and "Logging error" in err and "UserWarning" in err
    assert PW not in err and "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z" not in err, err
    assert "[REDACTED:" in err
