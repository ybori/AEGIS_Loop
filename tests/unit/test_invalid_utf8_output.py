"""AL-077: 対象が不正な UTF-8 を出力しても、検証はエラーで止まらず unknown になる（Docker 非依存）。

docker の代役（呼び出しを記録するシェルスクリプト）が、合言葉付きの正しい結果行の前後・同じ行・
標準エラーに不正な UTF-8（``\\xff\\xfe`` など）を書く。確かめること:
- 固定テスト（``run``）・再現テスト（``run_repro``）は UNKNOWN。例外を出さない。件数を記録しない
  （以前は ``UnicodeDecodeError`` がそのまま上がり、verify-run がエラーで止まった）。
- ホスト判定の再現テスト（``run_host_repro``）は従来どおり UNKNOWN（``container_error``）。
- どの経路でも、AL-066 の停止処理（同じ名前で kill → rm -f → 残っていないことの確認）が走る。
- 代役が不正なバイトを書かなければ同じ結果行で合格・不合格になる（UNKNOWN の原因が不正なバイトで
  あることの対照）。正しい UTF-8 の日本語の出力は従来どおり読める。
- 対象 netns の検査器は ``errors="replace"`` で読む。置換文字（U+FFFD）は ASCII のバイトを
  飲み込まず作りもしないため、合言葉付きの結果行を偽装できない（行頭に付けば結果として読まない）。
実コンテナでの確認は tests/security/test_invalid_utf8_docker.py。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_adapters import containers
from aegis_adapters.active_tester import ProbeSpec
from aegis_api import active_netns
from aegis_api.test_runner import ContainerUnittestRunner
from aegis_core.verification import TestOutcome as Outcome
from tests.host_repro_support import VULNERABLE, write_project
from tests.invalid_utf8_support import CONTROL_MODES, INVALID_MODES, FakeDocker

pytestmark = pytest.mark.safety


def _snapshot(root: Path, suite: str) -> Path:
    (root / suite).mkdir(parents=True)
    (root / suite / "__init__.py").write_text("")
    (root / suite / "test_m.py").write_text("import unittest\n")
    return root


def _run(runner: ContainerUnittestRunner, snap: Path, repro: bool) -> Outcome:
    return runner.run_repro(snap) if repro else runner.run(snap)


# --- 固定テスト・再現テスト（ContainerUnittestRunner._invoke） -----------------------------


@pytest.mark.parametrize("repro", [False, True], ids=["tests", "security_tests"])
@pytest.mark.parametrize("mode", sorted(INVALID_MODES))
def test_invalid_utf8_output_is_unknown_and_container_cleaned(
    tmp_path: Path, mode: str, repro: bool
) -> None:
    fake = FakeDocker(tmp_path, INVALID_MODES[mode])
    snap = _snapshot(tmp_path / "s", "security_tests" if repro else "tests")
    runner = ContainerUnittestRunner(binary=fake.binary, timeout=30)
    outcome = _run(runner, snap, repro)  # 例外を出さない
    assert outcome is Outcome.UNKNOWN  # 合言葉付きの結果行があっても合格にしない
    assert runner.stats == {} and runner.repro_stats == {}  # 件数も記録しない
    name = fake.started_name()
    assert name.startswith("aegis-test-")
    fake.assert_cleaned(name)  # AL-066 の停止処理は従来どおり走る（残さない）


@pytest.mark.parametrize("repro", [False, True], ids=["tests", "security_tests"])
@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("valid", Outcome.PASSED),
        ("valid_failed", Outcome.FAILED),
        ("valid_utf8_text", Outcome.PASSED),
    ],
)
def test_same_result_line_without_invalid_bytes_is_read(
    tmp_path: Path, mode: str, expected: Outcome, repro: bool
) -> None:
    """対照: 不正なバイトが無ければ、同じ代役・同じ結果行で従来どおり判定する。

    停止処理は呼ばない。
    """

    fake = FakeDocker(tmp_path, CONTROL_MODES[mode])
    snap = _snapshot(tmp_path / "s", "security_tests" if repro else "tests")
    assert _run(ContainerUnittestRunner(binary=fake.binary, timeout=30), snap, repro) is expected
    assert len(fake.calls()) == 1


def test_run_container_contract_on_invalid_utf8(tmp_path: Path) -> None:
    """共通の起動処理は従来どおり UnicodeDecodeError を送出するが、その前に停止処理を済ませる。

    呼び出し側（スキャナー・検査器・境界プローブ）の扱いはそれぞれ従来のまま
    （docs/evidence/AL-077-invalid-utf8.md の経路一覧）。
    """

    fake = FakeDocker(tmp_path, "printf '\\377\\376\\n'")
    name = containers.container_name("test")
    with pytest.raises(UnicodeDecodeError):
        containers.run_container(
            [fake.binary, "run", "--rm", "--name", name, "img"], name, input="n\n", timeout=30
        )
    fake.assert_cleaned(name)


# --- ホスト判定の再現テスト（run_host_repro） ---------------------------------------------

# 実行器の出力の代役: 5 件すべて「例外（一覧に無い型）」の記録 → 期待と全件不一致（FAILED）。
_HOST_RECORDS = (
    'nonce=$(printf \'%s\' "$nonce" | sed -n \'s/.*"nonce": "\\([0-9a-f]*\\)".*/\\1/p\')\n'
    "  for i in 0 1 2 3 4; do "
    'printf \'{"e":[],"i":%d,"n":"%s","o":"raised"}\\n\' "$i" "$nonce"; done'
)


@pytest.mark.parametrize(
    "bad",
    [
        "printf '\\377\\376\\n'\n  ",  # 記録の前
        "printf '\\377'\n  ",  # 1 件目の記録と同じ行の頭
        "printf '\\377\\376\\n' >&2\n  ",  # 標準エラー（対象の print が向く先）だけ
    ],
    ids=["before", "same_line", "stderr_only"],
)
def test_host_repro_invalid_utf8_is_unknown_and_container_cleaned(tmp_path: Path, bad: str) -> None:
    project = write_project(tmp_path / "p", VULNERABLE)
    fake = FakeDocker(tmp_path, bad + _HOST_RECORDS)
    res = ContainerUnittestRunner(binary=fake.binary, timeout=30).run_host_repro(project)
    assert (res.outcome, res.error, res.cases) == (Outcome.UNKNOWN, "container_error", 5)
    name = fake.started_name()
    assert name.startswith("aegis-host-repro-")
    fake.assert_cleaned(name)


def test_host_repro_same_records_without_invalid_bytes_are_judged(tmp_path: Path) -> None:
    project = write_project(tmp_path / "p", VULNERABLE)
    fake = FakeDocker(tmp_path, _HOST_RECORDS)
    res = ContainerUnittestRunner(binary=fake.binary, timeout=30).run_host_repro(project)
    assert (res.outcome, res.error, res.cases, res.matched) == (Outcome.FAILED, None, 5, 0)
    assert len(fake.calls()) == 1


# --- 対象 netns の検査器（errors="replace" で読む経路） --------------------------------------


def test_replacement_never_consumes_or_creates_ascii() -> None:
    """不正なバイト（単独・途中で切れた多バイト文字）の置換は、直後の ASCII を 1 文字も変えない。

    合言葉・目印は ASCII だけなので、置換によって合言葉付きの行が生まれることも、
    行頭の目印の前に何かが残らずに済むこともない。
    """

    prefixes = [bytes([b]) for b in range(0x80, 0x100)]
    prefixes += [b"\xe3\x81", b"\xf0\x9f\x98", b"\xed\xa0", b"\xf4\x90"]
    for prefix in prefixes:
        for c in range(0x80):
            text = (prefix + bytes([c])).decode("utf-8", "replace")
            assert text.endswith(chr(c)), (prefix, c)
            assert set(text[:-1]) == {"\ufffd"}, (prefix, c)


_TESTER_MARKER = (
    'n=$nonce\n  m=$(dd bs=1 count="$n" 2>/dev/null'
    " | grep -o 'AEGIS_ACTIVE_RESULT_[0-9a-f]\\{16\\}' | head -n1)\n  "
)
_TESTER_RESULT = '{"findings": [], "sends": []}'


@pytest.mark.parametrize(
    ("emit", "error"),
    [
        # 目印と同じ行の頭に不正なバイト → U+FFFD が残り、結果行として読まない
        (f"printf '\\377%s {_TESTER_RESULT}\\n' \"$m\"", "no result from tester"),
        (f"printf '\\343\\201%s {_TESTER_RESULT}\\n' \"$m\"", "no result from tester"),
        # 結果の JSON の中に不正なバイト → 読めない結果
        (f"printf '%s {_TESTER_RESULT}\\377\\n' \"$m\"", "unreadable tester result"),
    ],
    ids=["before_marker", "truncated_before_marker", "inside_json"],
)
def test_netns_tester_replacement_cannot_forge_result(
    tmp_path: Path, emit: str, error: str
) -> None:
    fake = FakeDocker(tmp_path, _TESTER_MARKER + emit)
    spec = ProbeSpec(path="/", param="q", cls="reflected-xss")
    with pytest.raises(active_netns.NetnsTesterError, match=error):
        active_netns.run_active_probes_in_netns(
            "aegis-app-target-x", 8080, [spec], binary=fake.binary, timeout=30
        )


def test_netns_tester_invalid_bytes_on_other_lines_do_not_change_result(tmp_path: Path) -> None:
    """対照: 別の行の不正なバイトは無視され、目印の行だけが結果として読まれる。"""

    emit = f"printf '\\377\\376\\n%s {_TESTER_RESULT}\\n\\377\\n' \"$m\""
    fake = FakeDocker(tmp_path, _TESTER_MARKER + emit)
    spec = ProbeSpec(path="/", param="q", cls="reflected-xss")
    res = active_netns.run_active_probes_in_netns(
        "aegis-app-target-x", 8080, [spec], binary=fake.binary, timeout=30
    )
    assert res.findings == () and res.sends == ()
