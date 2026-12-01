"""ADR-017: Bandit アダプターの契約テスト（Docker 非依存）。

FakeRunner が記録済みの bandit 1.9.4 JSON（fixtures/semgrep-cases を実イメージで
検査した出力）を返す。写像・/input 除去・code / issue_text 不保存・採用 id 以外の破棄・
固定文字列のシェル起動の除外・分類・秘密混入の多重防御・決定性・未検査ファイルの検出・
対象側の抑制を無効化する固定引数と、固定版が lock と一致することを検証する。
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from subprocess import CompletedProcess
from typing import Any

import pytest

from aegis_adapters import bandit
from aegis_adapters.bandit import IMAGE_PIN, KEPT_TESTS, BanditDockerRunner, BanditScanner
from aegis_adapters.base import ScannerAdapter, ScanRequest
from aegis_core.explanations import ExplanationLibrary
from aegis_core.scanning import Category
from aegis_core.states import Confidence, ScannerRunStatus, Severity

pytestmark = pytest.mark.safety

_SECRET = "ghp_" + "A1b2C3d4E5f6G7h8I9j0KlMnOpQr"


def _recorded(repo_root: Path) -> dict[str, Any]:
    path = repo_root / "fixtures" / "expected" / "bandit-1.9.4-semgrep-cases.json"
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


@dataclass
class FakeRunner:
    stdout: str
    returncode: int = 0  # --exit-zero
    calls: list[dict[str, object]] = field(default_factory=list)

    def run(self, image: str, args: object, *, mounts: object) -> CompletedProcess[str]:
        self.calls.append({"image": image, "args": list(args), "mounts": list(mounts)})  # type: ignore[call-overload]
        return CompletedProcess(args=[], returncode=self.returncode, stdout=self.stdout, stderr="")


@pytest.fixture
def request_(tmp_path: Path) -> ScanRequest:
    return ScanRequest(snapshot_dir=tmp_path, profile="python-static-v1", project_id="proj-1")


def _scan(data: dict[str, Any], request_: ScanRequest, rc: int = 0) -> Any:
    return BanditScanner(FakeRunner(stdout=json.dumps(data), returncode=rc)).scan(request_)


def test_satisfies_protocol_and_identity() -> None:
    scanner = BanditScanner(FakeRunner(stdout="{}"))
    assert isinstance(scanner, ScannerAdapter)
    assert scanner.name == "bandit"
    assert scanner.capabilities() == frozenset({"static"})
    assert scanner.version() == "1.9.4"


def test_recorded_output_maps_to_observations(repo_root: Path, request_: ScanRequest) -> None:
    result = _scan(_recorded(repo_root), request_)
    assert result.status is ScannerRunStatus.SUCCESS and result.is_usable()
    assert result.rule_namespace == "bandit" and result.kind.value == "static"
    got = {(o.rule_id, o.relative_path, o.line) for o in result.observations}
    # 記録済み出力の代表例（行番号は fixtures/semgrep-cases）
    for expected in (
        ("bandit.B602", "app/positive.py", 11),
        ("bandit.B605", "app/positive.py", 13),
        ("bandit.B506", "app/positive.py", 14),
        ("bandit.B301", "app/positive.py", 17),
        ("bandit.B102", "app/positive.py", 19),
        ("bandit.B608", "app/positive_al040.py", 16),
        ("bandit.B201", "app/positive_al040.py", 43),
        ("bandit.B701", "app/positive_al040b.py", 10),
        ("bandit.B105", "proj/settings.py", 3),
    ):
        assert expected in got, expected
    by_key = {(o.rule_id, o.line): o for o in result.observations}
    sub = by_key[("bandit.B602", 11)]
    assert sub.severity is Severity.HIGH and sub.confidence is Confidence.HIGH
    assert sub.category is Category.INPUT
    assert sub.safe_summary == "subprocess called with shell=True"
    assert len(sub.evidence_digest) == 64
    assert by_key[("bandit.B105", 3)].category is Category.SECRETS


def test_literal_shell_commands_are_dropped(repo_root: Path, request_: ScanRequest) -> None:
    # negative.py L19-20 は固定文字列の os.system / os.popen（bandit は重大度 LOW を付ける）
    data = _recorded(repo_root)
    assert any(
        r["test_id"] == "B605" and r["issue_severity"] == "LOW" for r in data["results"]
    )  # 記録には存在する
    result = _scan(data, request_)
    assert not [
        o
        for o in result.observations
        if o.rule_id in ("bandit.B605", "bandit.B602") and o.severity is Severity.LOW
    ]
    assert any("ignored" in n for n in result.notes)


def test_code_and_issue_text_never_stored(repo_root: Path, request_: ScanRequest) -> None:
    data = _recorded(repo_root)
    for r in data["results"]:
        r["code"] = f"1 token = '{_SECRET}'\n"
        r["issue_text"] = f"Possible hardcoded password: '{_SECRET}'"
        r["more_info"] = f"https://example.invalid/{_SECRET}"
    result = _scan(data, request_)
    assert result.observations
    blob = json.dumps([o.__dict__ for o in result.observations], default=str)
    assert _SECRET not in blob
    allowed = set(bandit._SUMMARIES.values())
    assert all(o.safe_summary in allowed for o in result.observations)


def test_unlisted_test_ids_are_dropped(repo_root: Path, request_: ScanRequest) -> None:
    data = _recorded(repo_root)
    extra = copy.deepcopy(data["results"][0])
    extra.update(test_id="B101", issue_text=f"assert {_SECRET}")
    data["results"].append(extra)
    result = _scan(data, request_)
    assert "bandit.B101" not in {o.rule_id for o in result.observations}


def test_paths_are_relative_and_normalized(request_: ScanRequest) -> None:
    entry = {
        "test_id": "B602",
        "filename": "/input/app/./sub/../tasks.py",
        "line_number": 4,
        "issue_severity": "HIGH",
        "issue_confidence": "HIGH",
    }
    result = _scan({"results": [entry], "errors": []}, request_)
    (obs,) = result.observations
    assert obs.relative_path == "app/tasks.py"


@pytest.mark.parametrize("bad", ["/input/../etc/passwd", "/input/../../x"])
def test_path_escape_is_rejected(request_: ScanRequest, bad: str) -> None:
    entry = {"test_id": "B602", "filename": bad, "line_number": 1, "issue_severity": "HIGH"}
    with pytest.raises(ValueError, match="relative"):
        _scan({"results": [entry], "errors": []}, request_)


def test_parse_errors_make_result_partial(repo_root: Path, request_: ScanRequest) -> None:
    data = _recorded(repo_root)
    data["errors"] = [{"filename": "/input/app/py2.py", "reason": "syntax error while parsing AST"}]
    result = _scan(data, request_)
    assert result.status is ScannerRunStatus.PARTIAL and result.is_usable()
    assert any("could not be scanned" in n for n in result.notes)


@pytest.mark.parametrize(
    ("stdout", "rc", "code"),
    [
        ("", 125, "nonzero_exit"),  # イメージ欠落（--pull never）
        ("not-json", 0, "unparseable_output"),
        ("{}", 0, "unparseable_output"),
        ('{"results": {}}', 0, "unparseable_output"),
        ('{"results": [], "errors": []}', 2, "nonzero_exit"),
    ],
)
def test_failures_are_errors_not_success(
    request_: ScanRequest, stdout: str, rc: int, code: str
) -> None:
    result = BanditScanner(FakeRunner(stdout=stdout, returncode=rc)).scan(request_)
    assert result.status is ScannerRunStatus.ERROR and not result.is_usable()
    assert result.error_code == code
    assert result.observations == ()


def test_all_snapshot_files_reported_is_success(repo_root: Path, tmp_path: Path) -> None:
    # 記録済み出力が metrics に含む .py だけを持つスナップショットを作る（フィクスチャが
    # 後から増えても、記録時点のファイル集合と突き合わせられるようにする）
    import shutil

    data = _recorded(repo_root)
    reported = {k.removeprefix("/input/") for k in data["metrics"] if k.endswith(".py")}
    snap = tmp_path / "snap"
    shutil.copytree(repo_root / "fixtures" / "semgrep-cases", snap)
    for p in snap.rglob("*.py"):
        if p.relative_to(snap).as_posix() not in reported:
            p.unlink()
    req = ScanRequest(snap, "python-static-v1", "p")
    result = _scan(data, req)
    assert result.status is ScannerRunStatus.SUCCESS
    assert not any("not reported" in n for n in result.notes)


def test_unreported_snapshot_files_make_result_partial(
    repo_root: Path, request_: ScanRequest
) -> None:
    # Bandit は読めないディレクトリを黙って飛ばす。
    # スナップショットの .py が metrics に無ければ partial
    (request_.snapshot_dir / "hidden").mkdir()
    (request_.snapshot_dir / "hidden" / "skipped.py").write_text("x = 1\n", encoding="utf-8")
    (request_.snapshot_dir / "gui.pyw").write_text("x = 1\n", encoding="utf-8")
    (request_.snapshot_dir / "README.md").write_text("not python\n", encoding="utf-8")
    result = _scan(_recorded(repo_root), request_)
    assert result.status is ScannerRunStatus.PARTIAL and result.is_usable()
    assert "2 Python files were not reported as scanned" in result.notes


def test_errored_files_count_as_reported(request_: ScanRequest) -> None:
    (request_.snapshot_dir / "py2.py").write_text("print 'x'\n", encoding="utf-8")
    data = {
        "results": [],
        "metrics": {"_totals": {}},
        "errors": [{"filename": "/input/py2.py", "reason": "syntax error while parsing AST"}],
    }
    result = _scan(data, request_)
    assert result.status is ScannerRunStatus.PARTIAL
    assert result.notes == ("1 files could not be scanned",)


def test_symlinked_python_files_are_not_expected(request_: ScanRequest, tmp_path: Path) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    (request_.snapshot_dir / "link.py").symlink_to(outside)
    result = _scan({"results": [], "errors": [], "metrics": {"_totals": {}}}, request_)
    # request_.snapshot_dir == tmp_path なので outside.py 自体は対象。リンクは数えない
    assert result.notes == ("1 Python files were not reported as scanned",)


def test_runner_failure_is_error(request_: ScanRequest) -> None:
    class Boom:
        def run(self, image: str, args: object, *, mounts: object) -> CompletedProcess[str]:
            raise OSError("docker not available")

    result = BanditScanner(Boom()).scan(request_)
    assert result.status is ScannerRunStatus.ERROR and result.error_code == "runner_failed"


def test_fixed_args_disable_target_side_suppression(request_: ScanRequest) -> None:
    runner = FakeRunner(stdout='{"results": [], "errors": []}')
    BanditScanner(runner).scan(request_)
    (call,) = runner.calls
    assert call["image"] == IMAGE_PIN.image_ref
    args = call["args"]
    assert isinstance(args, list)
    assert "--ignore-nosec" in args
    # 明示 ini（空）で対象内 .bandit の自動探索を止める。-c（設定ファイル）は渡さない
    assert args[args.index("--ini") + 1] == "/dev/null"
    assert "-c" not in args and "--configfile" not in args
    assert "-b" not in args and "--baseline" not in args
    assert args[args.index("-t") + 1] == ",".join(KEPT_TESTS)
    assert "-s" not in args and "--skip" not in args
    # 既定の除外（.tox / *.egg 等）を、存在しないパスで置き換えて無効化する
    assert args[args.index("-x") + 1] == "/aegis-no-exclude"
    # 対象スナップショットは読み取り専用マウント元としてだけ渡し、引数文字列に展開しない
    assert call["mounts"] == [(request_.snapshot_dir, "/input")]
    assert str(request_.snapshot_dir) not in " ".join(str(a) for a in args)


def test_default_runner_is_hardened() -> None:
    assert isinstance(BanditScanner()._runner, BanditDockerRunner)
    h = bandit._HARDENING
    pairs = {h[i]: h[i + 1] for i in range(len(h) - 1) if h[i].startswith("--")}
    assert pairs["--network"] == "none"
    assert pairs["--pull"] == "never"
    assert pairs["--cap-drop"] == "ALL"
    assert pairs["--security-opt"] == "no-new-privileges"
    assert pairs["--user"] == "65534:65534"
    assert "--read-only" in h
    for limit in ("--pids-limit", "--memory", "--cpus"):
        assert limit in pairs


def test_deterministic(repo_root: Path, request_: ScanRequest) -> None:
    a = _scan(_recorded(repo_root), request_)
    b = _scan(_recorded(repo_root), request_)
    assert a.observations == b.observations
    keys = [(o.relative_path, o.line or -1, o.rule_id) for o in a.observations]
    assert keys == sorted(keys)


def test_noisy_ids_are_not_kept() -> None:
    for noisy in ("B101", "B104", "B108", "B110", "B113", "B311", "B404", "B603", "B607"):
        assert noisy not in KEPT_TESTS


def test_every_kept_id_has_category_summary_and_template(repo_root: Path) -> None:
    lib = ExplanationLibrary.load(repo_root / "config" / "explanations")
    for tid in KEPT_TESTS:
        rid = "bandit." + tid
        assert rid in bandit._CATEGORIES and rid in bandit._SUMMARIES
        assert rid in lib.rule_ids(), rid
        tpl_cat = lib.render(rid, Category.OTHER).category
        assert tpl_cat is bandit._CATEGORIES[rid], rid


def test_pin_matches_lockfile(repo_root: Path) -> None:
    lock = json.loads((repo_root / "config" / "scanners.lock.json").read_text())
    entry = next(s for s in lock["scanners"] if s["name"] == "bandit")
    assert IMAGE_PIN.version == entry["version"]
    assert IMAGE_PIN.image_digest == entry["image_digest"]
    assert IMAGE_PIN.image_ref == entry["image"].rpartition(":")[0] + "@" + entry["image_digest"]
    for flag in IMAGE_PIN.required_flags:
        assert flag in entry["required_flags"]


def test_build_inputs_are_pinned(repo_root: Path) -> None:
    """管理工程のビルド入力: 基底はダイジェスト固定、要件は全行が版とハッシュで固定。"""

    d = repo_root / "infra" / "scanners" / "bandit"
    dockerfile = (d / "Dockerfile").read_text(encoding="utf-8")
    assert (
        "FROM python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
        in dockerfile
    )
    assert "--require-hashes" in dockerfile and "--no-index" in dockerfile
    assert "USER 65534:65534" in dockerfile
    reqs = (d / "requirements.txt").read_text(encoding="utf-8")
    pins = [ln for ln in reqs.splitlines() if ln and not ln.startswith((" ", "#"))]
    assert "bandit==1.9.4 \\" in pins
    for ln in pins:
        assert "==" in ln and ln.endswith("\\"), ln
    assert "--network none" in (d / "build.sh").read_text(encoding="utf-8")
