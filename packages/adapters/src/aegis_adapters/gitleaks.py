"""秘密情報アダプター（AL-014 / FR06, T06）。

Gitleaks（固定版 8.30.1、`zricethezav/gitleaks@sha256:c00b6bd0…`）を隔離コンテナ越しに実行し、
検出結果を共通契約 ScannerResult に正規化する。

最重要方針（多重防御。ADR-007 §4 / FR06 / T06）:
- Gitleaks JSON の ``Secret`` / ``Match`` フィールドは出力設定にかかわらず一切読まない・破棄する。
  これらには秘密値（または `--redact=N` 指定時はその先頭）が入りうるため。
- フラグは固定テンプレート。``--redact``（100%）必須。``--redact=N``（部分）は禁止。
  対象リポジトリや AI の出力を docker 引数に使わない。
- 生成した Observation は validate_result に通し、safe_summary を再マスクして
  秘密値の混入が無いことを契約レベルで再検証する（assert_observation_safe）。

検査範囲（AL-092）: 既定の許可リスト（パス）を含まない固定設定で検査し、それでも Gitleaks が黙って
検査しないファイル（gitleaks_skips）を ``coverage_gaps`` に数えて partial にする。

AL-121（G6-F1・G6-F2・G7-F7）:
- 検査した証拠を求める。標準出力は JSON の配列に限る（空・空白・``null`` は parse_error）。
  標準エラーの Gitleaks の記録「scanned ~N bytes」がちょうど 1 行無ければ error（no_scan_stats）。
  N が、読み切るはずのファイルの大きさの合計（gitleaks_skips.expected_scanned_bytes）より小さければ
  error（incomplete_read。読めなかったファイルがある。実測: 検査コンテナがマウントを読めないとき
  Gitleaks は rc 0・``[]``・``scanned ~0 bytes`` を返す）。
- 制御ファイルの名前のためスナップショットに書き出さなかったファイル
  （``ScanRequest.withheld_control_files``）は中身を検査していないので、
  ``withheld_control_file`` の欠けに数えて partial にする。
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from aegis_core.scanning import (
    Category,
    Observation,
    ScannerKind,
    ScannerResult,
    normalize_path,
)
from aegis_core.states import Confidence, ScannerRunStatus, Severity

from . import coverage, gitleaks_skips
from .base import ScanRequest, validate_result
from .containers import container_name, run_container

# 固定版（config/scanners.lock.json を正とする）。タグ v8.30.1 ではなく lock の image_digest
# （マルチアーキ index。2026-12-01 に docker.io のタグが同じダイジェストを指すことを確認）で実行する
# （AL-052 / TH19）。lock との一致は tests/unit/test_image_pinning.py で検証する。
GITLEAKS_IMAGE = (
    "zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
)
GITLEAKS_VERSION = "8.30.1"
RULE_NAMESPACE = "gitleaks"
MOUNT_PREFIX = "/input/"

# 検査コンテナの隔離条件（apps/api boundary_check の DockerRunner と同じ強化パターン）。
_HARDENING: tuple[str, ...] = (
    "--pull",
    "never",  # AL-074 / ADR-027 Q5: イメージを取得しない（無ければ起動せずに失敗する）
    "--network",
    "none",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108 - container tmpfs spec, not host path
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--user",
    "65534:65534",
    "--pids-limit",
    "64",
    "--memory",
    "512m",
    "--cpus",
    "1",
)

# gitleaks 固定引数テンプレート。--redact（100%）のみ。--redact=N は決して組み立てない。
# -r /dev/stdout で JSON を標準出力へ。--exit-code 0 で検出時も rc=0。
_GITLEAKS_ARGS: tuple[str, ...] = (
    "dir",
    "/input",
    "--redact",
    "--no-banner",
    "-f",
    "json",
    "-r",
    "/dev/stdout",
    "--exit-code",
    "0",
    # 対象側の抑制を無効化する（赤チーム検証で判明）: インラインの gitleaks:allow と
    # .gitleaksignore を読まない。設定は下の GITLEAKS_CONFIG_TOML（既定ルール）で固定する。
    # 注（AL-092 で実測）: 対象の最上位の .gitleaksignore はこの指定に依らず読まれる。
    # スナップショットの書き出しで除外し、置かれていれば欠け（control_file）として合格に
    # しない（gitleaks_skips）。
    "--ignore-gitleaks-allow",
    "--gitleaks-ignore-path",
    "/aegis-no-ignore",
)

# 対象リポジトリの .gitleaks.toml より優先される固定設定（環境変数 GITLEAKS_CONFIG_TOML で渡す）。
# AL-092: 以前の ``[extend] useDefault = true`` は既定の許可リスト（node_modules/・ロック
# ファイル・go.sum・縮小された JS ライブラリ・画像・PDF 等のパス）も引き継ぎ、そこの秘密値を
# 黙って検査しなかった（Gitleaks は extend 先の allowlist を必ず追加し、外す設定が無い）。
# 固定版の既定設定から global allowlist の paths だけを除いた設定ファイルを同梱し、その全文を
# 渡す（222 ルールとルールごとの許可リスト、内容の許可リスト regexes・stopwords は上流のまま。
# 出所と sha256 はファイルの先頭）。
GITLEAKS_CONFIG_FILE = Path(__file__).resolve().parent / "rules" / "gitleaks-aegis-v1.toml"
GITLEAKS_FIXED_CONFIG = GITLEAKS_CONFIG_FILE.read_text(encoding="utf-8")


def _assert_full_redact(args: tuple[str, ...]) -> None:
    """``--redact=N``（部分マスク）形式が引数に無いことを保証する（ADR-007 §4）。"""

    for a in args:
        if a == "--redact":
            continue
        if a.startswith("--redact="):
            raise ValueError("partial --redact=N is forbidden; use full --redact only")


@runtime_checkable
class CommandRunner(Protocol):
    """docker 実行の薄いラッパ。テストで FakeRunner に差し替えられる。"""

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]: ...


@dataclass(frozen=True)
class GitleaksDockerRunner:
    """固定テンプレートで ``docker run`` する。対象やAI出力を引数に使わない。"""

    binary: str = "docker"
    timeout: int = 300
    image: str = GITLEAKS_IMAGE

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        # AL-066: 時間切れ・例外ならコンテナを名前で止めて消す（推測できない一意の名前）。
        name = container_name("gitleaks")
        cmd = [self.binary, "run", "--rm", "--name", name, *_HARDENING]
        cmd += ["-e", f"GITLEAKS_CONFIG_TOML={GITLEAKS_FIXED_CONFIG}"]
        if input_mount is not None:
            cmd += ["-v", f"{input_mount}:/input:ro"]
        cmd += [self.image, *args]
        # 固定テンプレート、対象やAI出力を引数に使わない
        return run_container(cmd, name, timeout=self.timeout)


def _confidence(entropy: object) -> Confidence:
    """Gitleaks の Entropy から確信度を決める。値が無ければ MEDIUM。"""

    if not isinstance(entropy, (int, float)):
        return Confidence.MEDIUM
    if entropy >= 4.5:
        return Confidence.HIGH
    if entropy >= 3.0:
        return Confidence.MEDIUM
    return Confidence.LOW


def _relative_path(file_field: str) -> str:
    """Gitleaks の File（例 ``/input/app/settings.py``）を相対パスへ正規化する。"""

    path = file_field
    if path.startswith(MOUNT_PREFIX):
        path = path[len(MOUNT_PREFIX) :]
    return normalize_path(path)


def _evidence_digest(rule_id: str, rel_path: str, line: int | None) -> str:
    """秘密値を含まない安定記述子のダイジェスト。原文（Secret/Match）は使わない。"""

    material = "\x1f".join([RULE_NAMESPACE, rule_id, rel_path, "" if line is None else str(line)])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _to_observation(leak: dict[str, object]) -> Observation:
    """1 件の leak を Observation へ写像する。Secret/Match は明示的に無視する。"""

    rule_id = str(leak.get("RuleID", "")) or "unknown"
    rel_path = _relative_path(str(leak.get("File", "")))
    start_line = leak.get("StartLine")
    line = int(start_line) if isinstance(start_line, int) else None
    # safe_summary は固定の 1 行。Secret/Match/値は決して含めない。ルール名も入れない
    # （実世界検証で判明: `huggingface-access-token` 等の長いルール名が高エントロピー文字列として
    # 再マスクに引っかかり、検査結果全体が UnsafeObservation で失われた）。ルールは rule_id に残る。
    safe_summary = "possible secret committed in source"
    return Observation(
        rule_id=rule_id,
        relative_path=rel_path,
        line=line,
        severity=Severity.HIGH,
        confidence=_confidence(leak.get("Entropy")),
        category=Category.SECRETS,
        safe_summary=safe_summary,
        evidence_digest=_evidence_digest(rule_id, rel_path, line),
    )


def _parse_leaks(stdout: str) -> list[dict[str, object]]:
    """Gitleaks の JSON 報告（配列）。

    空・空白・``null`` は検査した証拠が無いので拒否する（AL-121）。配列の中の dict でない要素も、
    Gitleaks が出さない形なので黙って捨てずに拒否する（AL-121 再レビュー R4-N5）。
    """

    data = json.loads(stdout)  # 空・空白だけなら JSONDecodeError
    if not isinstance(data, list):
        raise ValueError("gitleaks JSON must be a list")
    if not all(isinstance(leak, dict) for leak in data):
        raise ValueError("gitleaks JSON list must contain only objects")
    return data


# AL-121（G6-F2）: Gitleaks 8.30.1 が標準エラーに出す記録（固定イメージで実測。端末でなくても色の
# エスケープが付く）: ``3:33AM INF scanned ~6 bytes (6 bytes) in 4.57ms``。N は読んだ断片の
# バイト数の合計（丸めない整数）。対象由来の値（パス等）は引用符付きの別の項目に出るので、
# 行全体が一致するものだけを数える。
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")
# 数は ASCII の数字で int64 に収まる桁数だけ（それ以外の行は数えない＝記録なし。R4-N5）
_SCANNED_LINE = re.compile(r"\S+ INF scanned ~([0-9]{1,19}) bytes \([^()]*\) in \S+")


def scanned_bytes(stderr: str) -> int | None:
    """Gitleaks の記録から読んだバイト数を取り出す。ちょうど 1 行でなければ None。"""

    found = [
        m
        for line in stderr.splitlines()
        if (m := _SCANNED_LINE.fullmatch(_ANSI_ESCAPE.sub("", line).strip()))
    ]
    return int(found[0].group(1)) if len(found) == 1 else None


@dataclass(frozen=True)
class GitleaksScanner:
    """Gitleaks 秘密情報アダプター。runner は注入可能。"""

    runner: CommandRunner = field(default_factory=GitleaksDockerRunner)
    name: str = "gitleaks"

    def capabilities(self) -> frozenset[str]:
        return frozenset({"secrets"})

    def version(self) -> str:
        return GITLEAKS_VERSION

    def scan(self, request: ScanRequest) -> ScannerResult:
        _assert_full_redact(_GITLEAKS_ARGS)
        try:
            proc = self.runner.run(
                list(_GITLEAKS_ARGS), input_mount=str(Path(request.snapshot_dir))
            )
        except subprocess.TimeoutExpired:
            return self._error("timeout")
        except OSError as exc:  # docker 不在など
            return self._error(f"exec_error:{type(exc).__name__}")

        if proc.returncode != 0:
            return self._error(f"nonzero_exit:{proc.returncode}")

        try:
            leaks = _parse_leaks(proc.stdout)
        except (ValueError, json.JSONDecodeError):
            return self._error("parse_error")

        root = Path(request.snapshot_dir)
        # AL-092: Gitleaks は検査したファイルを報告しない。固定版の判定を写して、なお検査されない
        # ファイル（名前で圧縮ファイル扱い・先頭で binary 扱い・最上位の制御ファイル）を数える。
        # 欠けがあれば partial（検査不能を合格にしない）。パスは残さず、理由ごとの件数だけ。
        classified = gitleaks_skips.classify(root)
        # AL-121（G6-F2）: 読んだバイト数の記録が無い・読み切るはずの分より少なければ検査不能
        scanned = scanned_bytes(proc.stderr or "")
        if scanned is None:
            return self._error("no_scan_stats")
        if scanned < gitleaks_skips.expected_scanned_bytes(root, classified):
            return self._error("incomplete_read")

        observations = tuple(_to_observation(leak) for leak in leaks)
        gap_counts = gitleaks_skips.gap_counts(root, classified)
        if request.withheld_control_files:
            # AL-121（G6-F1・G7-F7）: 書き出さなかった制御ファイルの中身は検査していない
            gap_counts[coverage.REASON_WITHHELD_CONTROL_FILE] = len(request.withheld_control_files)
        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.SECRETS,
                version=self.version(),
                rule_namespace=RULE_NAMESPACE,
                status=ScannerRunStatus.PARTIAL if gap_counts else ScannerRunStatus.SUCCESS,
                observations=observations,
                coverage="files under the approved snapshot scanned for secrets",
                notes=(coverage.gap_note(self.name, gap_counts),) if gap_counts else (),
                coverage_gaps=coverage.as_gaps(gap_counts),
            )
        )

    def _error(self, code: str) -> ScannerResult:
        return ScannerResult(
            scanner=self.name,
            kind=ScannerKind.SECRETS,
            version=self.version(),
            rule_namespace=RULE_NAMESPACE,
            status=ScannerRunStatus.ERROR,
            observations=(),
            coverage="",
            error_code=code,
        )
