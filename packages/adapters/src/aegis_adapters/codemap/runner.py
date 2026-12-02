"""コードの地図の抽出を隔離コンテナで実行する（ホスト側、AL-048 / ADR-021 §K）。

ADR-018 のラッパー推定と同じ実行方式: 固定の Semgrep イメージ（digest 固定）の
``python3 -I -B`` で、固定 argv・同じ隔離テンプレート（ネットワークなし・読み取り専用・
非 root・cap 全削除・資源上限）。
スナップショットと解析器（``analyzer.py`` 1 ファイル）は読み取り専用でマウントする。
出力は ``model.parse_codemap`` で検証する（信頼しない入力）。実行できない・出力が不正なら地図は
返さず理由を返す。上限で打ち切った場合は地図を返すが ``complete=False``（検査不能を合格にしない）。
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from .. import semgrep as _semgrep
from . import analyzer as _analyzer
from .model import CodeMap, InvalidCodeMap, parse_codemap

ANALYZER_FILE = Path(_analyzer.__file__).resolve()
ANALYZER_IN_CONTAINER = "/aegis/codemap_analyzer.py"
INPUT_MOUNT = "/input"
ANALYZER_ARGS: tuple[str, ...] = ("python3", "-I", "-B", ANALYZER_IN_CONTAINER, INPUT_MOUNT)
IMAGE_REF = _semgrep.IMAGE_PIN.image_ref


@dataclass(frozen=True)
class CodeMapRun:
    codemap: CodeMap | None
    complete: bool
    problems: tuple[str, ...]


def run_codemap(snapshot_dir: Path, runner: _semgrep.ScannerRunner | None = None) -> CodeMapRun:
    """スナップショットを隔離コンテナで解析し、検証済みのコードの地図を返す。"""

    r = runner or _semgrep.DockerRunner()
    mounts = [(snapshot_dir, INPUT_MOUNT), (ANALYZER_FILE, ANALYZER_IN_CONTAINER)]
    try:
        proc = r.run(IMAGE_REF, ANALYZER_ARGS, mounts=mounts)
    except (OSError, subprocess.SubprocessError, ValueError):  # ValueError: 出力が UTF-8 でない
        return CodeMapRun(None, False, ("code map analysis could not be executed",))
    if proc.returncode != 0:
        return CodeMapRun(None, False, (f"code map analysis exited with code {proc.returncode}",))
    try:
        cm = parse_codemap(proc.stdout or "")
    except InvalidCodeMap:
        return CodeMapRun(None, False, ("code map analysis output rejected",))
    problems: list[str] = []
    if cm.truncated:
        problems.append("code map stopped at a limit: " + ",".join(cm.truncated))
    if cm.files_skipped:
        problems.append(f"code map skipped {cm.files_skipped} files")
    return CodeMapRun(cm, not cm.truncated and not cm.files_skipped, tuple(problems))
