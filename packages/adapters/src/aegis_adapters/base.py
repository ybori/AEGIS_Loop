"""スキャナーアダプターの基底契約（AL-011 / FR04, FR08）。

アダプターは「承認済み不変スナップショットの参照」と「固定プロファイル」を受け取り、
ScannerResult を返す。任意コマンド・AI 生成ルールを受け付けない。実行はサブクラスが
隔離コンテナ越しに行う（本体は AL-012〜015）。ここでは契約と、出力の健全性検証を定義する。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from aegis_core.redaction import redact_text
from aegis_core.scanning import Observation, ScannerResult


@dataclass(frozen=True)
class ScanRequest:
    """承認済みの不変スナップショット（読み取り専用）への参照と、固定プロファイル名。

    withheld_control_files（AL-121）: 検査器の制御ファイルの名前のため、スナップショットの書き出しで
    書き出さなかったファイル（相対パス。中身はどの検査器にも渡っていない）。秘密情報の検査器は
    これを検査範囲の欠けに数える（検査不能を合格にしない）。
    """

    snapshot_dir: Path
    profile: str
    project_id: str
    withheld_control_files: tuple[str, ...] = ()


@runtime_checkable
class ScannerAdapter(Protocol):
    @property
    def name(self) -> str: ...

    def capabilities(self) -> frozenset[str]: ...

    def version(self) -> str: ...

    def scan(self, request: ScanRequest) -> ScannerResult: ...


class UnsafeObservation(ValueError):
    """観測に秘密値・コード片が混入している疑い。"""


def assert_observation_safe(obs: Observation) -> None:
    """観測が安全な要約のみであることを検証する（多重防御。AL-010）。

    safe_summary を再マスクして変化があれば、秘密値が混入していたとみなし拒否する。
    """

    if redact_text(obs.safe_summary) != obs.safe_summary:
        raise UnsafeObservation(f"observation summary for rule {obs.rule_id} contains secrets")
    if "\n" in obs.safe_summary or len(obs.safe_summary) > 1000:
        raise UnsafeObservation("observation summary must be short, single-line")


def validate_result(result: ScannerResult) -> ScannerResult:
    """アダプター出力の契約検証。1つでも不正なら例外。"""

    for obs in result.observations:
        assert_observation_safe(obs)
    return result
