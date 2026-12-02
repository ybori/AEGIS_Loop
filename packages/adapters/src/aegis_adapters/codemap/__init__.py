"""コードの地図・経路の切り出し・網羅と記憶（AL-048 / ADR-021 §K）。AI モデルは使わない。

- ``analyzer``: 隔離コンテナ内で対象コードを ``ast`` で構文解析し、事実（関数・入口・
  危険な呼び出し・呼び出しの関係）だけを JSON で出す（標準ライブラリのみ、単独ファイル）。
- ``model``: その出力を信頼しない入力として厳格に検証する。
- ``slicer``: 入口 → 危険な呼び出しの経路をスライス（位置の並び）にする。
- ``coverage``: 網羅の指標、レビューの記憶、差分による再レビュー対象。
- ``spans``: スライスの本文をスナップショットから読む（秘密情報の除去関数が必須）。
- ``graph``: 検証済みの地図からメモリ上に作るグラフへの決まった問い合わせと、開発時の評価用の
  仲介の分配器（AL-088 / ADR-031。製品には結線しない）。
- ``runner``: 隔離コンテナでの実行。
"""

from .analyzer import CATALOG_VERSION, ENTRY_KINDS, SINK_KINDS, SINK_TIERS
from .model import CodeMap, InvalidCodeMap, parse_codemap
from .slicer import Slice, SliceConfig, SliceSet, Span, build_slices

__all__ = [
    "CATALOG_VERSION",
    "ENTRY_KINDS",
    "SINK_KINDS",
    "SINK_TIERS",
    "CodeMap",
    "InvalidCodeMap",
    "Slice",
    "SliceConfig",
    "SliceSet",
    "Span",
    "build_slices",
    "parse_codemap",
]
