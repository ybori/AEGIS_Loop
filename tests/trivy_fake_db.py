"""試験用の空の Trivy 脆弱性 DB（AL-092）。

この環境では脆弱性 DB の取得がプロキシ越しに失敗するため、実 Trivy の「どの依存ファイルを読んだか」
（Results[].Target）を DB なしで確かめる手段として、中身の無い DB を作る。脆弱性は 1 件も
入っていない（実 Trivy の検出結果の確認には使えない。検査対象の網羅の確認だけに使う）。

- ``db/trivy.db``: 空の bbolt ファイル（4 ページ: メタ 2・空きリスト・空の葉。ページ 4096 バイト）。
  go.etcd.io/bbolt v1.5.0（Trivy 0.76.2 の go.mod の版）の ``bolt.Open`` が新規に作るファイルと
  バイト単位で一致することを確かめた（docs/evidence/AL-092-gitleaks-trivy-gaps.md）。
- ``db/metadata.json``: スキーマ版 2、NextUpdate は遠い将来（鮮度の判定で partial にならない）。
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

_PAGE = 4096
_MAGIC = 0xED0CDAED


def _fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def empty_bolt() -> bytes:
    out = bytearray()
    for pgid in (0, 1):  # メタページ（txid = pgid）
        page = bytearray(_PAGE)
        struct.pack_into("<QHHI", page, 0, pgid, 0x04, 0, 0)
        # magic, version, pageSize, flags, root{pgid=3, seq=0}, freelist=2, pgid(hwm)=4, txid
        meta = struct.pack("<IIIIQQQQQ", _MAGIC, 2, _PAGE, 0, 3, 0, 2, 4, pgid)
        meta += struct.pack("<Q", _fnv1a64(meta))
        page[16 : 16 + len(meta)] = meta
        out += page
    for pgid, flags in ((2, 0x10), (3, 0x02)):  # 空きリスト・空の葉
        page = bytearray(_PAGE)
        struct.pack_into("<QHHI", page, 0, pgid, flags, 0, 0)
        out += page
    return bytes(out)


def write_empty_db(cache: Path) -> Path:
    """cache/db に空の DB と metadata.json を書き、検査コンテナ（別ユーザー）が読めるようにする。"""

    db = cache / "db"
    db.mkdir(parents=True, exist_ok=True)
    (db / "trivy.db").write_bytes(empty_bolt())
    (db / "metadata.json").write_text(
        json.dumps(
            {
                "Version": 2,
                "NextUpdate": "2099-01-01T00:00:00Z",
                "UpdatedAt": "2026-12-01T00:00:00Z",
                "DownloadedAt": "2026-12-01T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    for p in [cache, *cache.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return cache
