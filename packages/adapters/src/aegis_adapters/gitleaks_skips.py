"""Gitleaks が黙って検査しないファイルの判定（AL-092 / FR06 NFR01）。

Gitleaks は検査したファイルの一覧を出さない。AEGIS の固定設定（既定の許可リストを外したもの）でも
なお検査されないファイルを、固定版のソースの判定をここに写してスナップショットから数える
（検査不能を合格にしない）。写した元（docs/evidence/AL-092-gitleaks-trivy-gaps.md で読み、固定
イメージで実測した）:

- Gitleaks 8.30.1 ``sources/file.go``: 最初に ``archives.Identify(ctx, path, nil)`` で
  圧縮ファイルかを **名前だけで** 判定し、当たれば ``--max-archive-depth``（既定 0）を超えるとして
  中身を読まずに飛ばす。
  次に最初の読み込み（最大 100,000 バイト）を ``filetype.Match`` にかけ、MIME の型が
  ``application`` なら binary として飛ばす。空のファイルは読まない（中身が無いので欠けではない）。
- mholt/archives 0.1.2 の名前の判定: ファイル名（最後の要素）を小文字にして、``.7z`` ``.br``
  ``.bz2`` ``.gz`` ``.lz4`` ``.rar`` ``.sz`` ``.s2`` ``.tar`` ``.xz`` ``.zip`` ``.zz`` ``.zst`` を
  **部分文字列として含む** か、拡張子がちょうど ``.lz`` ``.mz`` か。``app.browser.js``・
  ``.browserslistrc``・``deploy.target.yml`` も当たる（実測で検査されなかった）。
- h2non/filetype 1.1.3 の ``application/*`` の判定（文書・フォント・アーカイブ・実行形式等）。
  画像・動画・音声の判定が先に当たると application にならないが、ここではその優先を写さない
  （両方に当たる多言語ファイルを欠けとして数えすぎる側に倒す）。
- Gitleaks 8.30.1 ``cmd/root.go``・``detect/detect.go``: ``--config`` を使わない（AEGIS は環境変数で
  設定を渡す）とき ``<対象>/.gitleaks.toml`` を設定の場所とみなして検査しない。
  ``<対象>/.gitleaksignore`` は ``--gitleaks-ignore-path`` に依らず必ず読み、指摘を消せる。
  どちらもスナップショットの書き出しで除外されるが、置かれていれば多重防御として
  ``control_file`` の欠けにする。
"""

from __future__ import annotations

import struct
from pathlib import Path

from . import coverage

# mholt/archives 0.1.2: 名前に含まれれば圧縮ファイルとみなす拡張子（小文字で比較）
_ARCHIVE_SUBSTRINGS: tuple[str, ...] = (
    ".7z",
    ".br",
    ".bz2",
    ".gz",
    ".lz4",
    ".rar",
    ".s2",
    ".sz",
    ".tar",
    ".xz",
    ".zip",
    ".zst",
    ".zz",
)
# 拡張子の完全一致で判定するもの（Lzip・MinLZ）
_ARCHIVE_EXTENSIONS: tuple[str, ...] = (".lz", ".mz")

# Gitleaks の最初の読み込みの大きさ（sources/file.go の defaultBufferSize）
HEAD_BYTES = 100_000

# 最上位にあると Gitleaks の結果を変えうる制御ファイル
_ROOT_CONTROL_FILES = frozenset({".gitleaks.toml", ".gitleaksignore"})


def archive_by_name(name: str) -> bool:
    """ファイル名（最後の要素）だけで、Gitleaks が圧縮ファイルとみなして開かないか。"""

    base = name.rsplit("/", 1)[-1].lower()
    if any(s in base for s in _ARCHIVE_SUBSTRINGS):
        return True
    ext = base[base.rfind(".") :] if "." in base else ""
    return ext in _ARCHIVE_EXTENSIONS


def _prefix(buf: bytes, magic: bytes, offset: int = 0) -> bool:
    return buf[offset : offset + len(magic)] == magic


def _zstd(buf: bytes) -> bool:
    while True:
        if _prefix(buf, b"\x28\xb5\x2f\xfd"):
            return True
        if len(buf) < 8:
            return False
        (magic,) = struct.unpack_from("<I", buf, 0)
        if magic & 0xFFFFFFF0 != 0x184D2A50:  # skippable frame
            return False
        (size,) = struct.unpack_from("<I", buf, 4)
        if len(buf) < 8 + size:
            return False
        buf = buf[8 + size :]


def _ole(buf: bytes, sub: bytes) -> bool:
    """doc / xls / ppt（filetype の Doc・Xls・Ppt）。514 バイト未満は先頭だけで判定する。"""

    if not _prefix(buf, b"\xd0\xcf\x11\xe0"):
        return False
    return len(buf) <= 513 or buf[512:514] == sub


_MACHO = (
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
    b"\xbe\xba\xfe\xca",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
_SIMPLE_MAGIC: tuple[bytes, ...] = (
    b"\x1f\x8b\x08",  # gz
    b"BZh",  # bz2
    b"7z\xbc\xaf\x27\x1c",  # 7z
    b"%PDF",  # pdf
    b"MZ",  # exe
    b"{\\rtf",  # rtf
    b"NES\x1a",  # nes
    b"Cr24",  # crx
    b"%!",  # ps
    b"\xfd7zXZ\x00",  # xz
    b"SQLi",  # sqlite
    b"!<arch>",  # ar（deb も含む）
    b"LZIP",  # lz
    b"MSCF",  # cab
    b"ISc(",  # cab
    b"wOFF\x00\x01\x00\x00",  # woff
    b"wOF2\x00\x01\x00\x00",  # woff2
    b"\x00asm\x01\x00\x00\x00",  # wasm
    *_MACHO,
)


def binary_by_content(head: bytes) -> bool:
    """最初の読み込み（最大 HEAD_BYTES）が filetype 1.1.3 の application/* の判定に当たるか。"""

    b = head[:HEAD_BYTES]
    n = len(b)
    if any(_prefix(b, m) for m in _SIMPLE_MAGIC):
        return True
    checks = (
        # zip（epub・docx・xlsx・pptx も先頭は同じ）
        n > 3 and b[:2] == b"PK" and b[2] in (3, 5, 7) and b[3] in (4, 6, 8),
        n > 261 and b[257:262] == b"ustar",  # tar
        n > 6 and b[:6] == b"Rar!\x1a\x07" and b[6] in (0, 1),  # rar
        _zstd(b),
        n > 2 and b[0] in (0x43, 0x46) and b[1:3] == b"WS",  # swf
        n > 35  # eot
        and b[34:36] == b"LP"
        and b[8:11] in (b"\x02\x00\x01", b"\x01\x00\x00", b"\x02\x00\x02"),
        n > 1 and b[0] == 0x1F and b[1] in (0xA0, 0x9D),  # Z
        n > 96 and b[:4] == b"\xed\xab\xee\xdb",  # rpm
        n > 52 and b[:4] == b"\x7fELF",  # elf
        n > 131 and b[128:132] == b"DICM",  # dcm
        n > 32773 and b[32769:32774] == b"CD001",  # iso
        _ole(b, b"\xec\xa5") or _ole(b, b"\x09\x08") or _ole(b, b"\xa0\x46"),  # doc/xls/ppt
        n > 4 and b[:5] == b"\x00\x01\x00\x00\x00",  # ttf
        n > 4 and b[:5] == b"OTTO\x00",  # otf
        n > 36 and b[:4] == b"dex\n" and b[36] == 0x70,  # dex
        n > 100 and b[:4] == b"dey\n" and b[40:44] == b"dex\n" and b[76] == 0x70,  # dey
    )
    return any(checks)


_BUFIO_SIZE = 4096  # bufio.NewReader の既定の大きさ
_MAX_PEEK = 25_000  # sources/common.go の maxPeekSize


def skipped_as_binary(path: Path) -> bool:
    """Gitleaks がこのファイル（の残り）を binary として読まずに飛ばすか。

    Gitleaks は「まだ改行を 1 つも読んでいない」間、読み込みのたびに型を判定する（sources/file.go の
    ``totalLines == 0``）。最初の読み込み（最大 100,000 バイト）と、改行を探す先読み（最大 25,000
    バイト。bufio の 4,096 バイト単位）の中に改行が無ければ、次の読み込み（bufio に残った分）の
    先頭で再び判定し、当たれば残りを飛ばす。この読み方をそのまま写す（改行を読んだら以後は判定しない）。
    """

    with path.open("rb") as f:
        buffered = b""
        pos = 0
        eof = False

        def read_byte() -> int | None:
            nonlocal buffered, pos, eof
            if pos == len(buffered):
                if eof:
                    return None
                buffered, pos = f.read(_BUFIO_SIZE), 0
                if not buffered:
                    eof = True
                    return None
            pos += 1
            return buffered[pos - 1]

        while True:
            if pos < len(buffered):  # bufio に残っている分だけを返す
                chunk, pos = buffered[pos:], len(buffered)
            elif eof:
                return False
            else:  # bufio が空なら直接読む
                chunk = f.read(HEAD_BYTES)
            if not chunk:
                return False
            if binary_by_content(chunk):
                return True
            if b"\n" in chunk:
                return False
            for _ in range(_MAX_PEEK):
                b = read_byte()
                if b is None:
                    break
                if b == 0x0A:
                    return False


def classify(root: Path) -> dict[str, str]:
    """Gitleaks が検査しない（または結果を変えうる）ファイル（相対パス → 理由）。

    理由は coverage の固定の語（control_file・archive・binary）。判定の順は Gitleaks と同じ
    （名前 → 内容）。空のファイルは数えない。リンクは辿らない。
    """

    out: dict[str, str] = {}
    for rel, size in coverage.snapshot_files(root).items():
        if rel in _ROOT_CONTROL_FILES:
            out[rel] = coverage.REASON_CONTROL_FILE
        elif size == 0:
            continue
        elif archive_by_name(rel):
            out[rel] = coverage.REASON_ARCHIVE
        elif skipped_as_binary(root / rel):
            out[rel] = coverage.REASON_BINARY
    return out


def gap_counts(root: Path) -> dict[str, int]:
    """理由ごとの件数。"""

    counts: dict[str, int] = {}
    for reason in classify(root).values():
        counts[reason] = counts.get(reason, 0) + 1
    return counts
