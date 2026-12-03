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

AL-099（AL-094 I5・F3）:

- UTF-16・UTF-32 のテキスト: Gitleaks の規則は ASCII のバイト列に当たるので、1 文字ごとに NUL を
  挟む符号化の秘密値は検出されない（実測。BOM の有無・エンディアンに依らない）。``wide_encoding`` の
  欠けにする。
- 読み込みの区切り（``read_boundaries``）: ``sources/file.go`` の ``fileFragments`` と
  ``sources/common.go`` の ``readUntilSafeBoundary`` の写し。断片ごとに規則を当てるので、区切りが
  行の途中に来ると、区切りをまたぐ秘密値は検出されない（実測。改行の無い長い行だけでなく、空行の無い
  大きなファイルでも起こる）。
"""

from __future__ import annotations

import re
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


# --- AL-099: UTF-16・UTF-32 のテキスト（I5） ------------------------------------------

# ASCII の秘密値を UTF-16・UTF-32 で書くと 1 文字ごとに NUL を含む。Gitleaks の規則が当たる最短の
# 値（8 文字以上）より NUL が少なければ、ASCII の秘密値を含みえないので数えない
_MIN_NULS = 8
_TEXT_RATIO = 0.95  # 復号した文字のうち、表示できる文字・空白の割合の下限
_PARITY_RATIO = 0.9  # BOM の無い UTF-16: NUL が偶奇の一方に偏る割合の下限
_UTF32_BOMS: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xfe\x00\x00", "utf-32-le"),
    (b"\x00\x00\xfe\xff", "utf-32-be"),
)
_UTF16_BOMS: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xfe", "utf-16-le"),
    (b"\xfe\xff", "utf-16-be"),
)


def _text_like(raw: bytes, encoding: str, unit: int) -> bool:
    body = raw[: len(raw) - len(raw) % unit]
    try:
        # UTF-32 は厳密に（範囲外・サロゲートは不正）。UTF-16 は末尾で切れたサロゲートを許す
        text = body.decode(encoding, "strict" if unit == 4 else "replace")
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    ok = sum(1 for ch in text if (ch.isprintable() and ch != "�") or ch in "\t\n\r\x0c")
    return ok >= _TEXT_RATIO * len(text)


def wide_encoding(head: bytes) -> bool:
    """先頭（最大 HEAD_BYTES）が UTF-16・UTF-32 のテキストか。

    BOM があればその符号化で、無ければ NUL の偏り（UTF-16）・UTF-32 として厳密に復号できるかで
    候補を決め、復号した文字の大半が表示できる文字なら当たりとする。NUL を含まない（ASCII の秘密値を
    含みえない）ものと、NUL を含むバイナリ（復号すると表示できない文字が多い）は当たらない。
    """

    b = head[:HEAD_BYTES]
    if b.count(0) < _MIN_NULS:
        return False
    for bom, enc in _UTF32_BOMS:
        if b.startswith(bom):
            return _text_like(b[len(bom) :], enc, 4)
    for bom, enc in _UTF16_BOMS:
        if b.startswith(bom):
            return _text_like(b[len(bom) :], enc, 2)
    if _text_like(b, "utf-32-le", 4) or _text_like(b, "utf-32-be", 4):
        return True
    even, odd = b[0::2].count(0), b[1::2].count(0)
    if odd >= _PARITY_RATIO * (even + odd):
        return _text_like(b, "utf-16-le", 2)
    if even >= _PARITY_RATIO * (even + odd):
        return _text_like(b, "utf-16-be", 2)
    return False


# --- AL-099: 読み込みの区切り（F3） -----------------------------------------------------

_WHITESPACE = b" \t\r\n"  # sources/common.go の isWhitespace
# readUntilSafeBoundary が先読みを止める「安全な区切り」: 改行 2 つ（間は空白・タブ・CR だけ）
_SAFE_BOUNDARY = re.compile(rb"\n[ \t\r]*\n")


def read_boundaries(data: bytes) -> list[int]:
    """Gitleaks 8.30.1 がファイルを断片に分ける位置（断片の終わりのオフセット。末尾は含めない）。

    写した読み方（sources/file.go ``fileFragments``・sources/common.go ``readUntilSafeBoundary``、
    ``bufio.Reader`` の既定の大きさ 4,096 バイト）:

    1. 読み込み: bufio に残りがあればそれだけを返す。空なら 100,000 バイトを直接読む。
    2. 読み込んだ分の末尾が、改行 2 つを含む空白の並びなら、そこで区切る。
    3. そうでなければ 1 バイトずつ先読みし（bufio は 4,096 バイトずつ埋める）、改行 2 つ（間は空白・
       タブ・CR だけ）で終わるか、先読みが 25,000 バイトに達するか、ファイルの終わりで区切る。

    binary の判定（skipped_as_binary）で読むのをやめたファイルには使わない
    （呼び出し側が先に判定する）。
    """

    size = len(data)
    pos = filled = 0  # 読んだ位置・bufio が埋めた位置（どちらもファイルの先頭からのオフセット）
    out: list[int] = []
    while True:
        start = pos
        if pos < filled:
            pos = filled
        elif pos >= size:
            break
        else:
            pos = filled = min(pos + HEAD_BYTES, size)
        tail = pos
        newlines = 0
        while tail > start and data[tail - 1] in _WHITESPACE:
            tail -= 1
            newlines += data[tail] == 0x0A
        if newlines < 2:
            limit = min(pos + _MAX_PEEK, size)
            m = _SAFE_BOUNDARY.search(data, pos - 1, limit)
            end = m.end() if m else limit
            if end > filled:
                filled = min(filled + -(-(end - filled) // _BUFIO_SIZE) * _BUFIO_SIZE, size)
            pos = end
        if pos < size:
            out.append(pos)
    return out


def splits_a_line(data: bytes) -> bool:
    """Gitleaks の読み込みの区切りが行の途中（直前が改行でない位置）に来るか。

    来れば、その行で区切りをまたぐ秘密値は検出されない（実測）。
    """

    return any(data[b - 1] != 0x0A for b in read_boundaries(data))


def classify(root: Path) -> dict[str, str]:
    """Gitleaks が検査しない（または結果を変えうる）ファイル（相対パス → 理由）。

    理由は coverage の固定の語（control_file・archive・binary・wide_encoding・long_line）。
    判定の順は Gitleaks と同じ（名前 → 内容）。空のファイルは数えない。リンクは辿らない。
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
        elif _head_is_wide(root / rel):
            out[rel] = coverage.REASON_WIDE_ENCODING
        elif size > HEAD_BYTES and splits_a_line((root / rel).read_bytes()):
            # F3: 読み込みの区切りが行の途中に来る（区切りをまたぐ秘密値を検出しない）
            out[rel] = coverage.REASON_LONG_LINE
    return out


def _head_is_wide(path: Path) -> bool:
    with path.open("rb") as f:
        return wide_encoding(f.read(HEAD_BYTES))


def gap_counts(root: Path, classified: dict[str, str] | None = None) -> dict[str, int]:
    """理由ごとの件数。classified（classify の結果）を渡せば判定し直さない。"""

    counts: dict[str, int] = {}
    for reason in (classify(root) if classified is None else classified).values():
        counts[reason] = counts.get(reason, 0) + 1
    return counts


# --- AL-121（G6-F2）: Gitleaks が実際に読んだバイト数の突き合わせ ---------------------------

# 読み切るはずのファイルの理由（読み込みはするが検出できない分）。理由の無いファイルも読み切る
_READ_REASONS = frozenset({coverage.REASON_LONG_LINE, coverage.REASON_WIDE_ENCODING})


def expected_scanned_bytes(root: Path, classified: dict[str, str]) -> int:
    """Gitleaks が少なくとも読むはずのバイト数（Gitleaks の記録「scanned ~N bytes」の下限）。

    Gitleaks 8.30.1 は読んだ断片のバイト数を合計して記録する（固定イメージで実測: 圧縮ファイルと
    binary のファイル以外は、ファイルの大きさの合計と一致した。
    docs/evidence/AL-121-scanner-gaps.md）。
    下限には、理由の無いファイルと、読み込みはする理由（long_line・wide_encoding）のファイルを数える。
    圧縮ファイル・binary（途中まで読むことがある）・最上位の制御ファイルは数えない（既に欠け）。
    """

    return sum(
        size
        for rel, size in coverage.snapshot_files(root).items()
        if classified.get(rel) is None or classified[rel] in _READ_REASONS
    )
