"""Python のソースの符号化の宣言（PEP 263）の判定（AL-098 / AL-094 F1）。

Python はファイルの 1・2 行目の `coding[:=]` の宣言に従ってソースを復号する。
`raw_unicode_escape`・`unicode_escape`・`utf_7` を宣言すると、コメントの中の `\\u000a`・`\\n`・
`+AAo-` が Python にとっては改行になる。検証器・適用器・`LineMap`・Semgrep は UTF-8 として
読むので、行と識別子の定義が食い違う（隠れた文・行番号のずれ・禁止語の回避）。
ここでは次を判定する。

- `declaration_state`: 1・2 行目の文字列から、宣言の形の行・効いている宣言・BOM を求める
  （差分の検証と適用器が、差分の前後で宣言の効き方が変わらないことを比べる）。宣言の形の判定は
  CPython の `tokenize.cookie_re` と同じ正規表現だが、`re.ASCII` を付けない（Unicode の `\\w` で、
  より広く宣言と見なす。安全側）。
- `declares_utf8`: バイト列（またはファイルの先頭）に `tokenize.detect_encoding` を使い、
  効いている宣言が utf-8（またはその別名）かを判定する。判定できないもの（未知の名前・BOM と
  矛盾する宣言・先頭が UTF-8 として不正）は utf-8 でないとみなす（fail-closed）。
  ファイルを実行せず、全体を復号しない。宣言の名前の解決（`codecs.lookup`）は標準ライブラリの
  `encodings` だけを読み込む（名前に `.` を含むものは探さない）ので、対象のリポジトリのコードは
  読み込まれない。
- 行は Python の字句解析と同じく `\\n`・`\\r\\n`・単独の `\\r` で区切る（AL-120 / G5-F2・G7-F1）。
  `tokenize.detect_encoding` に `\\n` だけで区切った行を渡すと、`b"\\r# coding: …\\n"` を
  1 つの空行と見て 2 行目の宣言を見落とす（Python は単独の `\\r` を行の終わりとし、宣言に従う）。
- `non_utf8_python_source`（書き出しの欠けの判定）は、上に加えて先頭の 2 行のどちらかに
  utf-8 以外の名前の宣言の形の行があれば、効くかどうかに依らず欠けにする（安全側。1 行目が
  コードなら Python は 2 行目の宣言を使わないが、字句解析の実装の違いに判定を預けない）。
"""

from __future__ import annotations

import codecs
import io
import re
import tokenize
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

# CPython 3.13 の tokenize.cookie_re と同じ式（試験で一致を確かめる）。
# blank_re（空行かコメントだけの行）は `$` を `\Z` にした同じ意味の式（AL-083: `$` は末尾の
# 改行の直前にも一致する。改行は `[\r\n]` が受ける。試験で tokenize と突き合わせる）
COOKIE_PATTERN = r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)"
_COOKIE = re.compile(COOKIE_PATTERN)  # re.ASCII なし（上の説明）
_BLANK = re.compile(r"[ \t\f]*(?:[#\r\n]|\Z)")
BOM = "\ufeff"
# 宣言を調べる行の数（PEP 263: 1 行目か 2 行目）
DECLARATION_LINES = 2
# 検査範囲の欠けの理由・適用器の拒否の code（固定の語。snapshot・監査・レポートが使う）。
# Issue の仮の名前 `non_utf8_source_encoding`（24 文字・エントロピー 3.6）は監査のマスク
# （redaction の高エントロピーの塊）に当たり `[REDACTED:high_entropy]` になるため、短い名前にする
NON_UTF8_ENCODING = "non_utf8_encoding"

_PYTHON_SUFFIXES = (".py", ".pyw", ".pyi")
_UTF8_CODECS = frozenset({"utf-8", "utf-8-sig"})
# Python の字句解析の行の終わり（AL-120）。`\r\n` を先に試す
_EOL = re.compile(rb"\r\n|\r|\n")
# 先頭の行を読む単位（行の長さに上限は設けない。打ち切ると 2 行目の宣言を見落とす）
_CHUNK = 1 << 16


def is_declaration_line(line: str) -> bool:
    """宣言の形の行か（行頭の BOM は呼び出し側で除く）。"""

    return _COOKIE.match(line) is not None


@dataclass(frozen=True)
class DeclarationState:
    """ファイルの先頭 2 行の宣言の状態。差分の前後でこれが変わる差分は拒否する。"""

    bom: bool  # 1 行目が BOM で始まる
    lines: tuple[tuple[int, str], ...]  # 宣言の形の行（行番号, 内容）。効いていなくても含める
    effective: str | None  # Python が従う宣言の名前（書かれたまま）


def declaration_state(first: str | None, second: str | None) -> DeclarationState:
    """1・2 行目（改行を含まない。無い行は None）から宣言の状態を求める。

    2 行目の宣言は、1 行目が空行かコメントだけのときに効く（CPython の tokenize・字句解析器と
    同じ）。
    """

    bom = first is not None and first.startswith(BOM)
    if first is not None and bom:
        first = first[len(BOM) :]
    found = tuple(
        (n, ln) for n, ln in ((1, first), (2, second)) if ln is not None and is_declaration_line(ln)
    )
    effective: str | None = None
    if first is not None:
        m = _COOKIE.match(first)
        if m:
            effective = m.group(1)
        elif second is not None and _BLANK.match(first):
            m2 = _COOKIE.match(second)
            effective = m2.group(1) if m2 else None
    return DeclarationState(bom, found, effective)


def _head_lines(read: Callable[[int], bytes]) -> list[bytes]:
    """先頭の `DECLARATION_LINES` 行（改行を含む）を、Python の字句解析と同じ改行で区切って返す。

    行の終わりは `\r\n`・単独の `\r`・`\n`。読み込みの単位の末尾の `\r` は、次の単位を読んでから
    `\r\n` か単独の `\r` かを決める。
    """

    lines: list[bytes] = []
    buf = bytearray()
    scan = 0  # buf の中で改行を探し始める位置（それより前に改行は無い）
    eof = False
    while len(lines) < DECLARATION_LINES:
        m = _EOL.search(buf, scan)
        if m is not None and (eof or m.end() < len(buf) or m.group() != b"\r"):
            lines.append(bytes(buf[: m.end()]))
            del buf[: m.end()]
            scan = 0
            continue
        if eof:
            if buf:
                lines.append(bytes(buf))
            break
        scan = m.start() if m is not None else len(buf)
        chunk = read(_CHUNK)
        eof = not chunk
        buf += chunk
    return lines


def _declares_utf8(lines: list[bytes]) -> bool:
    it = iter(lines)
    try:
        encoding, _ = tokenize.detect_encoding(lambda: next(it, b""))
        return codecs.lookup(encoding).name in _UTF8_CODECS
    except (SyntaxError, LookupError):
        return False


def _is_utf8_name(name: str) -> bool:
    try:
        return codecs.lookup(name).name in _UTF8_CODECS
    except LookupError:
        return False


def _names_non_utf8(lines: list[bytes]) -> bool:
    """先頭の行のどれかが、utf-8 以外の名前の宣言の形の行か（効くかどうかに依らない）。

    名前は latin-1 で文字にして調べる（どのバイト列も文字になる。ASCII 以外の文字を含む名前は
    `codecs.lookup` で見つからず utf-8 でないとみなす）。
    """

    for n, raw in enumerate(lines, start=1):
        if n == 1 and raw.startswith(codecs.BOM_UTF8):
            raw = raw[len(codecs.BOM_UTF8) :]
        m = _COOKIE.match(raw.decode("latin-1"))
        if m is not None and not _is_utf8_name(m.group(1)):
            return True
    return False


def declares_utf8(data: bytes) -> bool:
    """バイト列の効いている宣言が utf-8（別名・BOM を含む）か。宣言が無ければ utf-8。"""

    return _declares_utf8(_head_lines(io.BytesIO(data).read))


def is_python_source(path: str, head: bytes) -> bool:
    """Python が読むソースか。拡張子（大文字小文字を区別しない）か、python を指すシバン。

    head はファイルの先頭（少なくとも 1 行目）。
    """

    if path.lower().endswith(_PYTHON_SUFFIXES):
        return True
    first = head.split(b"\n", 1)[0]
    return first.startswith(b"#!") and b"python" in first.lower()


def non_utf8_python_source(path: Path, rel: str) -> bool:
    """ファイルが Python のソースで、utf-8 以外の宣言を持ちうるか（先頭の行だけを読む）。

    効いている宣言が utf-8 でないか、先頭の 2 行のどちらかが utf-8 以外の名前の宣言の形の行なら真。
    """

    with path.open("rb") as f:
        first = f.readline()
        if not is_python_source(rel, first):
            return False
        f.seek(0)
        lines = _head_lines(f.read)
    return not _declares_utf8(lines) or _names_non_utf8(lines)
