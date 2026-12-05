"""ログ出力に共通マスクを適用する（AL-010 / FR06、AL-030 F1 対応）。

ロガーやハンドラに Filter を付ける方式では、子ロガーから伝播したレコードや、
ハンドラ未設定時の logging.lastResort に適用されない（マスク漏れ）。
そこで LogRecord ファクトリを差し替え、全ロガー・全ハンドラが呼ぶ getMessage() の
結果をマスクする。これにより伝播・lastResort・後から追加されるハンドラ（uvicorn 等）でも
確実にマスクされる。

AL-118（AL-101 G4-F4）: getMessage() だけでは、例外の traceback（exc_info・stack_info）と、
uvicorn のアクセスログ（AccessFormatter が record.args から要求行を組み立てる）が
マスクを通らなかった。
そこで logging.Handler.format も差し替え、ハンドラが書き出す直前の整形済みの文字列全体をマスクする。
どのハンドラ・フォーマッター（uvicorn の dictConfig で後から作られるものを含む）でも同じに効く。
マスクに失敗したら、その行は固定の文字列に置き換える（素のまま書き出さない）。

AL-118 の再レビュー（2026-12-03）:
- R3-N2: 1 行を 2 回マスクしていた（getMessage() と整形済みの行）。
  Handler.format の中（同じスレッドでそのレコードを整形している間）は getMessage() を
  マスクせずに本文を返し、整形済みの行全体を 1 回だけマスクする。
  整形のあとに Formatter.format がレコードに残す素の record.message は消し
  （マスク済みの本文を覚えていればそれに置き換え）、素の traceback のキャッシュ
  record.exc_text も消す（レコードを後から読むもの・別のハンドラに素の値を残さない。
  次のハンドラは exc_info から作り直して行ごとマスクする）。
  Handler.format の外から呼ばれる getMessage() は従来どおりマスクし、結果をレコードごとに覚える。
- R3-N5: 捕まえられなかった例外（sys.excepthook・threading.excepthook・
  sys.unraisablehook）は logging を通らずに stderr へ書かれていた
  （``aegis worker`` のループの例外など）。マスクしてから書く。
- format() を上書きしたハンドラは Handler.format を通らない。本文は getMessage() でマスク済みだが、
  traceback（Formatter.formatException・formatStack）は素のままだった。この 2 つも、
  Handler.format の外から呼ばれたときはマスクする（中では行全体を 1 回だけマスクする）。

AL-118 の再々レビュー（2026-12-03）:
- N2: 整形の前に、8 KB（_MAX_LOG_ARG）を超える文字列の引数（引数が無ければ本文）を切り詰める
  （語の途中で切らず、印 ``…[truncated]`` を付ける）。切り詰めた引数は、切れ目で手がかりが
  切り落とされた値も伏せるよう、その場で ``redact_truncated`` で伏せる（マスクは省かない）。
  整形済みの行は従来どおり ``redact_text`` で 1 回マスクする。行の全体ではなく引数を切るのは、
  アクセスログの要求行の後ろ（状態コード）を残すため（既存の試験
  ``test_long_access_log_line_is_masked_once_and_quickly`` が求める）。認証なしの長い要求行で
  マスクの時間がイベントループを止めないようにする（規則そのものも線形にした）。
- N4: ``logging.Handler.handleError``（ハンドラの書き込み・整形の失敗）は、素の ``record.msg``・
  ``record.args`` を stderr に書いていた。固定の文と、マスクした traceback・本文だけを書くものに
  差し替える（引数は書かない）。``warnings.warn`` の出力（``warnings.showwarning``）は、整形した文を
  切り詰めてマスクしてから書く（``captureWarnings`` は使わない: logging のハンドラが無いと
  ``py.warnings`` の NullHandler で警告が消えるため）。
"""

from __future__ import annotations

import contextlib
import logging
import sys
import threading
import traceback
import warnings
from collections.abc import Mapping
from types import TracebackType
from typing import Any

from aegis_core.redaction import redact_text, redact_truncated

_INSTALLED = False
_UNFORMATTABLE = "[REDACTED:log_format_error]"
_CACHE = "_aegis_masked_message"
_formatting = threading.local()  # このスレッドで Handler.format が整形中のレコード（id の集合）
_MAX_LOG_ARG = 8192  # 整形の前に切り詰める文字列の引数・本文の長さ（N2）


def _in_format(record: logging.LogRecord) -> bool:
    return id(record) in getattr(_formatting, "ids", ())


def _formatting_any() -> bool:
    return bool(getattr(_formatting, "ids", ()))


def _write_stderr(text: str) -> None:
    stream = sys.stderr
    if stream is None:
        return
    try:
        stream.write(text)
        stream.flush()
    except Exception:  # noqa: S110  書けなくても例外の処理を止めない
        pass


def _masked_traceback(
    exc_type: type[BaseException] | None,
    exc: BaseException | None,
    tb: TracebackType | None,
    header: str = "",
) -> str:
    try:
        return redact_text(header + "".join(traceback.format_exception(exc_type, exc, tb)))
    except Exception:  # 整形・マスクに失敗しても素の文字列は出さない
        return _UNFORMATTABLE + "\n"


def _excepthook(
    exc_type: type[BaseException], exc: BaseException, tb: TracebackType | None
) -> None:
    _write_stderr(_masked_traceback(exc_type, exc, tb))


def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
    if args.exc_type is SystemExit:  # 既定の threading.excepthook と同じく黙って終える
        return
    name = args.thread.name if args.thread is not None else threading.get_ident()
    header = f"Exception in thread {name}:\n"
    _write_stderr(_masked_traceback(args.exc_type, args.exc_value, args.exc_traceback, header))


def _unraisablehook(args: Any) -> None:
    try:
        where = f"{args.err_msg or 'Exception ignored in'}: {args.object!r}\n"
    except Exception:
        where = "Exception ignored in: <unprintable object>\n"
    _write_stderr(_masked_traceback(args.exc_type, args.exc_value, args.exc_traceback, where))


def _handle_error(self: logging.Handler, record: logging.LogRecord) -> None:
    """``logging.Handler.handleError`` の代わり（N4）。

    既定の実装は素の ``record.msg``・``record.args`` を stderr に書く。固定の文と、マスクした
    traceback・本文（書式を当てる前の ``msg``）だけを書き、引数は書かない。
    """

    if not logging.raiseExceptions:
        return
    exc_type, exc, tb = sys.exc_info()
    try:
        msg = redact_text(str(record.msg))
    except Exception:
        msg = _UNFORMATTABLE
    _write_stderr(
        "--- Logging error ---\n"
        + _masked_traceback(exc_type, exc, tb)
        + f"Message: {msg!r}\nArguments: [REDACTED:log_args]\n"
    )


def _cap(value: object) -> object:
    if isinstance(value, str) and len(value) > _MAX_LOG_ARG:
        return redact_truncated(value, _MAX_LOG_ARG)
    return value


def _capped(msg: object, args: Any) -> tuple[object, Any]:
    """8 KB を超える文字列の引数（引数が無ければ本文）を、切り詰めて伏せたものに置き換える（N2）。

    変えるものが無ければ同じオブジェクトを返す。
    """

    if isinstance(args, tuple):
        new = tuple(_cap(a) for a in args)
        if any(n is not a for n, a in zip(new, args, strict=True)):
            return msg, new
        return msg, args
    if isinstance(args, Mapping):
        new_map = {k: _cap(v) for k, v in args.items()}
        if any(new_map[k] is not v for k, v in args.items()):
            return msg, new_map
        return msg, args
    if not args:
        return _cap(msg), args
    return msg, args


def _show_warning(
    message: Warning | str,
    category: type[Warning],
    filename: str,
    lineno: int,
    file: Any = None,
    line: str | None = None,
) -> None:
    """``warnings.showwarning`` の代わり（N4）。整形した文（ソースの行を含む）をマスクして書く。"""

    try:
        text = warnings.formatwarning(message, category, filename, lineno, line)
        text = redact_truncated(text, _MAX_LOG_ARG)
    except Exception:
        text = _UNFORMATTABLE + "\n"
    stream = file if file is not None else sys.stderr
    if stream is None:
        return
    with contextlib.suppress(OSError):  # 既定の実装と同じく、書けなければ黙って捨てる
        stream.write(text)


def install_log_redaction() -> None:
    """LogRecord ファクトリ・Handler.format・Handler.handleError・Formatter の traceback 整形・
    例外フック・warnings.showwarning を差し替え、全ログ出力をマスクする。

    冪等（2 回目以降は何もしない）。
    """

    global _INSTALLED
    if _INSTALLED:
        return
    base_factory = logging.getLogRecordFactory()

    def factory(*args: object, **kwargs: object) -> logging.LogRecord:
        record = base_factory(*args, **kwargs)
        original = record.getMessage

        def safe_message() -> str:
            if _in_format(record):
                # Handler.format の中: 整形済みの行全体を 1 回だけマスクする（二重にマスクしない）
                return original()
            cached = getattr(record, _CACHE, None)
            if cached is not None and cached[0] is record.msg and cached[1] is record.args:
                return str(cached[2])
            try:
                masked = redact_text(original())
            except Exception:  # フォーマット失敗時も素の msg を伏せる
                masked = redact_text(str(record.msg))
            setattr(record, _CACHE, (record.msg, record.args, masked))
            return masked

        record.getMessage = safe_message  # type: ignore[method-assign]
        return record

    logging.setLogRecordFactory(factory)

    base_format = logging.Handler.format

    def safe_format(self: logging.Handler, record: logging.LogRecord) -> str:
        ids: set[int] | None = getattr(_formatting, "ids", None)
        if ids is None:
            ids = _formatting.ids = set()
        nested = id(record) in ids
        ids.add(id(record))
        try:
            # 長い引数・本文は整形の前に切り詰めて伏せる（N2。マスクは省かない）
            msg, args = record.msg, record.args
            capped_msg, capped_args = _capped(msg, args)
            swapped = capped_msg is not msg or capped_args is not args
            if swapped:
                record.msg, record.args = capped_msg, capped_args
            try:
                line = base_format(self, record)
            finally:
                if swapped:
                    record.msg, record.args = msg, args
            return redact_text(line)
        except Exception:  # 整形・マスクに失敗しても素の文字列は出さない
            return _UNFORMATTABLE
        finally:
            if not nested:
                ids.discard(id(record))
                # Formatter.format がレコードに残す素の値を、マスクした値に置き換える
                # （本文をもう一度マスクしない: 覚えたマスク済みの本文があればそれを使い、
                # 無ければ消す。record.message は Formatter.format が毎回作り直す）
                cached = record.__dict__.get(_CACHE)
                if "message" in record.__dict__:
                    if cached is not None and cached[0] is record.msg and cached[1] is record.args:
                        record.message = str(cached[2])
                    else:
                        del record.__dict__["message"]
                # traceback の文字列のキャッシュも消す
                # （次のハンドラは exc_info から作り直し、行ごとマスクする）
                record.exc_text = None

    logging.Handler.format = safe_format  # type: ignore[method-assign]

    base_exc = logging.Formatter.formatException
    base_stack = logging.Formatter.formatStack

    def safe_exception(self: logging.Formatter, ei: Any) -> str:
        text = base_exc(self, ei)
        if _formatting_any():  # Handler.format の中: 整形済みの行全体を 1 回だけマスクする
            return text
        try:
            return redact_text(text)
        except Exception:
            return _UNFORMATTABLE

    def safe_stack(self: logging.Formatter, stack_info: str) -> str:
        text = base_stack(self, stack_info)
        if _formatting_any():
            return text
        try:
            return redact_text(text)
        except Exception:
            return _UNFORMATTABLE

    logging.Formatter.formatException = safe_exception  # type: ignore[method-assign]
    logging.Formatter.formatStack = safe_stack  # type: ignore[method-assign]
    logging.Handler.handleError = _handle_error  # type: ignore[method-assign]
    sys.excepthook = _excepthook
    threading.excepthook = _thread_excepthook
    sys.unraisablehook = _unraisablehook
    warnings.showwarning = _show_warning  # warnings.warn の出力も同じマスクを通す
    _INSTALLED = True
