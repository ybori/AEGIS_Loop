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
"""

from __future__ import annotations

import logging
import sys
import threading
import traceback
from types import TracebackType
from typing import Any

from aegis_core.redaction import redact_text

_INSTALLED = False
_UNFORMATTABLE = "[REDACTED:log_format_error]"
_CACHE = "_aegis_masked_message"
_formatting = threading.local()  # このスレッドで Handler.format が整形中のレコード（id の集合）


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


def install_log_redaction() -> None:
    """LogRecord ファクトリ・Handler.format・Formatter の traceback 整形・例外フックを差し替え、
    全ログ出力をマスクする。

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
            return redact_text(base_format(self, record))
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
    sys.excepthook = _excepthook
    threading.excepthook = _thread_excepthook
    sys.unraisablehook = _unraisablehook
    _INSTALLED = True
