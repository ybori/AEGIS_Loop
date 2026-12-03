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
"""

from __future__ import annotations

import logging

from aegis_core.redaction import redact_text

_INSTALLED = False
_UNFORMATTABLE = "[REDACTED:log_format_error]"


def install_log_redaction() -> None:
    """LogRecord ファクトリを差し替えて、全ログ出力をマスクする（冪等）。"""

    global _INSTALLED
    if _INSTALLED:
        return
    base_factory = logging.getLogRecordFactory()

    def factory(*args: object, **kwargs: object) -> logging.LogRecord:
        record = base_factory(*args, **kwargs)
        original = record.getMessage

        def safe_message() -> str:
            try:
                return redact_text(original())
            except Exception:  # フォーマット失敗時も素の msg を伏せる
                return redact_text(str(record.msg))

        record.getMessage = safe_message  # type: ignore[method-assign]
        return record

    logging.setLogRecordFactory(factory)

    base_format = logging.Handler.format

    def safe_format(self: logging.Handler, record: logging.LogRecord) -> str:
        try:
            return redact_text(base_format(self, record))
        except Exception:  # 整形・マスクに失敗しても素の文字列は出さない
            return _UNFORMATTABLE

    logging.Handler.format = safe_format  # type: ignore[method-assign]
    _INSTALLED = True
