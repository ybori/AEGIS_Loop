"""ログ出力に共通マスクを適用する（AL-010 / FR06、AL-030 F1 対応）。

ロガーやハンドラに Filter を付ける方式では、子ロガーから伝播したレコードや、
ハンドラ未設定時の logging.lastResort に適用されない（マスク漏れ）。
そこで LogRecord ファクトリを差し替え、全ロガー・全ハンドラが呼ぶ getMessage() の
結果をマスクする。これにより伝播・lastResort・後から追加されるハンドラ（uvicorn 等）でも
確実にマスクされる。
"""

from __future__ import annotations

import logging

from aegis_core.redaction import redact_text

_INSTALLED = False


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
    _INSTALLED = True
