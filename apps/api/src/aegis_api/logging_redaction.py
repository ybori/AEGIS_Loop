"""ログ出力に共通マスクを適用するフィルタ（AL-010 / FR06）。

ルートロガーに付け、全ハンドラのレコードのメッセージと引数をマスクする。
"""

from __future__ import annotations

import logging

from aegis_core.redaction import redact_text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            msg = str(record.msg)
        record.msg = redact_text(msg)
        record.args = ()
        return True


def install_log_redaction() -> None:
    root = logging.getLogger()
    if not any(isinstance(f, RedactingFilter) for f in root.filters):
        root.addFilter(RedactingFilter())
    # 既存ハンドラにも付ける（Filter は logger と handler の両方で効く）
    for h in root.handlers:
        if not any(isinstance(f, RedactingFilter) for f in h.filters):
            h.addFilter(RedactingFilter())
