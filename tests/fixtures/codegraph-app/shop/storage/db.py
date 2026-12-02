"""束縛変数の SQL（名前ベースの流れでは区別できない例）。AL-088 の合成フィクスチャ。実行しない。"""

import sqlite3


def log_label(text):  # MARK:log-label
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("INSERT INTO log VALUES (?)", (text,))  # MARK:sink-sql
