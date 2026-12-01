import sqlite3


class Database:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:")

    def query(self, sql):
        cur = self.conn.cursor()
        return cur.execute(sql)  # MARK:wrap-execute
