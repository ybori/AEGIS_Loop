"""動的に呼ばれる側。AL-088 の合成フィクスチャ。実行しない。"""

import os


def export_csv(payload):  # MARK:export-csv
    os.system("export " + payload)  # MARK:sink-export
