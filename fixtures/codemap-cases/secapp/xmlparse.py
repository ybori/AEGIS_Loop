"""古い環境向けの代替 import（try/except ImportError）の後に XML を構文解析する（AL-062）。"""

try:
    from xml.etree import cElementTree as ElementTree
except ImportError:
    try:
        from xml.etree import ElementTree
    except ImportError:
        from elementtree import ElementTree  # 最後の別名は一覧に無い古いパッケージ


def envelope_from_string(text):
    return ElementTree.fromstring(text)  # MARK:xml-fallback


def tag_of(element):
    return ElementTree.tostring(element)  # MARK:xml-tostring
