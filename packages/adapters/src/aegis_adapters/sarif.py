"""外部の検出結果の取り込み / SARIF 2.1.0（AL-044 / ADR-020 §2, FR04, FR05, NFR01）。

外部の検査ツール・人のレビュー・AI が出した SARIF を、信頼しないデータとして共通契約
（Observation / ScannerResult）へ変換する。この関数群は純粋（I/O なし）で、JSON の復号・本文の
大きさ・入れ子の深さの上限は API 層で先に検査する。

方針:
- URL を取得しない・コードを実行しない。`snippet`・`contextRegion`・`fixes`・`codeFlows`・
  `threadFlows`・`attachments`・`graphs`・`webRequest`/`webResponse` は読まない（保存もしない）。
- パスは `physicalLocation.artifactLocation.uri`（または `artifacts[index]`）だけを使う。
  相対参照か `file:` のみ受け付け、他のスキームは拒否する。percent-decoding は 1 回だけ行い、
  制御文字・`..` による外部参照・絶対パスを拒否する。絶対の `file:` URI は、その run の
  `originalUriBaseIds` に書かれた絶対の `file:` 基準の配下にあるときだけ、基準からの相対にする。
  `uriBaseId` 自体は無視する（相対参照はリポジトリ直下からとみなす）。
- 要約は `message.text`（無ければルールの `shortDescription.text`）を 1 行に畳み、
  200 文字以下かつ秘密情報の除去で変化しない場合だけ使う。それ以外は固定文に置き換える
  （取り込み全体は失敗させない）。
- ルール ID は安全な文字（英数字と ``._/@+-``、120 文字以下）に限る。それ以外と、
  既知の秘密の形・識別子の形でない高エントロピーの塊を含むもの（AL-059）は
  ハッシュ形（``rule-<sha256 先頭 32 桁>``）にする。
- 指紋の位置は (ルール, 正規化パス, 行)。同じ取り込みの中の完全な重複は 1 件にまとめる。
- 出力の順序は入力の順序に依らず決定的（パス・行・ルール順）。
- 取り込み元の名前（AL-065 / 脅威モデル §8 G5）: 製品内部の経路が使う名前
  （``INTERNAL_SOURCE_NAMES``）と製品を名乗る名前は予約名（``RESERVED_SOURCE_NAMES``）。
  似た表記も含めて ``reserved_source_match`` で判定し、外部の取り込み（API）では拒否する
  （判定は aegis_api 側）。外部の指摘の確度は ``cap_external_confidence`` で medium 止まりに
  する。この解析関数自体は文書の値をそのまま返す（どちらの経路でも使うため）。
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final
from urllib.parse import unquote_to_bytes

from aegis_core.redaction import high_entropy_tokens, redact_text
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult, normalize_path
from aegis_core.states import Confidence, ScannerRunStatus, Severity

from .base import validate_result

SARIF_VERSION = "2.1.0"
MAX_RUNS = 50
MAX_RESULTS = 20_000
MAX_SUMMARY = 200
MAX_RULE_ID = 120
MAX_URI = 4096
MAX_LINE = 10_000_000
FIXED_SUMMARY = "external tool finding"
NAMESPACE_PREFIX = "external:"
SOURCE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_RULE_ID_OK = re.compile(rf"^[A-Za-z0-9._/@+-]{{1,{MAX_RULE_ID}}}$")
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_REDACTED_KIND = re.compile(r"\[REDACTED:([a-z_]+)\]")
# AL-059: 高エントロピー判定された塊のうち、識別子の形として許す部分
_ID_PART = re.compile(r"^(?:[a-z]+[0-9]*|[A-Z]+[0-9]*|[A-Z][a-z]+[0-9]*|[0-9]+)$")
_MAX_ID_PART = 20
_CWE = re.compile(r"(?i)\bcwe[-_/ :]?0*(\d{1,5})\b")

_LEVEL: Mapping[str, Severity] = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}

_PRECISION: Mapping[str, Confidence] = {
    "very-high": Confidence.HIGH,
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
}

# CWE → 02-design §11.1 の分類。優先順は input > secrets > config（決定的にするため）。
_CWE_INPUT = frozenset({22, 77, 78, 79, 89})
_CWE_SECRETS = frozenset({259, 327, 328, 798})
_CWE_CONFIG = frozenset({16, 489})

# 結果ではなく「問題なし」「対象外」を表す kind（SARIF §3.27.9）。指摘として取り込まない。
_NON_FAILURE_KINDS = frozenset({"pass", "notApplicable", "informational"})


class SarifError(ValueError):
    """文書全体として受け付けられない（形式違反・上限超過）。"""


@dataclass(frozen=True)
class SarifParse:
    """解析結果。観測は決定的な順序。件数はすべて結果（result）単位。"""

    observations: tuple[Observation, ...]
    total_results: int
    dropped_invalid: int
    skipped_non_failure: int
    merged_duplicates: int
    summarized_fixed: int


def namespace_for(source_name: str) -> str:
    # fullmatch: `$` は末尾の改行の前でも一致するため（"ext\n" を通さない）
    if not SOURCE_NAME.fullmatch(source_name):
        raise SarifError("invalid source name")
    return NAMESPACE_PREFIX + source_name


# --- 取り込み元の名前の予約（AL-065 / 脅威モデル §8 G5） -----------------------------

# 製品内部の経路が SARIF を書き出すときの取り込み元の名前。内部専用の取り込み経路だけが使える。
#   active-test: 能動検査の確認済み所見（active_sarif.SOURCE_NAME。精度 high・重大度はクラス相当）
#   ai-audit:    AI 監査の未検証の仮説（audit_sarif.SOURCE_NAME。精度 low・warning 止まり）
INTERNAL_SOURCE_NAMES: Final = frozenset({"active-test", "ai-audit"})
# 予約名。内部の名前に加え、内蔵の検査の出どころ（"aegis"）を名乗る名前は誰も取り込めない。
RESERVED_SOURCE_NAMES: Final = INTERNAL_SOURCE_NAMES | frozenset({"aegis"})
# 外部の取り込みの確度の上限。AEGIS が確かめていない指摘は「high」を名乗れない。
EXTERNAL_MAX_CONFIDENCE: Final = Confidence.MEDIUM

_CONFIDENCE_ORDER: Final = {
    Confidence.UNKNOWN: 0,
    Confidence.LOW: 1,
    Confidence.MEDIUM: 2,
    Confidence.HIGH: 3,
}


def source_name_skeleton(name: str) -> str:
    """名前の骨格: NFKC で正規化し、casefold し、英数字以外（区切り・空白・記号）をすべて除く。

    例: ``" Active_Test.v2 "`` → ``"activetestv2"``、全角の ``"ＡＩ．ａｕｄｉｔ"`` → ``"aiaudit"``。
    """

    folded = unicodedata.normalize("NFKC", name).casefold()
    return "".join(ch for ch in folded if ch.isascii() and ch.isalnum())


_RESERVED_SKELETONS: Final = tuple(
    sorted(((source_name_skeleton(n), n) for n in RESERVED_SOURCE_NAMES), key=lambda p: -len(p[0]))
)


def reserved_source_match(name: str) -> str | None:
    """予約名（またはその似た表記）なら、該当する予約名を返す。そうでなければ None。

    規則: 名前の骨格（``source_name_skeleton``）が予約名の骨格で始まれば予約名とみなす。
    大文字小文字・前後の空白・区切り（``-`` ``_`` ``.`` 空白）の違い・区切りの有無・全角、および
    予約名に続けて版や接尾辞を付けたもの（``active-test.v2``）を同じ名前として扱う。
    骨格が空の名前（英数字を含まない）は予約名ではない（形式検査で別途拒否される）。
    """

    skeleton = source_name_skeleton(name)
    if not skeleton:
        return None
    for reserved_skeleton, reserved in _RESERVED_SKELETONS:
        if skeleton.startswith(reserved_skeleton):
            return reserved
    return None


def is_reserved_source_name(name: str) -> bool:
    return reserved_source_match(name) is not None


def cap_external_confidence(obs: Observation) -> Observation:
    """外部の指摘の確度を上限（medium）までに抑える。確度以外（重大度・指紋の材料）は変えない。"""

    if _CONFIDENCE_ORDER[obs.confidence] <= _CONFIDENCE_ORDER[EXTERNAL_MAX_CONFIDENCE]:
        return obs
    return replace(obs, confidence=EXTERNAL_MAX_CONFIDENCE)


# --- 小道具 ---------------------------------------------------------------------------


def _map(value: object) -> Mapping[str, object]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> Sequence[object]:
    return value if isinstance(value, list) else ()


def _str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _int(value: object) -> int | None:
    # bool は int の派生だが受け付けない
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _has_control(s: str) -> bool:
    return any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in s)


# --- ルール ---------------------------------------------------------------------------


def _identifier_like(token: str) -> bool:
    """高エントロピー判定された塊が「単語を区切った識別子」の形か（AL-059）。

    ``-`` ``_`` ``/`` で区切った各部分が 20 文字以下で、英小文字の語・英大文字の語・
    先頭だけ大文字の語（いずれも末尾にだけ数字可）・数字だけ、のどれかなら識別子とみなす
    （例 ``dangerous-subprocess-use-audit``、``CKV_AWS_20``）。大小混在・数字が途中に入る部分
    （例 ``x9Kq2``）や長い一続きの部分は秘密らしいとみなす。
    """

    parts = re.split(r"[-_/]", token)
    return all(
        p == "" or (len(p) <= _MAX_ID_PART and _ID_PART.fullmatch(p) is not None) for p in parts
    )


def safe_rule_id(raw: str) -> str:
    """ルール ID を安全な文字集合に限る。合わない・秘密らしいものはハッシュ形にする。

    秘密らしいもの: 既知の秘密の形を含む、または高エントロピー判定された塊が識別子の形でない
    （AL-059: 例 ``x9Kq2LmP7vRt4ZsW8yNb3HcJ6dFg1QeA``）。置き換え後は ``rule-<sha256 先頭 32 桁>``
    で、同じ入力からは常に同じ値になる（指紋・重複統合が決定的）。
    """

    # AL-080 L4: fullmatch（`$` は末尾の改行の前でも一致し、"abc\n" を通していた）
    if _RULE_ID_OK.fullmatch(raw):
        kinds = set(_REDACTED_KIND.findall(redact_text(raw)))
        # 既知の秘密の形は許さない。高エントロピー判定は、識別子の形の塊だけ許す
        if not (kinds - {"high_entropy"}) and all(
            _identifier_like(t) for t in high_entropy_tokens(raw)
        ):
            return raw
    digest = hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()
    return "rule-" + digest[:32]


def _rules_by_id(rules: Sequence[object]) -> dict[str, Mapping[str, object]]:
    """driver.rules を id で引けるようにする（同じ id は最初のものを使う）。"""

    by_id: dict[str, Mapping[str, object]] = {}
    for item in rules:
        rule = _map(item)
        rid = _str(rule.get("id"))
        if rid and rid not in by_id:
            by_id[rid] = rule
    return by_id


def _rule_object(
    result: Mapping[str, object],
    rules: Sequence[object],
    by_id: Mapping[str, Mapping[str, object]],
) -> Mapping[str, object]:
    """結果が指すルール定義。ruleIndex（rule.index）を優先し、無ければ ruleId（rule.id）で引く。"""

    rule_ref = _map(result.get("rule"))
    index = _int(result.get("ruleIndex"))
    if index is None:
        index = _int(rule_ref.get("index"))
    if index is not None and 0 <= index < len(rules):
        return _map(rules[index])
    for candidate in (result.get("ruleId"), rule_ref.get("id")):
        s = _str(candidate)
        if s and s in by_id:
            return by_id[s]
    return {}


def _raw_rule_id(result: Mapping[str, object], rule: Mapping[str, object]) -> str | None:
    for candidate in (
        result.get("ruleId"),
        _map(result.get("rule")).get("id"),
        rule.get("id"),
    ):
        s = _str(candidate)
        if s:
            return s
    return None


# --- 重大度・確度・分類 ----------------------------------------------------------------


def _security_severity(*props: Mapping[str, object]) -> Severity | None:
    for p in props:
        raw = p.get("security-severity")
        if isinstance(raw, bool):
            continue
        if isinstance(raw, int | float):
            value = float(raw)
        elif isinstance(raw, str) and len(raw) <= 16:
            try:
                value = float(raw.strip())
            except ValueError:
                continue
        else:
            continue
        if not math.isfinite(value) or not 0.0 <= value <= 10.0:
            continue
        if value >= 9.0:
            return Severity.CRITICAL
        if value >= 7.0:
            return Severity.HIGH
        if value >= 4.0:
            return Severity.MEDIUM
        return Severity.LOW
    return None


def _severity(result: Mapping[str, object], rule: Mapping[str, object]) -> Severity:
    sec = _security_severity(_map(result.get("properties")), _map(rule.get("properties")))
    if sec is not None:
        return sec
    level = _str(result.get("level"))
    if level is None:
        level = _str(_map(rule.get("defaultConfiguration")).get("level"))
    # SARIF の既定は warning（§3.27.10）
    return _LEVEL.get(level if level is not None else "warning", Severity.UNKNOWN)


def _confidence(rule: Mapping[str, object]) -> Confidence:
    precision = _str(_map(rule.get("properties")).get("precision"))
    return _PRECISION.get((precision or "").lower(), Confidence.UNKNOWN)


def _cwe_numbers(result: Mapping[str, object], rule: Mapping[str, object]) -> set[int]:
    texts: list[str] = []
    for props in (_map(result.get("properties")), _map(rule.get("properties"))):
        for tag in _list(props.get("tags"))[:100]:
            s = _str(tag)
            if s is not None and len(s) <= 300:
                texts.append(s)
        cwe = props.get("cwe")
        for item in (cwe if isinstance(cwe, list) else [cwe])[:100]:
            s = _str(item)
            if s is not None and len(s) <= 300:
                texts.append(s)
    for taxon in _list(result.get("taxa"))[:100]:
        s = _str(_map(taxon).get("id"))
        component = _str(_map(_map(taxon).get("toolComponent")).get("name")) or ""
        if s is not None and len(s) <= 300:
            texts.append(s if component.upper() != "CWE" else "CWE-" + s)
    for rel in _list(rule.get("relationships"))[:100]:
        target = _map(_map(rel).get("target"))
        s = _str(target.get("id"))
        component = _str(_map(target.get("toolComponent")).get("name")) or ""
        if s is not None and len(s) <= 300:
            texts.append(s if component.upper() != "CWE" else "CWE-" + s)
    found: set[int] = set()
    for t in texts:
        for m in _CWE.finditer(t):
            found.add(int(m.group(1)))
    return found


def _category(result: Mapping[str, object], rule: Mapping[str, object]) -> Category:
    cwes = _cwe_numbers(result, rule)
    if cwes & _CWE_INPUT:
        return Category.INPUT
    if cwes & _CWE_SECRETS:
        return Category.SECRETS
    if cwes & _CWE_CONFIG:
        return Category.CONFIG
    return Category.OTHER


# --- 要約 -----------------------------------------------------------------------------


def safe_summary(raw: str | None) -> tuple[str, bool]:
    """(要約, 固定文に置き換えたか)。1 行・200 文字以下・除去で変化しないものだけ使う。"""

    if raw is None or len(raw) > MAX_SUMMARY * 8:
        return FIXED_SUMMARY, True
    collapsed = " ".join(raw.split())
    if not collapsed or len(collapsed) > MAX_SUMMARY or _has_control(collapsed):
        return FIXED_SUMMARY, True
    if redact_text(collapsed) != collapsed:
        return FIXED_SUMMARY, True
    return collapsed, False


def _message_text(result: Mapping[str, object], rule: Mapping[str, object]) -> str | None:
    text = _str(_map(result.get("message")).get("text"))
    if text:
        return text
    return _str(_map(rule.get("shortDescription")).get("text"))


# --- パス -----------------------------------------------------------------------------


def _decode(uri: str) -> str | None:
    """percent-decoding を 1 回。UTF-8 として不正・制御文字を含むものは None。"""

    try:
        decoded = unquote_to_bytes(uri).decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _has_control(decoded):
        return None
    return decoded


def _file_uri_path(uri: str) -> str | None:
    """``file:`` URI のパス部分（絶対）。ホスト付き（localhost 以外）は None。"""

    rest = uri[len("file:") :]
    if rest.startswith("//"):
        rest = rest[2:]
        host, slash, path = rest.partition("/")
        if host.lower() not in ("", "localhost") or not slash:
            return None
        rest = "/" + path
    if not rest.startswith("/"):
        return None  # file:relative のような曖昧な形は受け付けない
    return rest


def _base_roots(run: Mapping[str, object]) -> tuple[str, ...]:
    """run.originalUriBaseIds の絶対 file: 基準（デコード済み、末尾 / 付き）。"""

    roots: list[str] = []
    bases = _map(run.get("originalUriBaseIds"))
    for _, value in sorted(bases.items())[:50]:
        raw = _str(_map(value).get("uri"))
        if raw is None or len(raw) > MAX_URI or "?" in raw or "#" in raw:
            continue
        m = _SCHEME.match(raw)
        if m is None or m.group(1).lower() != "file":
            continue
        decoded = _decode(raw)
        path = _file_uri_path(decoded) if decoded is not None else None
        if path is None or "\\" in path:
            continue
        root = path if path.endswith("/") else path + "/"
        if "/../" in root or "/./" in root:
            continue
        roots.append(root)
    # 長い（より具体的な）基準を先に試す
    return tuple(sorted(set(roots), key=lambda r: (-len(r), r)))


def safe_relative_path(uri: object, roots: Sequence[str] = ()) -> str | None:
    """SARIF の URI をリポジトリ相対の正規化パスにする。受け付けられなければ None。"""

    if not isinstance(uri, str) or not uri or len(uri) > MAX_URI:
        return None
    if "?" in uri or "#" in uri or _has_control(uri):
        return None
    m = _SCHEME.match(uri)
    if m is not None and m.group(1).lower() != "file":
        return None  # http(s)・data・C: などは拒否
    decoded = _decode(uri)
    if decoded is None or "\\" in decoded:
        return None
    if m is not None:
        absolute = _file_uri_path(decoded)
        if absolute is None:
            return None
    elif decoded.startswith("/"):
        absolute = decoded
    else:
        absolute = None
    if absolute is not None:
        rel = None
        for root in roots:
            if absolute.startswith(root):
                rel = absolute[len(root) :]
                break
        if rel is None:
            return None  # 基準の外の絶対パス（例 file:///etc/passwd）
        candidate = rel
    else:
        candidate = decoded
    # 正規化の前に、親参照で上がる要素があれば拒否（a/../b のような畳み込みも認めない）
    if any(part == ".." for part in candidate.split("/")):
        return None
    try:
        norm = normalize_path(candidate)
    except ValueError:
        return None
    if norm in ("", ".") or norm.startswith("/") or ".git" in norm.split("/"):
        return None
    return norm


def _location_uri(result: Mapping[str, object], run: Mapping[str, object]) -> object:
    locations = _list(result.get("locations"))
    if not locations:
        return None
    physical = _map(_map(locations[0]).get("physicalLocation"))
    artifact = _map(physical.get("artifactLocation"))
    uri = artifact.get("uri")
    if uri is None:
        index = _int(artifact.get("index"))
        artifacts = _list(run.get("artifacts"))
        if index is not None and 0 <= index < len(artifacts):
            uri = _map(_map(artifacts[index]).get("location")).get("uri")
    return uri


def _start_line(result: Mapping[str, object]) -> int | None:
    locations = _list(result.get("locations"))
    if not locations:
        return None
    region = _map(_map(_map(locations[0]).get("physicalLocation")).get("region"))
    # snippet / contextRegion は参照しない
    line = _int(region.get("startLine"))
    if line is None or not 1 <= line <= MAX_LINE:
        return None
    return line


def evidence_digest(tool: str, rule_id: str, rel: str, line: int | None) -> str:
    """(ツール, ルール, パス, 行) の sha256。原文・コード片は含めない。"""

    material = "\x1f".join(["sarif", tool, rule_id, rel, "" if line is None else str(line)])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


# --- 本体 -----------------------------------------------------------------------------


def parse_sarif(doc: object, *, source_name: str) -> SarifParse:
    """SARIF 2.1.0 文書（復号済み）を観測に変換する。文書全体が不正なら SarifError。"""

    namespace_for(source_name)  # 取り込み元の名前の検証
    if not isinstance(doc, dict):
        raise SarifError("sarif must be a JSON object")
    if doc.get("version") != SARIF_VERSION:
        raise SarifError("unsupported sarif version (2.1.0 only)")
    runs = doc.get("runs")
    if not isinstance(runs, list):
        raise SarifError("sarif.runs must be an array")
    if len(runs) > MAX_RUNS:
        raise SarifError(f"too many runs (> {MAX_RUNS})")
    total = 0
    for run in runs:
        if not isinstance(run, dict):
            raise SarifError("sarif.runs[] must be objects")
        results = run.get("results", [])
        if results is None:
            results = []
        if not isinstance(results, list):
            raise SarifError("sarif.runs[].results must be an array")
        total += len(results)
        if total > MAX_RESULTS:
            raise SarifError(f"too many results (> {MAX_RESULTS})")

    dropped = skipped = merged = fixed = 0
    by_key: dict[tuple[str, str, int | None], Observation] = {}
    for run in runs:
        driver = _map(_map(run.get("tool")).get("driver"))
        rules = _list(driver.get("rules"))
        rules_by_id = _rules_by_id(rules)
        roots = _base_roots(run)
        for item in _list(run.get("results")):
            result = _map(item)
            if not result:
                dropped += 1
                continue
            kind = _str(result.get("kind"))
            if kind in _NON_FAILURE_KINDS:
                skipped += 1
                continue
            rule = _rule_object(result, rules, rules_by_id)
            raw_id = _raw_rule_id(result, rule)
            rel = safe_relative_path(_location_uri(result, run), roots)
            if raw_id is None or rel is None:
                dropped += 1
                continue
            rule_id = safe_rule_id(raw_id)
            line = _start_line(result)
            summary, was_fixed = safe_summary(_message_text(result, rule))
            severity = _severity(result, rule)
            key = (rule_id, rel, line)
            obs = Observation(
                rule_id=rule_id,
                relative_path=rel,
                line=line,
                severity=severity,
                confidence=_confidence(rule),
                category=_category(result, rule),
                safe_summary=summary,
                evidence_digest=evidence_digest(source_name, rule_id, rel, line),
            )
            previous = by_key.get(key)
            if previous is not None:
                merged += 1
                obs = _merge(previous, obs)
            elif was_fixed:
                fixed += 1
            by_key[key] = obs
    ordered = tuple(
        sorted(
            by_key.values(),
            key=lambda o: (o.relative_path, o.line or 0, o.rule_id),
        )
    )
    return SarifParse(
        observations=ordered,
        total_results=total,
        dropped_invalid=dropped,
        skipped_non_failure=skipped,
        merged_duplicates=merged,
        summarized_fixed=fixed,
    )


_SEV_ORDER = {
    Severity.UNKNOWN: 0,
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}


def _merge(a: Observation, b: Observation) -> Observation:
    """同じ (ルール, パス, 行) の重複は、入力順に依らず決定的に 1 件にする。"""

    keep = (
        a
        if (_SEV_ORDER[a.severity], a.safe_summary)
        >= (
            _SEV_ORDER[b.severity],
            b.safe_summary,
        )
        else b
    )
    return keep


def build_result(
    source_name: str,
    observations: Sequence[Observation],
    *,
    partial: bool,
    document_digest: str,
) -> ScannerResult:
    """取り込み結果を共通契約にする。何かを捨てたときは PARTIAL（検査不能を合格にしない）。"""

    namespace = namespace_for(source_name)
    return validate_result(
        ScannerResult(
            scanner=namespace,
            kind=ScannerKind.STATIC,
            version="sarif-" + SARIF_VERSION,
            rule_namespace=namespace,
            status=ScannerRunStatus.PARTIAL if partial else ScannerRunStatus.SUCCESS,
            observations=tuple(observations),
            coverage="external SARIF findings (not verified by AEGIS)",
            rules_digest=document_digest,
        )
    )
