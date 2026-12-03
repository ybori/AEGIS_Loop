"""検査器が黙って飛ばしたファイルの突き合わせ（AL-085 / FR05 FR06 NFR01）。

検査器は、既定の除外・大きさの上限などでファイルを検査しなくても、エラーを出さずに成功を返す
ことがある。スナップショット内の検査すべきファイルと、検査器が「検査した」と報告したファイルを
突き合わせ、欠けを理由ごとの件数にする（検査不能を合格にしない）。Opengrep（ADR-019）・
Bandit（ADR-017）の既存の突き合わせと、Semgrep の突き合わせが共通に使う。

- 検査すべきファイルは os.walk で集める。シンボリックリンクは辿らず数えない（スナップショットの
  書き出しでも書き出さない）。
- 理由は固定の語だけ（パス・対象由来の文字列を含めない）。監査とレポートにそのまま使う。
- 理由の判定は推定である（検査器は飛ばした理由を出力しない）。既定の除外の名前と大きさの上限は、
  固定版のイメージで実測した値（docs/evidence/AL-085-semgrep-skips.md §2）。
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from pathlib import Path

REASON_DEFAULT_IGNORE = "excluded_by_default"
REASON_TOO_LARGE = "too_large"
REASON_OTHER = "other"
# AL-092: Gitleaks が名前で圧縮ファイルと見なして開かない／先頭の内容で binary と見なして飛ばす／
# 最上位の制御ファイル（.gitleaksignore・.gitleaks.toml）が結果を変えうる
REASON_ARCHIVE = "archive"
REASON_BINARY = "binary"
REASON_CONTROL_FILE = "control_file"
# AL-092: Trivy が読まない名前の依存定義（requirements-dev.txt 等）／読む名前なのに Results に出ない
REASON_UNSUPPORTED_NAME = "unsupported_name"
REASON_NOT_PARSED = "not_parsed"
# AL-099（AL-094 F3・F4・I5・I6）
# Gitleaks: 読み込みの区切りが行の途中に来る（区切りをまたぐ秘密値を検出しない）
REASON_LONG_LINE = "long_line"
# Gitleaks: UTF-16・UTF-32 のテキスト（ASCII の規則が当たらない）
REASON_WIDE_ENCODING = "wide_encoding"
# Trivy: requirements の -r・-c（--requirement・--constraint）の先を読まない
REASON_INCLUDE_NOT_FOLLOWED = "include_not_followed"
# Semgrep: Python のコードだが Python の対象と見なされない名前（.pyw・.py3・.PY・シバンのみ等）
REASON_NONSTANDARD_PYTHON_NAME = "nonstandard_python_name"
# AL-121（G6-F1・G7-F7）Gitleaks: 検査器の制御ファイルの名前（どの階層でも・正規化の後の名前でも）
# のため、スナップショットに書き出さなかった（＝秘密情報を検査していない）ファイル
REASON_WITHHELD_CONTROL_FILE = "withheld_control_file"
# AL-121（G6-F3）Trivy: 依存を定義しているが、Trivy が読むロックファイルが同じディレクトリに無い
# ファイル（pyproject.toml・setup.py・setup.cfg・Pipfile・package.json 等。
# Trivy は単独では読まない）
REASON_NO_LOCKFILE = "no_lockfile"
# AL-121 再レビュー（R4-N2）Trivy: Trivy が読んだ requirements.txt の中で、版を == で固定していない
# ため照合されない依存の指定（範囲・URL・VCS・-e 等。件数は指定の数）
REASON_UNPINNED_DEPENDENCY = "unpinned_dependency"
# AL-121 再レビュー（R4-N2）Trivy: 固定の引数（--include-dev-deps なし）では、ロックファイルに
# あっても照合しない開発用等の依存（devDependencies・require-dev・dev グループ等）がある定義
REASON_DEV_DEPENDENCY = "dev_dependency"
# AL-121 再々レビュー（N1）Trivy: 読んでも SBOM にだけ使い、脆弱性と照合しない形式の依存定義
# （conda の environment.yml・environment.yaml。Trivy 0.76.2 で実測）
REASON_SBOM_ONLY = "sbom_only"
# AL-121 再々レビュー（N2・N3）Trivy: 読んだが、全ての依存が照合されたかを確かめられない依存定義
# （pip と行がずれる requirements.txt・変数の版や親の POM のある pom.xml・ローカルの replace の
# ある go.mod 等。件数はファイルの数）
REASON_UNVERIFIED_MANIFEST = "unverified_manifest"
REASONS: tuple[str, ...] = (
    REASON_DEFAULT_IGNORE,
    REASON_TOO_LARGE,
    REASON_OTHER,
    REASON_ARCHIVE,
    REASON_BINARY,
    REASON_CONTROL_FILE,
    REASON_UNSUPPORTED_NAME,
    REASON_NOT_PARSED,
    REASON_LONG_LINE,
    REASON_WIDE_ENCODING,
    REASON_INCLUDE_NOT_FOLLOWED,
    REASON_NONSTANDARD_PYTHON_NAME,
    REASON_WITHHELD_CONTROL_FILE,
    REASON_NO_LOCKFILE,
    REASON_UNPINNED_DEPENDENCY,
    REASON_DEV_DEPENDENCY,
    REASON_SBOM_ONLY,
    REASON_UNVERIFIED_MANIFEST,
)

# Semgrep 1.187.0（固定イメージ）が既定で検査しないディレクトリ名（どの深さでも。
# 大文字小文字を区別）。対象に .semgrepignore が無いときの組み込みの除外。
# 実測: docs/evidence/AL-085-semgrep-skips.md §2。ADR-030 案 C で AEGIS は引数でこれを
# 無効にしている（分類には使わない）。版を上げるときに既定の除外が変わっていないかを
# 再実測するための記録として残す。
SEMGREP_DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".env",
        ".git",
        ".hg",
        ".npm",
        ".svn",
        ".tox",
        ".venv",
        ".yarn",
        "build",
        "dist",
        "node_modules",
        "test",
        "tests",
        "vendor",
    }
)
# Semgrep の --max-target-bytes（既定と同じ値を AEGIS が明示する）。これを超える
# （> 1,000,000 バイト）ファイルは検査されない（実測）
SEMGREP_MAX_TARGET_BYTES = 1_000_000


def target_files(root: Path, suffixes: tuple[str, ...]) -> dict[str, int]:
    """スナップショット内の検査すべきファイル（相対パス → バイト数）。リンクは辿らない。"""

    found: dict[str, int] = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = Path(dirpath) / name
            if name.endswith(suffixes) and p.is_file() and not p.is_symlink():
                found[p.relative_to(root).as_posix()] = p.stat().st_size
    return found


def snapshot_files(root: Path) -> dict[str, int]:
    """スナップショット内の全ての通常ファイル（相対パス → バイト数）。リンクは辿らない。

    AL-092（Gitleaks・Trivy の突き合わせ）で使う。
    """

    return target_files(root, ("",))


def classify_unscanned(
    missing: Mapping[str, int],
    *,
    ignored_dirs: frozenset[str],
    max_bytes: int | None,
) -> dict[str, int]:
    """検査されなかったファイル（相対パス → バイト数）を理由ごとに数える。

    既定の除外（パスのディレクトリ部分のどれかが ignored_dirs の名前）を先に判定し、
    次に大きさの上限（max_bytes を超える）、どちらでもなければ other。
    """

    counts: dict[str, int] = {}
    for rel, size in missing.items():
        dirs = rel.split("/")[:-1]
        if any(d in ignored_dirs for d in dirs):
            reason = REASON_DEFAULT_IGNORE
        elif max_bytes is not None and size > max_bytes:
            reason = REASON_TOO_LARGE
        else:
            reason = REASON_OTHER
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def unscanned(expected: Mapping[str, int], scanned: Iterable[str]) -> dict[str, int]:
    """検査すべきファイルのうち、検査したと報告されなかったもの。"""

    seen = set(scanned)
    return {rel: size for rel, size in expected.items() if rel not in seen}


def as_gaps(counts: Mapping[str, int]) -> tuple[tuple[str, int], ...]:
    """ScannerResult.coverage_gaps の形（理由の固定順、0 件は除く）。"""

    known = [(r, counts.get(r, 0)) for r in REASONS]
    extra = sorted((r, n) for r, n in counts.items() if r not in REASONS)
    return tuple((r, n) for r, n in [*known, *extra] if n > 0)


def gap_note(scanner: str, counts: Mapping[str, int]) -> str:
    """欠けの注記（固定の書式。理由ごとの件数）。"""

    gaps = as_gaps(counts)
    total = sum(n for _, n in gaps)
    detail = ", ".join(f"{r}={n}" for r, n in gaps)
    return f"{total} target files were not scanned by {scanner} ({detail})"
