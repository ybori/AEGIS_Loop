"""AL-070 / ADR-025 §3: 暗号化形式 AEGISBK1 と鍵ファイルの単体試験（合成データのみ）。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from aegis_api import backup
from aegis_api.settings import load_settings

pytestmark = pytest.mark.safety

KEY = backup.BackupKey(bytes(range(32)))
OTHER = backup.BackupKey(bytes(range(1, 33)))
PLAIN = b"synthetic tar bytes " * 64


def _code(fn: object, *args: object) -> str:
    with pytest.raises(backup.BackupError) as e:
        fn(*args)  # type: ignore[operator]
    return e.value.code


def _key_code(path: Path, roots: tuple[Path, ...]) -> str:
    with pytest.raises(backup.BackupError) as e:
        backup.load_key_file(path, forbidden_roots=roots)
    return e.value.code


def test_roundtrip_and_layout() -> None:
    blob = backup.encrypt_archive(KEY, PLAIN)
    assert blob[:8] == b"AEGISBK1"
    assert len(blob) == backup.HEADER_BYTES + len(PLAIN) + backup.TAG_BYTES
    assert backup.HEADER_BYTES == 62
    h = backup.parse_header(blob)
    assert h.version == 1 and h.key_id == KEY.key_id_bytes
    assert backup.decrypt_archive(KEY, blob) == PLAIN
    assert PLAIN not in blob


def test_key_id_is_stable_and_not_the_key() -> None:
    assert KEY.key_id == backup.BackupKey(bytes(range(32))).key_id
    assert KEY.key_id != OTHER.key_id
    assert len(KEY.key_id) == 16
    assert KEY.key_id not in KEY.material.hex()
    assert KEY.material.hex() not in repr(KEY) and KEY.material.hex() not in str(KEY)


@pytest.mark.parametrize(
    ("offset", "code"),
    [
        (0, "bad_format"),  # マジック
        (8, "unknown_version"),  # 形式版
        (10, "wrong_key"),  # 鍵 ID
        (18, "decrypt_failed"),  # salt
        (50, "decrypt_failed"),  # ノンス
        (61, "decrypt_failed"),  # ノンス末尾
        (62, "decrypt_failed"),  # 本体先頭
        (-1, "decrypt_failed"),  # タグ
    ],
)
def test_any_bit_flip_is_rejected(offset: int, code: str) -> None:
    blob = bytearray(backup.encrypt_archive(KEY, PLAIN))
    blob[offset] ^= 0x80
    assert _code(backup.decrypt_archive, KEY, bytes(blob)) == code


def test_wrong_key_is_rejected_even_with_forged_key_id() -> None:
    blob = backup.encrypt_archive(KEY, PLAIN)
    assert _code(backup.decrypt_archive, OTHER, blob) == "wrong_key"
    forged = blob[:10] + OTHER.key_id_bytes + blob[18:]
    assert _code(backup.decrypt_archive, OTHER, forged) == "decrypt_failed"


@pytest.mark.parametrize("cut", [0, 1, 30, 61, 62, 77, -16, -1])
def test_truncated_file_is_rejected(cut: int) -> None:
    blob = backup.encrypt_archive(KEY, PLAIN)
    short = blob[:cut]
    assert _code(backup.decrypt_archive, KEY, short) in {"bad_format", "decrypt_failed"}


def test_appended_bytes_are_rejected() -> None:
    blob = backup.encrypt_archive(KEY, PLAIN)
    assert _code(backup.decrypt_archive, KEY, blob + b"\x00") == "decrypt_failed"


def test_header_swap_between_backups_is_rejected() -> None:
    a = backup.encrypt_archive(KEY, PLAIN)
    b = backup.encrypt_archive(KEY, PLAIN)
    assert a[:62] != b[:62]
    assert _code(backup.decrypt_archive, KEY, a[:62] + b[62:]) == "decrypt_failed"


def test_size_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backup, "MAX_PLAINTEXT_BYTES", 100)
    assert _code(backup.encrypt_archive, KEY, b"x" * 101) == "too_large"
    assert backup.decrypt_archive(KEY, backup.encrypt_archive(KEY, b"x" * 100)) == b"x" * 100


def test_key_file_generation_and_checks(tmp_path: Path) -> None:
    p = tmp_path / "k"
    key_id = backup.generate_key_file(p, forbidden_roots=())
    assert (os.stat(p).st_mode & 0o777) == 0o600
    raw = p.read_bytes()
    assert len(raw) == 65 and raw.endswith(b"\n")
    k = backup.load_key_file(p, forbidden_roots=())
    assert k.key_id == key_id
    other = tmp_path / "k2"
    assert backup.generate_key_file(other, forbidden_roots=()) != key_id  # 乱数


@pytest.mark.parametrize(
    "content",
    [b"", b"00" * 31 + b"\n", b"00" * 33, b"ZZ" * 32, b"00" * 32 + b"\n\n", b"AA" * 32],
)
def test_malformed_key_file_is_rejected(tmp_path: Path, content: bytes) -> None:
    p = tmp_path / "k"
    p.write_bytes(content)
    os.chmod(p, 0o600)
    assert _key_code(p, ()) == "bad_key"


def test_key_file_permissions_and_type(tmp_path: Path) -> None:
    p = tmp_path / "k"
    backup.generate_key_file(p, forbidden_roots=())
    for mode in (0o640, 0o604, 0o660):
        os.chmod(p, mode)
        assert _key_code(p, ()) == "key_permissions"
    os.chmod(p, 0o600)
    link = tmp_path / "link"
    link.symlink_to(p)
    assert _key_code(link, ()) == "key_not_regular"
    assert _key_code(tmp_path, ()) == "key_not_regular"
    assert _key_code(tmp_path / "missing", ()) == "key_missing"
    # 禁止ルートの中（リンク経由を含む）
    assert _key_code(p, (tmp_path,)) == "key_location"
    root_link = tmp_path.parent / f"{tmp_path.name}-alias"
    root_link.symlink_to(tmp_path)
    try:
        assert _key_code(root_link / "k", (tmp_path,)) == "key_location"
    finally:
        root_link.unlink()


def test_backup_key_path_setting(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    (data / "config.toml").write_text(f'backup_key_path = "{tmp_path / "keys" / "k"}"\n')
    assert load_settings(data).backup_key_path == tmp_path / "keys" / "k"
    (data / "config.toml").write_text('backup_key_path = "relative/k"\n')
    with pytest.raises(ValueError, match="absolute"):
        load_settings(data)
    (data / "config.toml").write_text(f'backup_key_path = "{data / "k"}"\n')
    with pytest.raises(ValueError, match="backup_key_path"):
        load_settings(data)
