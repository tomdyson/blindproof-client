from datetime import UTC, datetime
from pathlib import Path

import pytest

from blindproof import (
    SnapshotStore,
    capture_path,
    derive_subkeys,
    restore_snapshot,
)

_KEYS = derive_subkeys(bytes(range(32)))


def _setup(tmp_path: Path):
    ct_dir = tmp_path / "ciphertext"
    ct_dir.mkdir()
    store = SnapshotStore(tmp_path / "db.sqlite")
    return store, ct_dir


def test_restore_snapshot_returns_original_plaintext_bytes(tmp_path):
    store, ct_dir = _setup(tmp_path)
    md = tmp_path / "note.md"
    md.write_text("# Hi\n\nHello world.\n", encoding="utf-8")
    snap = capture_path(md, store, ct_dir, _KEYS, now=lambda: datetime(2026, 4, 21, tzinfo=UTC))

    restored = restore_snapshot(snap, ct_dir, _KEYS)

    assert restored == b"# Hi\n\nHello world.\n"
    store.close()


def test_restore_snapshot_fails_with_wrong_keys(tmp_path):
    store, ct_dir = _setup(tmp_path)
    md = tmp_path / "note.md"
    md.write_text("sensitive\n", encoding="utf-8")
    snap = capture_path(md, store, ct_dir, _KEYS, now=lambda: datetime(2026, 4, 21, tzinfo=UTC))

    wrong_keys = derive_subkeys(b"\xff" * 32)

    with pytest.raises(Exception):
        restore_snapshot(snap, ct_dir, wrong_keys)

    store.close()


def test_restore_snapshot_fails_if_ciphertext_file_missing(tmp_path):
    store, ct_dir = _setup(tmp_path)
    md = tmp_path / "note.md"
    md.write_text("sensitive\n", encoding="utf-8")
    snap = capture_path(md, store, ct_dir, _KEYS, now=lambda: datetime(2026, 4, 21, tzinfo=UTC))
    (ct_dir / f"{snap.ciphertext_ref}.bin").unlink()

    with pytest.raises(FileNotFoundError):
        restore_snapshot(snap, ct_dir, _KEYS)

    store.close()
