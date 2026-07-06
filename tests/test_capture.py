import io
from datetime import UTC, datetime
from pathlib import Path

from docx import Document

from blindproof import (
    CapturedData,
    Snapshot,
    SnapshotStore,
    capture,
    capture_path,
    decrypt,
    derive_leaf_key,
    derive_subkeys,
    hmac_commit,
)

_MASTER = bytes(range(32))
_KEYS = derive_subkeys(_MASTER)


def test_capture_returns_captured_data_with_encrypted_snapshot():
    fixed_now = datetime(2026, 4, 21, 17, 30, tzinfo=UTC)
    raw = b"# Chapter One\n\nIt was a dark and stormy night.\n"

    result = capture(
        path=Path("/home/alice/novel/chapter1.md"),
        raw=raw,
        keys=_KEYS,
        now=lambda: fixed_now,
    )

    assert isinstance(result, CapturedData)
    snap = result.snapshot
    assert isinstance(snap, Snapshot)
    assert snap.captured_at == fixed_now
    assert snap.path == "/home/alice/novel/chapter1.md"
    assert snap.file_type == ".md"
    assert snap.word_count == 10
    assert len(snap.plaintext_hmac) == 32
    assert len(snap.nonce) == 12
    assert snap.ciphertext_size == len(result.ciphertext)
    # Snapshot must not hold plaintext — the whole point of Day 2
    assert not hasattr(snap, "plaintext")


def test_capture_ciphertext_round_trips_with_enc_key():
    raw = b"secret manuscript\n"

    result = capture(
        path=Path("/x/s.md"),
        raw=raw,
        keys=_KEYS,
        now=lambda: datetime(2026, 4, 21, tzinfo=UTC),
    )

    assert decrypt(_KEYS.enc_key, result.snapshot.nonce, result.ciphertext) == raw


def test_capture_hmac_under_per_leaf_key_differs_across_identical_content():
    """v2-per-leaf scheme: each snapshot's HMAC is computed under a key
    derived from its ciphertext_ref. Two snapshots of the *same* plaintext
    therefore have *different* HMACs — which is the privacy property the
    reveal-token flow relies on (revealing one leaf's key reveals only
    that leaf, not the rest of the chain)."""
    now = lambda: datetime(2026, 4, 21, tzinfo=UTC)  # noqa: E731

    a = capture(Path("/a.md"), b"same content\n", _KEYS, now).snapshot
    b = capture(Path("/b.md"), b"same content\n", _KEYS, now).snapshot

    assert a.plaintext_hmac != b.plaintext_hmac
    assert a.nonce != b.nonce
    assert a.ciphertext_ref != b.ciphertext_ref


def test_capture_hmac_is_recomputable_from_per_leaf_reveal_key():
    """The HMAC of a snapshot equals HMAC(derive_leaf_key(mac_key, ref),
    plaintext) — i.e. given the reveal key for a snapshot, a publisher
    can recompute the commitment from the manuscript text."""
    now = lambda: datetime(2026, 4, 21, tzinfo=UTC)  # noqa: E731

    snap = capture(Path("/x.md"), b"manuscript content\n", _KEYS, now).snapshot
    leaf_key = derive_leaf_key(_KEYS.mac_key, snap.ciphertext_ref)

    assert hmac_commit(leaf_key, "manuscript content\n") == snap.plaintext_hmac


def test_capture_marks_commitment_scheme_v2_per_leaf():
    snap = capture(
        Path("/x.md"),
        b"hello\n",
        _KEYS,
        now=lambda: datetime(2026, 4, 21, tzinfo=UTC),
    ).snapshot
    assert snap.commitment_scheme == "v2-per-leaf"


def test_capture_normalises_crlf_before_hashing_and_encrypting():
    result = capture(
        path=Path("/x/readme.txt"),
        raw=b"hello\r\nworld\r\n",
        keys=_KEYS,
        now=lambda: datetime(2026, 4, 21, tzinfo=UTC),
    )

    assert decrypt(_KEYS.enc_key, result.snapshot.nonce, result.ciphertext) == b"hello\nworld\n"


def test_capture_records_text_extractor_version():
    snap = capture(
        Path("/x/notes.md"),
        b"hello\n",
        _KEYS,
        now=lambda: datetime(2026, 4, 21, tzinfo=UTC),
    ).snapshot
    assert snap.extractor_version == "text-v1"


def test_capture_docx_commits_extracted_text_under_docx_extractor():
    """Approach A: for .docx we commit + store the *extracted text*, not the
    original bytes. The ciphertext therefore round-trips to the extracted
    plaintext, and the snapshot records which extractor produced it."""
    doc = Document()
    doc.add_paragraph("It was a dark and stormy night.")
    buf = io.BytesIO()
    doc.save(buf)
    raw = buf.getvalue()

    result = capture(
        path=Path("/home/alice/novel/chapter1.docx"),
        raw=raw,
        keys=_KEYS,
        now=lambda: datetime(2026, 4, 21, tzinfo=UTC),
    )
    snap = result.snapshot

    assert snap.file_type == ".docx"
    assert snap.extractor_version == "docx-v1"
    assert snap.word_count == 7
    plaintext_bytes = decrypt(_KEYS.enc_key, snap.nonce, result.ciphertext)
    assert plaintext_bytes == b"It was a dark and stormy night."


def test_capture_path_writes_ciphertext_file_and_records_snapshot(tmp_path):
    novel = tmp_path / "novel"
    novel.mkdir()
    md = novel / "ch1.md"
    md.write_text("# Chapter\n\nhello world\n", encoding="utf-8")
    ct_dir = tmp_path / "ciphertext"
    ct_dir.mkdir()
    store = SnapshotStore(tmp_path / "db.sqlite")
    fixed_now = datetime(2026, 4, 21, 17, 30, tzinfo=UTC)

    snap = capture_path(
        path=md,
        store=store,
        ciphertext_dir=ct_dir,
        keys=_KEYS,
        now=lambda: fixed_now,
    )

    assert store.list() == [snap]
    ct_file = ct_dir / f"{snap.ciphertext_ref}.bin"
    assert ct_file.exists()
    assert ct_file.stat().st_size == snap.ciphertext_size
    assert decrypt(_KEYS.enc_key, snap.nonce, ct_file.read_bytes()) == b"# Chapter\n\nhello world\n"
    store.close()


def test_capture_path_skips_duplicate_content_for_same_path(tmp_path):
    # The desktop path (sidecar/coordinator) calls capture_path directly,
    # bypassing the watcher's _maybe_capture dedup. Word's atomic save fires
    # several FS events per ⌘S, each landing here — so capture_path must
    # itself skip when the content matches the previous snapshot, or every
    # save records two-plus identical rows (issue #28).
    md = tmp_path / "ch1.md"
    md.write_text("hello world\n", encoding="utf-8")
    ct_dir = tmp_path / "ciphertext"
    ct_dir.mkdir()
    store = SnapshotStore(tmp_path / "db.sqlite")

    first = capture_path(
        path=md,
        store=store,
        ciphertext_dir=ct_dir,
        keys=_KEYS,
        now=lambda: datetime(2026, 4, 21, 17, 30, tzinfo=UTC),
    )
    second = capture_path(
        path=md,
        store=store,
        ciphertext_dir=ct_dir,
        keys=_KEYS,
        now=lambda: datetime(2026, 4, 21, 17, 30, 1, tzinfo=UTC),
    )

    assert store.count() == 1
    # The deduped call returns the snapshot of record (the first one) and
    # writes no second ciphertext blob.
    assert second == first
    assert list(ct_dir.glob("*.bin")) == [ct_dir / f"{first.ciphertext_ref}.bin"]
    store.close()


def test_capture_path_records_when_content_changes(tmp_path):
    md = tmp_path / "ch1.md"
    md.write_text("hello world\n", encoding="utf-8")
    ct_dir = tmp_path / "ciphertext"
    ct_dir.mkdir()
    store = SnapshotStore(tmp_path / "db.sqlite")

    capture_path(md, store, ct_dir, _KEYS, now=lambda: datetime(2026, 4, 21, 17, 30, tzinfo=UTC))
    md.write_text("hello world again\n", encoding="utf-8")
    capture_path(md, store, ct_dir, _KEYS, now=lambda: datetime(2026, 4, 21, 17, 31, tzinfo=UTC))

    assert store.count() == 2
    store.close()
