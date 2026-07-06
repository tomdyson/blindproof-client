import io
from datetime import UTC, datetime
from types import SimpleNamespace

from docx import Document

from blindproof import SnapshotHandler, SnapshotStore, derive_subkeys

_KEYS = derive_subkeys(bytes(range(32)))


def _event(path: str, is_directory: bool = False) -> SimpleNamespace:
    return SimpleNamespace(src_path=path, is_directory=is_directory)


def _handler(tmp_path):
    store = SnapshotStore(tmp_path / "db.sqlite")
    ct_dir = tmp_path / "ciphertext"
    ct_dir.mkdir()
    handler = SnapshotHandler(
        store=store,
        ciphertext_dir=ct_dir,
        keys=_KEYS,
        now=lambda: datetime(2026, 4, 21, 17, 30, tzinfo=UTC),
    )
    return handler, store


def test_handler_captures_supported_file_on_modified(tmp_path):
    md = tmp_path / "note.md"
    md.write_text("hello\n", encoding="utf-8")
    handler, store = _handler(tmp_path)

    handler.on_modified(_event(str(md)))

    snaps = store.list()
    assert len(snaps) == 1
    assert snaps[0].path == str(md)
    store.close()


def test_handler_captures_supported_file_on_created(tmp_path):
    md = tmp_path / "new.md"
    md.write_text("just made this\n", encoding="utf-8")
    handler, store = _handler(tmp_path)

    handler.on_created(_event(str(md)))

    assert len(store.list()) == 1
    store.close()


def test_handler_captures_docx_on_modified(tmp_path):
    doc = Document()
    doc.add_paragraph("It was a dark and stormy night.")
    buf = io.BytesIO()
    doc.save(buf)
    docx = tmp_path / "chapter1.docx"
    docx.write_bytes(buf.getvalue())
    handler, store = _handler(tmp_path)

    handler.on_modified(_event(str(docx)))

    snaps = store.list()
    assert len(snaps) == 1
    assert snaps[0].file_type == ".docx"
    assert snaps[0].extractor_version == "docx-v1"
    store.close()


def test_handler_skips_word_lock_file(tmp_path):
    # Word writes ~$-prefixed owner/lock stubs next to an open document;
    # they are tiny non-documents and must not be parsed as manuscripts.
    lock = tmp_path / "~$chapter.docx"
    lock.write_bytes(b"\x00\x01\x02")
    handler, store = _handler(tmp_path)

    handler.on_modified(_event(str(lock)))

    assert store.list() == []
    store.close()


def test_handler_survives_unreadable_docx(tmp_path):
    # A malformed or partially-written .docx must be skipped, not crash the
    # watcher — one bad event should never stop capture.
    bad = tmp_path / "chapter.docx"
    bad.write_bytes(b"not a real docx")
    handler, store = _handler(tmp_path)

    handler.on_modified(_event(str(bad)))  # must not raise

    assert store.list() == []
    store.close()


def test_handler_skips_unsupported_suffix(tmp_path):
    other = tmp_path / "doc.rtf"
    other.write_bytes(b"\x00\x01\x02")
    handler, store = _handler(tmp_path)

    handler.on_modified(_event(str(other)))

    assert store.list() == []
    store.close()


def test_handler_skips_directory_events(tmp_path):
    handler, store = _handler(tmp_path)

    handler.on_modified(_event(str(tmp_path), is_directory=True))

    assert store.list() == []
    store.close()


def test_handler_logs_capture_summary(tmp_path, caplog):
    md = tmp_path / "note.md"
    md.write_text("one two three\n", encoding="utf-8")
    handler, store = _handler(tmp_path)

    with caplog.at_level("INFO", logger="blindproof"):
        handler.on_modified(_event(str(md)))

    messages = [rec.getMessage() for rec in caplog.records]
    assert any("note.md" in m and "3 words" in m for m in messages), messages
    store.close()


def test_handler_dedups_unchanged_content_on_repeated_save(tmp_path):
    md = tmp_path / "note.md"
    md.write_text("unchanged content\n", encoding="utf-8")
    handler, store = _handler(tmp_path)

    handler.on_created(_event(str(md)))
    handler.on_modified(_event(str(md)))  # watchdog often fires both — same HMAC

    assert len(store.list()) == 1
    store.close()


def test_handler_captures_each_distinct_content_change(tmp_path):
    md = tmp_path / "note.md"
    md.write_text("first version\n", encoding="utf-8")
    handler, store = _handler(tmp_path)
    handler.on_modified(_event(str(md)))

    md.write_text("second version\n", encoding="utf-8")
    handler.on_modified(_event(str(md)))

    assert len(store.list()) == 2
    store.close()
