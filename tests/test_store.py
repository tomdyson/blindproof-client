from datetime import UTC, datetime

from blindproof import Snapshot, SnapshotStore


def _sample_snapshot(
    path: str = "/x/a.md",
    captured_at: datetime | None = None,
    plaintext_hmac: bytes | None = None,
) -> Snapshot:
    return Snapshot(
        captured_at=captured_at or datetime(2026, 4, 21, 17, 30, tzinfo=UTC),
        path=path,
        file_type=".md",
        plaintext_hmac=plaintext_hmac or bytes(32),
        nonce=bytes(12),
        ciphertext_ref="deadbeefdeadbeefdeadbeefdeadbeef",
        ciphertext_size=42,
        word_count=1,
        char_count=6,
    )


def test_store_records_snapshot_and_returns_id(tmp_path):
    store = SnapshotStore(tmp_path / "snapshots.db")

    snap_id = store.record(_sample_snapshot())

    assert isinstance(snap_id, int)
    assert snap_id > 0
    store.close()


def test_store_count_returns_total_recorded(tmp_path):
    store = SnapshotStore(tmp_path / "snapshots.db")
    assert store.count() == 0
    store.record(_sample_snapshot())
    assert store.count() == 1
    store.record(_sample_snapshot(path="/x/b.md"))
    assert store.count() == 2
    store.close()


def test_store_list_returns_recorded_snapshots_in_time_order(tmp_path):
    store = SnapshotStore(tmp_path / "snapshots.db")
    earlier = _sample_snapshot(captured_at=datetime(2026, 4, 21, 9, 0, tzinfo=UTC))
    later = _sample_snapshot(captured_at=datetime(2026, 4, 21, 17, 30, tzinfo=UTC))

    store.record(later)
    store.record(earlier)

    listed = store.list()

    assert listed == [earlier, later]
    store.close()


def test_store_persists_across_reopens(tmp_path):
    db_path = tmp_path / "snapshots.db"
    snap = _sample_snapshot()

    first = SnapshotStore(db_path)
    first.record(snap)
    first.close()

    second = SnapshotStore(db_path)
    assert second.list() == [snap]
    second.close()


def test_store_usable_across_threads(tmp_path):
    import threading

    store = SnapshotStore(tmp_path / "snapshots.db")
    snap = _sample_snapshot()
    errors: list[BaseException] = []

    def writer():
        try:
            store.record(snap)
        except BaseException as e:
            errors.append(e)

    t = threading.Thread(target=writer)
    t.start()
    t.join()

    assert errors == [], errors
    assert len(store.list()) == 1
    store.close()


def test_store_get_returns_snapshot_by_id(tmp_path):
    store = SnapshotStore(tmp_path / "snapshots.db")
    snap = _sample_snapshot()

    snap_id = store.record(snap)

    assert store.get(snap_id) == snap
    assert store.get(snap_id + 999) is None
    store.close()


def test_store_round_trips_extractor_version(tmp_path):
    store = SnapshotStore(tmp_path / "snapshots.db")
    snap = Snapshot(
        captured_at=datetime(2026, 4, 21, 17, 30, tzinfo=UTC),
        path="/x/chapter1.docx",
        file_type=".docx",
        plaintext_hmac=bytes(32),
        nonce=bytes(12),
        ciphertext_ref="deadbeefdeadbeefdeadbeefdeadbeef",
        ciphertext_size=42,
        word_count=1,
        char_count=6,
        extractor_version="docx-v1",
    )

    snap_id = store.record(snap)

    assert store.get(snap_id).extractor_version == "docx-v1"
    store.close()


def test_store_latest_for_path_returns_most_recent_hmac(tmp_path):
    store = SnapshotStore(tmp_path / "snapshots.db")
    hmac_a = b"\x01" * 32
    hmac_b = b"\x02" * 32

    store.record(
        _sample_snapshot(
            path="/x/novel.md",
            captured_at=datetime(2026, 4, 21, 9, 0, tzinfo=UTC),
            plaintext_hmac=hmac_a,
        )
    )
    store.record(
        _sample_snapshot(
            path="/x/novel.md",
            captured_at=datetime(2026, 4, 21, 17, 30, tzinfo=UTC),
            plaintext_hmac=hmac_b,
        )
    )
    store.record(
        _sample_snapshot(
            path="/x/other.md",
            captured_at=datetime(2026, 4, 21, 10, 0, tzinfo=UTC),
            plaintext_hmac=hmac_a,
        )
    )

    assert store.latest_for_path("/x/novel.md").plaintext_hmac == hmac_b
    assert store.latest_for_path("/x/other.md").plaintext_hmac == hmac_a
    assert store.latest_for_path("/x/missing.md") is None
    store.close()
