import base64
from datetime import UTC, datetime
from pathlib import Path

import pytest

from blindproof import (
    BackendClient,
    BackendError,
    Snapshot,
    SnapshotStore,
    capture_path,
    compute_reveals,
    derive_leaf_key,
    derive_subkeys,
    hmac_commit,
    load_backend_config,
    save_backend_config,
    sync_snapshots,
)

_KEYS = derive_subkeys(bytes(range(32)))


def _make_stub(response):
    calls: list = []

    def transport(method, url, json_body=None, headers=None):
        calls.append({"method": method, "url": url, "body": json_body, "headers": headers})
        if isinstance(response, Exception):
            raise response
        return response

    return transport, calls


def test_backend_client_enrol_posts_json_and_returns_parsed_response():
    transport, calls = _make_stub({"token": "abc123", "argon2_salt_hex": "00" * 16})
    client = BackendClient("http://localhost:8000", transport=transport)

    result = client.enrol("alice@example.com", "server-password")

    assert result == {"token": "abc123", "argon2_salt_hex": "00" * 16}
    assert calls == [
        {
            "method": "POST",
            "url": "http://localhost:8000/api/enrol",
            "body": {"email": "alice@example.com", "password": "server-password"},
            "headers": {"Content-Type": "application/json"},
        }
    ]


def test_backend_client_login_posts_json_and_returns_parsed_response():
    transport, calls = _make_stub({"token": "tok-after-login", "argon2_salt_hex": "11" * 16})
    client = BackendClient("http://localhost:8000", transport=transport)

    result = client.login("alice@example.com", "server-password")

    assert result == {"token": "tok-after-login", "argon2_salt_hex": "11" * 16}
    assert calls == [
        {
            "method": "POST",
            "url": "http://localhost:8000/api/login",
            "body": {"email": "alice@example.com", "password": "server-password"},
            "headers": {"Content-Type": "application/json"},
        }
    ]


def test_backend_client_upload_requires_token():
    client = BackendClient("http://x", transport=_make_stub({})[0])

    with pytest.raises(RuntimeError, match="token"):
        client.upload_snapshot({"ciphertext_ref": "x"})


def test_backend_client_upload_sends_bearer_and_body():
    transport, calls = _make_stub({"id": 1, "ciphertext_ref": "ref"})
    client = BackendClient("http://x", token="t", transport=transport)

    client.upload_snapshot({"ciphertext_ref": "ref"})

    assert calls[0]["headers"] == {
        "Content-Type": "application/json",
        "Authorization": "Bearer t",
    }
    assert calls[0]["url"] == "http://x/api/snapshots"


def test_backend_error_surfaces_status_and_body():
    transport, _ = _make_stub(BackendError(409, "duplicate"))
    client = BackendClient("http://x", token="t", transport=transport)

    with pytest.raises(BackendError) as ei:
        client.upload_snapshot({"ciphertext_ref": "r"})
    assert ei.value.status == 409


def test_backend_client_anchor_status_requires_token():
    client = BackendClient("http://x", transport=_make_stub({})[0])

    with pytest.raises(RuntimeError, match="token"):
        client.anchor_status()


def test_backend_client_anchor_status_sends_bearer_get():
    # Issue #45 — the sidecar calls this to fetch the confirmed public-anchor
    # summary for the Mac main window. Authed GET, no request body.
    transport, calls = _make_stub({"count": 3, "last_anchor_at": "2026-04-22T00:00:00Z"})
    client = BackendClient("http://x", token="t", transport=transport)

    result = client.anchor_status()

    assert result == {"count": 3, "last_anchor_at": "2026-04-22T00:00:00Z"}
    assert calls == [
        {
            "method": "GET",
            "url": "http://x/api/anchor-status",
            "body": None,
            "headers": {"Authorization": "Bearer t"},
        }
    ]


def _capture_two(tmp_path: Path) -> tuple[SnapshotStore, Path]:
    store = SnapshotStore(tmp_path / "db.sqlite")
    ct_dir = tmp_path / "ciphertext"
    ct_dir.mkdir()
    (tmp_path / "a.md").write_text("first\n")
    (tmp_path / "b.md").write_text("second\n")
    capture_path(tmp_path / "a.md", store, ct_dir, _KEYS, now=lambda: datetime(2026, 4, 21, 9, 0, tzinfo=UTC))
    capture_path(tmp_path / "b.md", store, ct_dir, _KEYS, now=lambda: datetime(2026, 4, 21, 10, 0, tzinfo=UTC))
    return store, ct_dir


def test_sync_uploads_unsynced_and_marks_them(tmp_path):
    store, ct_dir = _capture_two(tmp_path)
    uploaded_payloads: list = []

    def transport(method, url, json_body=None, headers=None):
        uploaded_payloads.append(json_body)
        return {"id": len(uploaded_payloads), "ciphertext_ref": json_body["ciphertext_ref"]}

    client = BackendClient("http://x", token="t", transport=transport)
    count = sync_snapshots(
        store, ct_dir, _KEYS, client, now=lambda: datetime(2026, 4, 22, tzinfo=UTC)
    )

    assert count == 2
    assert store.list_unsynced() == []
    # Second call does nothing:
    count2 = sync_snapshots(
        store, ct_dir, _KEYS, client, now=lambda: datetime(2026, 4, 22, tzinfo=UTC)
    )
    assert count2 == 0
    assert len(uploaded_payloads) == 2
    store.close()


def test_sync_payload_contains_encrypted_path_and_hex_fields(tmp_path):
    store, ct_dir = _capture_two(tmp_path)
    captured: list = []

    def transport(method, url, json_body=None, headers=None):
        captured.append(json_body)
        return {"id": 1, "ciphertext_ref": json_body["ciphertext_ref"]}

    client = BackendClient("http://x", token="t", transport=transport)
    sync_snapshots(
        store, ct_dir, _KEYS, client, now=lambda: datetime(2026, 4, 22, tzinfo=UTC)
    )

    payload = captured[0]
    # Path was encrypted — the plaintext path must not appear in the payload:
    assert "a.md" not in payload["path_ciphertext_hex"]
    assert len(bytes.fromhex(payload["path_nonce_hex"])) == 12
    assert len(bytes.fromhex(payload["plaintext_hmac_hex"])) == 32
    # Ciphertext is base64, round-trips to what's on disk:
    expected = (ct_dir / f"{payload['ciphertext_ref']}.bin").read_bytes()
    assert base64.b64decode(payload["ciphertext_b64"]) == expected
    # Server needs to know the commitment scheme so the bundle generator
    # can include the right reveal entry for each leaf.
    assert payload["commitment_scheme"] == "v2-per-leaf"
    # Server needs the extractor version so a synced capture's provenance
    # (which extractor produced the committed plaintext) stays auditable.
    assert payload["extractor_version"] == "text-v1"
    # The local-only dedup HMAC must NOT be uploaded: it's content-equality
    # leaking information that should never leave the client.
    assert "content_dedup_hmac" not in payload
    assert "content_dedup_hmac_hex" not in payload
    store.close()


def test_sync_payload_does_not_leak_per_leaf_reveal_key(tmp_path):
    """The per-leaf reveal key must NEVER be sent to the backend during
    sync — it's only handed over at bundle-generation time, and then only
    for the snapshots the publisher needs to verify. Otherwise the
    server holds the keys to re-derive every commitment, which defeats
    the privacy property."""
    store, ct_dir = _capture_two(tmp_path)
    captured: list = []

    def transport(method, url, json_body=None, headers=None):
        captured.append(json_body)
        return {"id": 1, "ciphertext_ref": json_body["ciphertext_ref"]}

    client = BackendClient("http://x", token="t", transport=transport)
    sync_snapshots(
        store, ct_dir, _KEYS, client, now=lambda: datetime(2026, 4, 22, tzinfo=UTC)
    )

    for payload in captured:
        assert "reveal_key_hex" not in payload
        assert "leaf_key_hex" not in payload
        assert "mac_key_hex" not in payload
    store.close()


def test_backend_config_round_trips(tmp_path):
    save_backend_config(
        tmp_path, {"url": "http://x", "email": "a@b", "token": "t"}
    )

    assert load_backend_config(tmp_path) == {
        "url": "http://x",
        "email": "a@b",
        "token": "t",
    }


def test_backend_config_returns_none_when_missing(tmp_path):
    assert load_backend_config(tmp_path) is None


def test_compute_reveals_returns_one_entry_per_v2_snapshot(tmp_path):
    store, ct_dir = _capture_two(tmp_path)
    snaps = store.list()

    reveals = compute_reveals(store, _KEYS)

    assert set(reveals.keys()) == {snaps[0].ciphertext_ref, snaps[1].ciphertext_ref}
    for snap in snaps:
        reveal_key = bytes.fromhex(reveals[snap.ciphertext_ref])
        assert reveal_key == derive_leaf_key(_KEYS.mac_key, snap.ciphertext_ref)
        # And the math closes: reveal key + plaintext bytes regenerates the leaf.
        plaintext = (tmp_path / Path(snap.path).name).read_text(encoding="utf-8")
        assert hmac_commit(reveal_key, plaintext) == snap.plaintext_hmac
    store.close()


def test_request_proof_bundle_sends_reveals(tmp_path):
    store, ct_dir = _capture_two(tmp_path)
    captured: list = []

    def binary_transport(method, url, body=None, headers=None):
        captured.append({"url": url, "body": body, "headers": headers})
        return b"FAKE-ZIP-BYTES"

    client = BackendClient(
        "http://x",
        token="t",
        binary_transport=binary_transport,
    )
    reveals = compute_reveals(store, _KEYS)

    result = client.request_proof_bundle(
        author_name="Alice",
        project_name="The Novel",
        attestation_text="I wrote this.",
        reveals=reveals,
    )

    assert result == b"FAKE-ZIP-BYTES"
    body = captured[0]["body"]
    assert body["author_name"] == "Alice"
    assert body["reveals"] == reveals
    store.close()


def test_store_list_unsynced_and_mark_synced(tmp_path):
    store, ct_dir = _capture_two(tmp_path)
    unsynced = store.list_unsynced()
    assert len(unsynced) == 2

    first_id, _ = unsynced[0]
    store.mark_synced(first_id, datetime(2026, 4, 22, tzinfo=UTC))

    remaining = store.list_unsynced()
    assert len(remaining) == 1
    assert remaining[0][0] != first_id
    store.close()
