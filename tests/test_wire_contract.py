"""Pin the client's side of the client↔server wire contract.

The published open-source client and the closed backend evolve in
different places, so the upload and proof-bundle payload shapes are
pinned here as literals. The backend pins the same shapes against its
Ninja schemas in backend/api/tests/test_client_contract.py — a
deliberate schema change must touch both files.
"""

import base64
from datetime import UTC, datetime
from pathlib import Path

from blindproof import (
    BackendClient,
    SnapshotStore,
    _build_upload_payload,
    capture_path,
    derive_subkeys,
)

_KEYS = derive_subkeys(bytes(range(32)))

# The exact set of fields sync uploads to POST /api/snapshots. If this
# pin fails, the server's SnapshotIn schema (and its contract test)
# must change in the same release — published clients can't be updated
# retroactively.
WIRE_SNAPSHOT_FIELDS = frozenset(
    {
        "captured_at",
        "file_type",
        "path_ciphertext_hex",
        "path_nonce_hex",
        "plaintext_hmac_hex",
        "ciphertext_ref",
        "ciphertext_b64",
        "ciphertext_nonce_hex",
        "word_count",
        "char_count",
        "commitment_scheme",
        "extractor_version",
    }
)

# The exact set of fields POST /api/proof-bundle accepts.
WIRE_PROOF_BUNDLE_FIELDS = frozenset(
    {"author_name", "project_name", "attestation_text", "reveals"}
)


def _one_payload(tmp_path: Path) -> dict:
    store = SnapshotStore(tmp_path / "db.sqlite")
    ct_dir = tmp_path / "ciphertext"
    ct_dir.mkdir()
    (tmp_path / "a.md").write_text("first\n")
    capture_path(
        tmp_path / "a.md",
        store,
        ct_dir,
        _KEYS,
        now=lambda: datetime(2026, 4, 21, 9, 0, tzinfo=UTC),
    )
    snap = store.list()[0]
    ciphertext = (ct_dir / f"{snap.ciphertext_ref}.bin").read_bytes()
    payload = _build_upload_payload(snap, ciphertext, _KEYS)
    store.close()
    return payload


def test_upload_payload_field_set_is_pinned(tmp_path):
    assert set(_one_payload(tmp_path)) == WIRE_SNAPSHOT_FIELDS


def test_upload_payload_value_encodings_are_pinned(tmp_path):
    payload = _one_payload(tmp_path)

    # ISO-8601 timestamp string, parseable back to an aware datetime.
    parsed = datetime.fromisoformat(payload["captured_at"])
    assert parsed.tzinfo is not None

    assert isinstance(payload["file_type"], str)

    # Hex-encoded binary fields.
    for field, expected_len in [
        ("path_nonce_hex", 12),
        ("plaintext_hmac_hex", 32),
        ("ciphertext_nonce_hex", 12),
    ]:
        assert len(bytes.fromhex(payload[field])) == expected_len
    bytes.fromhex(payload["path_ciphertext_hex"])

    # ciphertext_ref is the 32-char lowercase-hex token the server
    # validates at the API boundary (schemas._CIPHERTEXT_REF_RE).
    ref = payload["ciphertext_ref"]
    assert len(ref) == 32 and ref == ref.lower()
    bytes.fromhex(ref)

    # Ciphertext travels as base64.
    base64.b64decode(payload["ciphertext_b64"])

    assert isinstance(payload["word_count"], int)
    assert isinstance(payload["char_count"], int)
    assert payload["commitment_scheme"] == "v2-per-leaf"
    assert isinstance(payload["extractor_version"], str)


def test_proof_bundle_body_field_set_is_pinned():
    captured: list = []

    def binary_transport(method, url, body=None, headers=None):
        captured.append(body)
        return b"FAKE-ZIP"

    client = BackendClient("http://x", token="t", binary_transport=binary_transport)
    client.request_proof_bundle(
        author_name="Alice",
        project_name="The Novel",
        attestation_text="I wrote this.",
        reveals={"ab" * 16: "cd" * 32},
    )
    client.request_proof_bundle(
        author_name="Alice",
        project_name="The Novel",
        attestation_text="I wrote this.",
    )

    assert set(captured[0]) == WIRE_PROOF_BUNDLE_FIELDS
    # reveals is optional on the wire — omitted entirely when empty.
    assert set(captured[1]) == WIRE_PROOF_BUNDLE_FIELDS - {"reveals"}
