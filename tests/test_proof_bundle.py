from __future__ import annotations

import pytest

from blindproof import BackendClient, BackendError


def _make_binary_stub(response):
    calls: list = []

    def transport(method, url, body=None, headers=None):
        calls.append({"method": method, "url": url, "body": body, "headers": headers})
        if isinstance(response, Exception):
            raise response
        return response

    return transport, calls


def test_request_proof_bundle_requires_token():
    client = BackendClient("http://x")
    with pytest.raises(RuntimeError):
        client.request_proof_bundle(
            author_name="J", project_name="P", attestation_text="A"
        )


def test_request_proof_bundle_posts_json_and_returns_zip_bytes():
    zip_bytes = b"PK\x03\x04...fake zip content..."
    transport, calls = _make_binary_stub(zip_bytes)

    client = BackendClient(
        "http://localhost:8000", token="t", binary_transport=transport
    )

    result = client.request_proof_bundle(
        author_name="Jane Author",
        project_name="The Untitled Novel",
        attestation_text="I declare...",
    )

    assert result == zip_bytes
    assert len(calls) == 1
    call = calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "http://localhost:8000/api/proof-bundle"
    assert call["body"] == {
        "author_name": "Jane Author",
        "project_name": "The Untitled Novel",
        "attestation_text": "I declare...",
    }
    assert call["headers"]["Authorization"] == "Bearer t"
    assert call["headers"]["Content-Type"] == "application/json"


def test_request_proof_bundle_propagates_backend_error():
    transport, _ = _make_binary_stub(BackendError(500, "boom"))
    client = BackendClient("http://x", token="t", binary_transport=transport)

    with pytest.raises(BackendError) as exc_info:
        client.request_proof_bundle(
            author_name="J", project_name="P", attestation_text="A"
        )
    assert exc_info.value.status == 500
