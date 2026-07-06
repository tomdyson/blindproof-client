import pytest

from blindproof import (
    Keys,
    decrypt,
    derive_leaf_key,
    derive_master_key,
    derive_subkeys,
    encrypt,
    hmac_commit,
)


def test_derive_master_key_returns_32_bytes():
    key = derive_master_key("correct horse battery staple", salt=bytes(16))
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_derive_master_key_is_deterministic():
    salt = bytes(range(16))
    assert derive_master_key("passphrase", salt) == derive_master_key("passphrase", salt)


def test_derive_master_key_differs_by_passphrase():
    salt = bytes(range(16))
    assert derive_master_key("one", salt) != derive_master_key("two", salt)


def test_derive_master_key_differs_by_salt():
    assert derive_master_key("same", b"\x00" * 16) != derive_master_key("same", b"\xff" * 16)


def test_derive_subkeys_returns_keys_with_distinct_32_byte_enc_and_mac():
    keys = derive_subkeys(bytes(range(32)))

    assert isinstance(keys, Keys)
    assert len(keys.enc_key) == 32
    assert len(keys.mac_key) == 32
    assert keys.enc_key != keys.mac_key


def test_derive_subkeys_is_deterministic():
    master = bytes(range(32))
    assert derive_subkeys(master) == derive_subkeys(master)


def test_derive_subkeys_differs_by_master():
    k1 = derive_subkeys(bytes(32))
    k2 = derive_subkeys(b"\xff" * 32)
    assert k1.enc_key != k2.enc_key
    assert k1.mac_key != k2.mac_key


def test_derive_leaf_key_returns_32_bytes():
    key = derive_leaf_key(bytes(range(32)), "abc-ref")
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_derive_leaf_key_is_deterministic():
    mac_key = bytes(range(32))
    assert derive_leaf_key(mac_key, "ref-1") == derive_leaf_key(mac_key, "ref-1")


def test_derive_leaf_key_differs_by_ref():
    mac_key = bytes(range(32))
    assert derive_leaf_key(mac_key, "ref-1") != derive_leaf_key(mac_key, "ref-2")


def test_derive_leaf_key_differs_by_mac_key():
    assert derive_leaf_key(bytes(32), "ref") != derive_leaf_key(b"\xff" * 32, "ref")


def test_derive_leaf_key_is_distinct_from_mac_key():
    """Each per-leaf key must be a separate 32-byte value, not the
    raw mac_key — otherwise revealing one reveals the master."""
    mac_key = bytes(range(32))
    assert derive_leaf_key(mac_key, "ref") != mac_key


def test_hmac_commit_returns_32_bytes():
    mac = hmac_commit(b"\x00" * 32, "some plaintext")
    assert isinstance(mac, bytes)
    assert len(mac) == 32


def test_hmac_commit_is_deterministic():
    key = bytes(range(32))
    assert hmac_commit(key, "content") == hmac_commit(key, "content")


def test_hmac_commit_differs_by_key():
    assert hmac_commit(bytes(32), "x") != hmac_commit(b"\xff" * 32, "x")


def test_hmac_commit_differs_by_plaintext():
    key = bytes(range(32))
    assert hmac_commit(key, "a") != hmac_commit(key, "b")


def test_encrypt_returns_12_byte_nonce_and_longer_ciphertext():
    enc_key = bytes(range(32))
    plaintext = b"the quick brown fox"

    nonce, ct = encrypt(enc_key, plaintext)

    assert len(nonce) == 12
    assert isinstance(ct, bytes)
    assert ct != plaintext
    assert len(ct) == len(plaintext) + 16  # GCM appends a 16-byte auth tag


def test_encrypt_uses_fresh_nonce_per_call():
    enc_key = bytes(range(32))

    n1, _ = encrypt(enc_key, b"payload")
    n2, _ = encrypt(enc_key, b"payload")

    assert n1 != n2


def test_encrypt_decrypt_round_trip():
    enc_key = bytes(range(32))
    plaintext = b"It was a dark and stormy night.\n"

    nonce, ct = encrypt(enc_key, plaintext)

    assert decrypt(enc_key, nonce, ct) == plaintext


def test_decrypt_fails_with_wrong_key():
    k1, k2 = bytes(range(32)), bytes(32)
    nonce, ct = encrypt(k1, b"secret")

    with pytest.raises(Exception):
        decrypt(k2, nonce, ct)


def test_decrypt_fails_on_tampered_ciphertext():
    enc_key = bytes(range(32))
    nonce, ct = encrypt(enc_key, b"please do not tamper")

    tampered = bytes([ct[0] ^ 0x01]) + ct[1:]

    with pytest.raises(Exception):
        decrypt(enc_key, nonce, tampered)


def test_decrypt_fails_with_wrong_nonce():
    enc_key = bytes(range(32))
    _, ct = encrypt(enc_key, b"payload")
    wrong_nonce = bytes(12)

    with pytest.raises(Exception):
        decrypt(enc_key, wrong_nonce, ct)
