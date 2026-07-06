import pytest

from blindproof import InMemoryPassphraseCache, Keys, init_store, load_keys


class _FakePrompt:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def __call__(self, message: str) -> str:
        self.calls += 1
        return self._responses.pop(0)


def test_init_store_creates_salt_file_and_caches_passphrase(tmp_path):
    cache = InMemoryPassphraseCache()
    prompt = _FakePrompt(["hunter2", "hunter2"])

    keys = init_store(tmp_path, cache=cache, prompt=prompt)

    assert isinstance(keys, Keys)
    assert (tmp_path / "salt").exists()
    assert len((tmp_path / "salt").read_bytes()) == 16
    assert cache.get() == "hunter2"
    assert prompt.calls == 2


def test_init_store_rejects_mismatched_passphrases(tmp_path):
    prompt = _FakePrompt(["one", "two"])
    cache = InMemoryPassphraseCache()

    with pytest.raises(ValueError, match="match"):
        init_store(tmp_path, cache=cache, prompt=prompt)

    assert not (tmp_path / "salt").exists()
    assert cache.get() is None


def test_init_store_fails_if_already_initialised(tmp_path):
    (tmp_path / "salt").write_bytes(b"\x00" * 16)
    prompt = _FakePrompt(["x", "x"])

    with pytest.raises(RuntimeError, match="already"):
        init_store(tmp_path, cache=InMemoryPassphraseCache(), prompt=prompt)


def test_load_keys_uses_cached_passphrase_without_prompting(tmp_path):
    (tmp_path / "salt").write_bytes(b"\xaa" * 16)
    cache = InMemoryPassphraseCache(initial="hunter2")
    prompt = _FakePrompt([])  # would IndexError if called

    keys = load_keys(tmp_path, cache=cache, prompt=prompt)

    assert isinstance(keys, Keys)
    assert prompt.calls == 0


def test_load_keys_prompts_and_caches_when_cache_is_empty(tmp_path):
    (tmp_path / "salt").write_bytes(b"\xbb" * 16)
    cache = InMemoryPassphraseCache()
    prompt = _FakePrompt(["hunter2"])

    load_keys(tmp_path, cache=cache, prompt=prompt)

    assert cache.get() == "hunter2"
    assert prompt.calls == 1


def test_load_keys_fails_if_not_initialised(tmp_path):
    with pytest.raises(RuntimeError, match="init"):
        load_keys(tmp_path, cache=InMemoryPassphraseCache(), prompt=_FakePrompt([]))


def test_init_and_load_keys_agree_for_same_passphrase(tmp_path):
    cache = InMemoryPassphraseCache()
    init_store(tmp_path, cache=cache, prompt=_FakePrompt(["hunter2", "hunter2"]))

    # Simulate a new session: empty cache, user re-enters passphrase
    fresh_cache = InMemoryPassphraseCache()
    loaded = load_keys(tmp_path, cache=fresh_cache, prompt=_FakePrompt(["hunter2"]))

    # And from the original session, keys would have been the same
    from_init = load_keys(tmp_path, cache=cache, prompt=_FakePrompt([]))
    assert loaded == from_init
