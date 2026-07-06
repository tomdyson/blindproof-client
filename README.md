# BlindProof client

This repository holds the open half of [BlindProof](https://blindproof.co.uk): the client that records a manuscript's history on the author's own machine, and the verifier that lets anyone check a finished proof bundle. Both are licensed under [Apache-2.0](LICENSE).

BlindProof produces a signed, timestamped, independently verifiable record that a book was written by a human over time — without the manuscript's content ever leaving the author's computer. That second claim is the reason this code is public: it can be read and checked, rather than taken on trust.

## What's here

- **`blindproof.py`** — the capture client. Watches a folder, and on every save extracts the text, encrypts it, and records a commitment in a local SQLite store. `sync` uploads ciphertext and commitments to a BlindProof account; plaintext never leaves the machine.
- **`verify.py`** — the independent verifier. A copy of this exact file ships inside every proof bundle, and the bundle's PDF records its SHA-256 so the two can be compared.
- **`tests/`** — the client's test suite, including `test_wire_contract.py`, which pins the payload shapes the client sends to the server.

## How the client protects a manuscript

Everything content-bearing is encrypted before it goes anywhere. The passphrase never leaves the machine; the keys derived from it never leave the machine; the server receives only ciphertext and non-sensitive metadata (timestamps, sizes, word counts, commitment hashes). File paths and names are encrypted too, since a filename can give a book away.

The cryptography is deliberately unoriginal:

- Passphrase → **argon2id** → master key. A random salt is stored server-side; the passphrase and master key are not.
- Master key → **HKDF-SHA256** → separate encryption and commitment keys.
- Content is encrypted with **AES-256-GCM** under a fresh random nonce per snapshot.
- Each snapshot's commitment is **HMAC-SHA256 under its own derived key**, not a raw SHA-256 hash. A raw hash would let anyone holding the server's database test guesses against a manuscript — "does this book contain sentence X?" — and per-snapshot keys mean revealing one snapshot to a publisher exposes nothing about the rest of the timeline.

Commitments are gathered into a daily tree whose root is anchored in Bitcoin through [OpenTimestamps](https://opentimestamps.org), which is what makes the timestamps independently checkable later.

## Verifying a proof bundle

A proof bundle is what an author hands a publisher: a zip containing a human-readable PDF, the canonical `bundle.json`, an Ed25519 signature, and `verify.py` itself. Verification needs no account, no permission, and no BlindProof infrastructure — the script depends only on the Python standard library plus `opentimestamps-client` and `cryptography`, so a bundle issued today will still verify if BlindProof ceases to exist.

With [uv](https://docs.astral.sh/uv/) installed:

```sh
uv run verify.py path/to/BlindProof-<date>.zip
```

To check whether a delivered manuscript matches a version captured in the bundle:

```sh
uv run verify.py path/to/BlindProof-<date>.zip --manuscript path/to/manuscript.md
```

The script ships with BlindProof's production signing fingerprint pinned (`515e 2080 8334 3640`); a bundle signed under any other key fails closed. Run `uv run verify.py --help` for the full options, including how the Bitcoin anchor is confirmed with and without a local node.

## Running the client

The client is a single file with its dependencies declared inline, so `uv` can run it with no setup:

```sh
uv run blindproof.py init                       # create a store, choose a passphrase
uv run blindproof.py watch ~/Documents/MyNovel  # record every save
uv run blindproof.py enrol --url https://blindproof.co.uk --email you@example.com
uv run blindproof.py sync                       # upload ciphertext + commitments
uv run blindproof.py restore 42 -o draft.md     # decrypt a snapshot locally
```

The store lives at `~/.blindproof` (override with `BLINDPROOF_STORE_DIR`). Losing the passphrase means losing the encrypted snapshots — there is no recovery through BlindProof, by design.

Most authors use the BlindProof desktop app rather than this command line; the app embeds this same file, so the code here is the code that runs there.

## Running the tests

```sh
uv run --with pytest --with watchdog --with cryptography --with argon2-cffi --with "python-docx==1.2.0" pytest tests/ -v
```

## About this repository

This is a **read-only mirror**, published automatically from BlindProof's private development repository. Each commit here is a squashed snapshot of the client and verifier as they ship, labelled with the source commit it was cut from. Issues and pull requests are not monitored here — if you have found something that matters, particularly anything security-relevant, get in touch through [blindproof.co.uk](https://blindproof.co.uk).

## Licence

[Apache-2.0](LICENSE). The verifier inside every proof bundle carries the same licence, so a publisher may keep, run, and share it indefinitely.
