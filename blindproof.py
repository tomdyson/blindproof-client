# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tom Dyson
# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "watchdog",
#   "cryptography",
#   "argon2-cffi",
#   "keyring",
#   "python-docx==1.2.0",
# ]
# ///
"""BlindProof desktop client — POC."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import logging
import os
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

_log = logging.getLogger("blindproof")

DEFAULT_STORE_DIR = Path.home() / ".blindproof"
PLAIN_TEXT_SUFFIXES = frozenset({".md", ".txt"})

ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 64 * 1024  # 64 MiB
ARGON2_PARALLELISM = 4
MASTER_KEY_BYTES = 32
GCM_NONCE_BYTES = 12


# -- extraction -------------------------------------------------------------
#
# Each supported suffix maps to (extractor_fn, extractor_version). The
# version is recorded on every snapshot so we always know *how* a committed
# plaintext was derived. Because we commit over the extracted text and store
# that text (approach A), a future extractor change only affects *new*
# captures — it can never retroactively alter an already-anchored
# commitment. Determinism therefore only has to hold within a pinned version
# at capture time, not across all future versions. New formats (.doc, Pages,
# Scrivener, …) drop in here as additional registry entries with their own
# version string; see docs/developers/client.md for the roadmap, including
# the option of additionally storing original bytes (model B) for faithful
# restore.


def _extract_plain_text(raw: bytes) -> str:
    return raw.decode("utf-8-sig").replace("\r\n", "\n")


def _extract_docx(raw: bytes) -> str:
    """docx-v1 contract: body paragraphs only, joined with "\\n", no trailing
    newline; blank paragraphs preserved as blank lines; headings included as
    their text (they are ordinary styled paragraphs). Tables, footnotes,
    comments and headers/footers are not included. Frozen two ways:
    python-docx is pinned (==1.2.0 in the PEP 723 header / CI) and golden
    tests in client/tests/test_extractors.py fail loudly if extraction output
    ever shifts — including from an lxml change underneath python-docx."""
    from io import BytesIO

    from docx import Document

    document = Document(BytesIO(raw))
    return "\n".join(paragraph.text for paragraph in document.paragraphs)


# suffix -> (extractor_fn, extractor_version)
_EXTRACTORS: dict[str, tuple[Callable[[bytes], str], str]] = {
    ".md": (_extract_plain_text, "text-v1"),
    ".txt": (_extract_plain_text, "text-v1"),
    ".docx": (_extract_docx, "docx-v1"),
}

SUPPORTED_SUFFIXES = frozenset(_EXTRACTORS)


def extract(suffix: str, raw: bytes) -> str:
    try:
        extractor, _ = _EXTRACTORS[suffix]
    except KeyError:
        raise ValueError(f"unsupported file type: {suffix}") from None
    return extractor(raw)


def extractor_version(suffix: str) -> str:
    try:
        return _EXTRACTORS[suffix][1]
    except KeyError:
        raise ValueError(f"unsupported file type: {suffix}") from None


def word_count(text: str) -> int:
    return len(text.split())


def char_count(text: str) -> int:
    return len(text)


# -- crypto primitives ------------------------------------------------------


def derive_master_key(passphrase: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=MASTER_KEY_BYTES,
        type=Type.ID,
    )


@dataclass(frozen=True)
class Keys:
    enc_key: bytes
    mac_key: bytes


def _hkdf_expand(master_key: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDFExpand(
        algorithm=hashes.SHA256(),
        length=length,
        info=info,
    ).derive(master_key)


def derive_subkeys(master_key: bytes) -> Keys:
    return Keys(
        enc_key=_hkdf_expand(master_key, b"blindproof/enc"),
        mac_key=_hkdf_expand(master_key, b"blindproof/mac"),
    )


def hmac_commit(mac_key: bytes, plaintext: str) -> bytes:
    return hmac.new(mac_key, plaintext.encode("utf-8"), hashlib.sha256).digest()


# Per-leaf key derivation enables the manuscript-match flow: each snapshot's
# commitment is computed under a key bound to its ``ciphertext_ref``, so a
# publisher who is handed one reveal key can recompute that single
# commitment without learning anything about other leaves.
LEAF_KEY_INFO_PREFIX = b"blindproof/leaf/v2/"


def derive_leaf_key(mac_key: bytes, ciphertext_ref: str) -> bytes:
    return _hkdf_expand(mac_key, LEAF_KEY_INFO_PREFIX + ciphertext_ref.encode("utf-8"))


def encrypt(enc_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(GCM_NONCE_BYTES)
    ciphertext = AESGCM(enc_key).encrypt(nonce, plaintext, associated_data=None)
    return nonce, ciphertext


def decrypt(enc_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return AESGCM(enc_key).decrypt(nonce, ciphertext, associated_data=None)


# -- snapshots --------------------------------------------------------------


COMMITMENT_SCHEME_V1 = "v1-mac-key"
COMMITMENT_SCHEME_V2 = "v2-per-leaf"


@dataclass(frozen=True)
class Snapshot:
    captured_at: datetime
    path: str
    file_type: str
    plaintext_hmac: bytes
    nonce: bytes
    ciphertext_ref: str
    ciphertext_size: int
    word_count: int
    char_count: int
    commitment_scheme: str = COMMITMENT_SCHEME_V2
    # Local-only equality marker — HMAC(mac_key, plaintext). Stays on the
    # client; never uploaded. v2 needs this because plaintext_hmac is
    # computed under a per-leaf key, so two captures of identical content
    # produce *different* commitments — equality can't be inferred from
    # plaintext_hmac alone.
    content_dedup_hmac: bytes | None = None
    # Which extractor (and version) produced the committed plaintext, e.g.
    # "text-v1" / "docx-v1". Recorded so we never re-extract a historical
    # file with the wrong version, and uploaded as non-sensitive provenance
    # so a synced capture stays independently auditable.
    extractor_version: str | None = None


@dataclass(frozen=True)
class CapturedData:
    snapshot: Snapshot
    ciphertext: bytes


def capture(
    path: Path,
    raw: bytes,
    keys: Keys,
    now: Callable[[], datetime],
) -> CapturedData:
    plaintext = extract(path.suffix, raw)
    plaintext_bytes = plaintext.encode("utf-8")
    nonce, ciphertext = encrypt(keys.enc_key, plaintext_bytes)
    ciphertext_ref = uuid.uuid4().hex
    leaf_key = derive_leaf_key(keys.mac_key, ciphertext_ref)
    snap = Snapshot(
        captured_at=now(),
        path=str(path),
        file_type=path.suffix,
        plaintext_hmac=hmac_commit(leaf_key, plaintext),
        nonce=nonce,
        ciphertext_ref=ciphertext_ref,
        ciphertext_size=len(ciphertext),
        word_count=word_count(plaintext),
        char_count=char_count(plaintext),
        commitment_scheme=COMMITMENT_SCHEME_V2,
        content_dedup_hmac=hmac_commit(keys.mac_key, plaintext),
        extractor_version=extractor_version(path.suffix),
    )
    return CapturedData(snapshot=snap, ciphertext=ciphertext)


def _content_equality_marker(snap: Snapshot) -> bytes:
    """Local-only marker the watcher uses to decide whether a fresh save
    has the same content as the previous one. v2 captures carry a
    dedicated ``content_dedup_hmac``; v1 (legacy) snapshots used the leaf
    HMAC directly under ``mac_key``, which has the same equality
    property, so it doubles as the marker for those rows."""
    return snap.content_dedup_hmac if snap.content_dedup_hmac is not None else snap.plaintext_hmac


def capture_path(
    path: Path,
    store: "SnapshotStore",
    ciphertext_dir: Path,
    keys: Keys,
    now: Callable[[], datetime],
) -> Snapshot:
    raw = path.read_bytes()
    result = capture(path, raw, keys, now)
    # Content-dedup, mirroring the watcher's _maybe_capture. The desktop
    # path (sidecar/coordinator) calls capture_path directly and has no
    # other guard, so a single ⌘S — which Word turns into several FS events
    # — would otherwise record two-plus identical rows (issue #28). Skipping
    # here also collapses genuine no-op saves. Returns the snapshot of
    # record (the existing one) so callers report real, persisted data.
    latest = store.latest_for_path(str(path))
    if latest is not None and (
        _content_equality_marker(latest) == _content_equality_marker(result.snapshot)
    ):
        return latest
    (ciphertext_dir / f"{result.snapshot.ciphertext_ref}.bin").write_bytes(result.ciphertext)
    store.record(result.snapshot)
    return result.snapshot


def restore_snapshot(snapshot: Snapshot, ciphertext_dir: Path, keys: Keys) -> bytes:
    ciphertext = (ciphertext_dir / f"{snapshot.ciphertext_ref}.bin").read_bytes()
    return decrypt(keys.enc_key, snapshot.nonce, ciphertext)


# -- persistence ------------------------------------------------------------


_SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at         TEXT NOT NULL,
    path                TEXT NOT NULL,
    file_type           TEXT NOT NULL,
    plaintext_hmac      BLOB NOT NULL,
    nonce               BLOB NOT NULL,
    ciphertext_ref      TEXT NOT NULL,
    ciphertext_size     INTEGER NOT NULL,
    word_count          INTEGER NOT NULL,
    char_count          INTEGER NOT NULL,
    synced_at           TEXT NULL,
    commitment_scheme   TEXT NOT NULL DEFAULT 'v1-mac-key',
    content_dedup_hmac  BLOB NULL,
    extractor_version   TEXT NULL
)
"""

_COLUMNS = (
    "captured_at, path, file_type, plaintext_hmac, nonce, "
    "ciphertext_ref, ciphertext_size, word_count, char_count, "
    "commitment_scheme, content_dedup_hmac, extractor_version"
)


def _row_to_snapshot(row) -> Snapshot:
    return Snapshot(
        captured_at=datetime.fromisoformat(row[0]),
        path=row[1],
        file_type=row[2],
        plaintext_hmac=row[3],
        nonce=row[4],
        ciphertext_ref=row[5],
        ciphertext_size=row[6],
        word_count=row[7],
        char_count=row[8],
        commitment_scheme=row[9] if len(row) > 9 and row[9] else COMMITMENT_SCHEME_V1,
        content_dedup_hmac=row[10] if len(row) > 10 else None,
        extractor_version=row[11] if len(row) > 11 else None,
    )


class SnapshotStore:
    def __init__(self, db_path: Path):
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute(_SCHEMA)
            # Additive migration for pre-3e stores
            cols = {r[1] for r in self._conn.execute("PRAGMA table_info(snapshots)")}
            if "synced_at" not in cols:
                self._conn.execute("ALTER TABLE snapshots ADD COLUMN synced_at TEXT")
            if "commitment_scheme" not in cols:
                # Pre-existing rows were written under the v1 raw-mac_key
                # scheme; mark them as such so the bundle generator knows
                # they cannot participate in the manuscript-match flow.
                self._conn.execute(
                    "ALTER TABLE snapshots ADD COLUMN commitment_scheme "
                    "TEXT NOT NULL DEFAULT 'v1-mac-key'"
                )
            if "content_dedup_hmac" not in cols:
                self._conn.execute(
                    "ALTER TABLE snapshots ADD COLUMN content_dedup_hmac BLOB NULL"
                )
            if "extractor_version" not in cols:
                # Pre-existing rows predate format tracking; leaving the
                # column NULL is correct — they were all text-v1 captures
                # but we don't rewrite history.
                self._conn.execute(
                    "ALTER TABLE snapshots ADD COLUMN extractor_version TEXT NULL"
                )
            self._conn.commit()

    def record(self, snap: Snapshot) -> int:
        with self._lock:
            cur = self._conn.execute(
                f"INSERT INTO snapshots ({_COLUMNS}) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    snap.captured_at.isoformat(),
                    snap.path,
                    snap.file_type,
                    snap.plaintext_hmac,
                    snap.nonce,
                    snap.ciphertext_ref,
                    snap.ciphertext_size,
                    snap.word_count,
                    snap.char_count,
                    snap.commitment_scheme,
                    snap.content_dedup_hmac,
                    snap.extractor_version,
                ),
            )
            self._conn.commit()
            return cur.lastrowid

    def list(self) -> list[Snapshot]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_COLUMNS} FROM snapshots ORDER BY captured_at ASC"
            ).fetchall()
        return [_row_to_snapshot(row) for row in rows]

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()
        return int(row[0])

    def latest_for_path(self, path: str) -> Snapshot | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_COLUMNS} FROM snapshots "
                "WHERE path = ? ORDER BY captured_at DESC LIMIT 1",
                (path,),
            ).fetchone()
        return _row_to_snapshot(row) if row else None

    def get(self, snapshot_id: int) -> Snapshot | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_COLUMNS} FROM snapshots WHERE id = ?",
                (snapshot_id,),
            ).fetchone()
        return _row_to_snapshot(row) if row else None

    def list_unsynced(self) -> list[tuple[int, Snapshot]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT id, {_COLUMNS} FROM snapshots "
                "WHERE synced_at IS NULL ORDER BY captured_at ASC"
            ).fetchall()
        return [(row[0], _row_to_snapshot(row[1:])) for row in rows]

    def mark_synced(self, snapshot_id: int, when: datetime) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE snapshots SET synced_at = ? WHERE id = ?",
                (when.isoformat(), snapshot_id),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# -- filesystem observer ----------------------------------------------------


class SnapshotHandler(FileSystemEventHandler):
    def __init__(
        self,
        store: SnapshotStore,
        ciphertext_dir: Path,
        keys: Keys,
        now: Callable[[], datetime],
        suffixes: frozenset[str] = SUPPORTED_SUFFIXES,
    ) -> None:
        self._store = store
        self._ciphertext_dir = ciphertext_dir
        self._keys = keys
        self._now = now
        self._suffixes = suffixes

    def on_created(self, event) -> None:
        self._maybe_capture(event)

    def on_modified(self, event) -> None:
        self._maybe_capture(event)

    def _maybe_capture(self, event) -> None:
        if event.is_directory:
            return
        path = Path(event.src_path)
        if path.suffix not in self._suffixes:
            return
        if path.name.startswith("~$"):
            # Word writes ~$-prefixed owner/lock stubs next to an open
            # document; they are tiny non-documents, not manuscripts.
            return
        try:
            raw = path.read_bytes()
            result = capture(path, raw, self._keys, self._now)
        except Exception:
            # A partially-written save or a malformed file (e.g. a .docx
            # caught mid-write) must not take down the watcher — skip this
            # event and wait for the next, well-formed save.
            _log.warning("skipped %s: could not capture", path.name, exc_info=True)
            return
        latest = self._store.latest_for_path(str(path))
        if latest is not None and (
            _content_equality_marker(latest)
            == _content_equality_marker(result.snapshot)
        ):
            return
        (self._ciphertext_dir / f"{result.snapshot.ciphertext_ref}.bin").write_bytes(
            result.ciphertext
        )
        self._store.record(result.snapshot)
        _log.info("captured %s (%d words)", path.name, result.snapshot.word_count)


# -- backend sync -----------------------------------------------------------


class BackendError(Exception):
    def __init__(self, status: int, body: str) -> None:
        self.status = status
        self.body = body
        super().__init__(f"HTTP {status}: {body}")


def _http_transport(method, url, json_body=None, headers=None):
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    try:
        with urllib.request.urlopen(req) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        raise BackendError(e.code, e.read().decode("utf-8")) from None
    return json.loads(raw) if raw else {}


def _binary_http_transport(method, url, body=None, headers=None):
    """HTTP transport for endpoints whose response body is not JSON.
    Sends `body` as a JSON-encoded request payload (when provided) and
    returns the raw response bytes."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        raise BackendError(e.code, e.read().decode("utf-8", errors="replace")) from None


class BackendClient:
    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        transport: Callable = _http_transport,
        binary_transport: Callable = _binary_http_transport,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._transport = transport
        self._binary_transport = binary_transport

    def enrol(self, email: str, password: str) -> dict:
        return self._transport(
            "POST",
            f"{self._base_url}/api/enrol",
            json_body={"email": email, "password": password},
            headers={"Content-Type": "application/json"},
        )

    def login(self, email: str, password: str) -> dict:
        return self._transport(
            "POST",
            f"{self._base_url}/api/login",
            json_body={"email": email, "password": password},
            headers={"Content-Type": "application/json"},
        )

    def upload_snapshot(self, payload: dict) -> dict:
        if not self._token:
            raise RuntimeError("BackendClient has no token — enrol first")
        return self._transport(
            "POST",
            f"{self._base_url}/api/snapshots",
            json_body=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._token}",
            },
        )

    def anchor_status(self) -> dict:
        """Fetch the author's confirmed public-anchor summary (issue #45):
        ``{"count": int, "last_anchor_at": str | None}``. Counts only
        Bitcoin-confirmed batches; pending and the fake POC receipt are
        excluded server-side. The Mac helper polls this via the sidecar to
        populate the main window's PUBLIC ANCHORS stat."""
        if not self._token:
            raise RuntimeError("BackendClient has no token — sign in first")
        return self._transport(
            "GET",
            f"{self._base_url}/api/anchor-status",
            headers={"Authorization": f"Bearer {self._token}"},
        )

    def request_proof_bundle(
        self,
        *,
        author_name: str,
        project_name: str,
        attestation_text: str,
        reveals: dict[str, str] | None = None,
    ) -> bytes:
        if not self._token:
            raise RuntimeError("BackendClient has no token — sign in first")
        body: dict = {
            "author_name": author_name,
            "project_name": project_name,
            "attestation_text": attestation_text,
        }
        if reveals:
            body["reveals"] = reveals
        return self._binary_transport(
            "POST",
            f"{self._base_url}/api/proof-bundle",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._token}",
            },
        )


def _build_upload_payload(snap: Snapshot, ciphertext: bytes, keys: Keys) -> dict:
    path_nonce, path_ciphertext = encrypt(keys.enc_key, snap.path.encode("utf-8"))
    return {
        "captured_at": snap.captured_at.isoformat(),
        "file_type": snap.file_type,
        "path_ciphertext_hex": path_ciphertext.hex(),
        "path_nonce_hex": path_nonce.hex(),
        "plaintext_hmac_hex": snap.plaintext_hmac.hex(),
        "ciphertext_ref": snap.ciphertext_ref,
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "ciphertext_nonce_hex": snap.nonce.hex(),
        "word_count": snap.word_count,
        "char_count": snap.char_count,
        "commitment_scheme": snap.commitment_scheme,
        "extractor_version": snap.extractor_version,
    }


def compute_reveals(store: "SnapshotStore", keys: Keys) -> dict[str, str]:
    """Build the per-leaf reveal map for every v2 snapshot in ``store``.

    Returned shape: ``{ciphertext_ref: reveal_key_hex}``. The publisher
    will be handed this map (inside the signed bundle) and use it to
    recompute the HMAC commitment for any leaf whose plaintext they hold.

    v1 (legacy) snapshots cannot participate — their commitment was
    computed under the raw ``mac_key``, and revealing that key would
    expose every other leaf at once.
    """
    reveals: dict[str, str] = {}
    for snap in store.list():
        if snap.commitment_scheme != COMMITMENT_SCHEME_V2:
            continue
        leaf_key = derive_leaf_key(keys.mac_key, snap.ciphertext_ref)
        reveals[snap.ciphertext_ref] = leaf_key.hex()
    return reveals


def sync_snapshots(
    store: SnapshotStore,
    ciphertext_dir: Path,
    keys: Keys,
    client: BackendClient,
    now: Callable[[], datetime],
) -> int:
    uploaded = 0
    for snap_id, snap in store.list_unsynced():
        ciphertext = (ciphertext_dir / f"{snap.ciphertext_ref}.bin").read_bytes()
        client.upload_snapshot(_build_upload_payload(snap, ciphertext, keys))
        store.mark_synced(snap_id, now())
        uploaded += 1
    return uploaded


def load_backend_config(store_dir: Path) -> dict | None:
    path = store_dir / "backend.json"
    if not path.exists():
        return None
    return json.loads(path.read_text())


def save_backend_config(store_dir: Path, config: dict) -> None:
    (store_dir / "backend.json").write_text(json.dumps(config, indent=2))


# -- passphrase + enrolment -------------------------------------------------


SALT_BYTES = 16
KEYRING_SERVICE = "blindproof"
KEYRING_USER = "passphrase"


class PassphraseCache:
    def get(self) -> str | None:  # pragma: no cover - interface
        raise NotImplementedError

    def set(self, passphrase: str) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class InMemoryPassphraseCache(PassphraseCache):
    def __init__(self, initial: str | None = None) -> None:
        self._value = initial

    def get(self) -> str | None:
        return self._value

    def set(self, passphrase: str) -> None:
        self._value = passphrase


class KeyringPassphraseCache(PassphraseCache):
    def get(self) -> str | None:
        import keyring

        return keyring.get_password(KEYRING_SERVICE, KEYRING_USER)

    def set(self, passphrase: str) -> None:
        import keyring

        keyring.set_password(KEYRING_SERVICE, KEYRING_USER, passphrase)


def init_store(
    store_dir: Path,
    cache: PassphraseCache,
    prompt: Callable[[str], str],
) -> Keys:
    salt_path = store_dir / "salt"
    if salt_path.exists():
        raise RuntimeError(
            f"store at {store_dir} is already initialised "
            f"(salt file present) — delete {salt_path} to re-init"
        )
    first = prompt("Choose a passphrase: ")
    second = prompt("Confirm passphrase: ")
    if first != second:
        raise ValueError("passphrases do not match")
    store_dir.mkdir(parents=True, exist_ok=True)
    salt = os.urandom(SALT_BYTES)
    salt_path.write_bytes(salt)
    cache.set(first)
    return derive_subkeys(derive_master_key(first, salt))


def load_keys(
    store_dir: Path,
    cache: PassphraseCache,
    prompt: Callable[[str], str],
) -> Keys:
    salt_path = store_dir / "salt"
    if not salt_path.exists():
        raise RuntimeError(
            f"no salt file at {salt_path} — run `blindproof init` first"
        )
    salt = salt_path.read_bytes()
    passphrase = cache.get()
    if passphrase is None:
        passphrase = prompt("Passphrase: ")
        cache.set(passphrase)
    return derive_subkeys(derive_master_key(passphrase, salt))


# -- CLI --------------------------------------------------------------------


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="blindproof")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="set up a new blindproof store")

    watch = subparsers.add_parser("watch", help="watch a folder for saves")
    watch.add_argument("path", help="folder to monitor")

    restore = subparsers.add_parser(
        "restore", help="decrypt a snapshot and write it out"
    )
    restore.add_argument("snapshot_id", type=int, help="snapshot id to restore")
    restore.add_argument(
        "-o", "--output", help="output file (stdout if omitted)"
    )

    enrol = subparsers.add_parser(
        "enrol", help="register this store with a backend"
    )
    enrol.add_argument("--url", required=True, help="backend base URL")
    enrol.add_argument("--email", required=True, help="account email")

    subparsers.add_parser("sync", help="push unsynced snapshots to the backend")

    return parser.parse_args(list(argv))


def _now_utc() -> datetime:
    return datetime.now(UTC)


def resolve_store_dir(env: dict[str, str] | None = None) -> Path:
    if env is None:
        env = dict(os.environ)
    override = env.get("BLINDPROOF_STORE_DIR")
    return Path(override) if override else DEFAULT_STORE_DIR


def _ensure_ciphertext_dir(store_dir: Path) -> Path:
    ct = store_dir / "ciphertext"
    ct.mkdir(parents=True, exist_ok=True)
    return ct


def watch_command(path: Path, store: SnapshotStore, ciphertext_dir: Path, keys: Keys) -> int:
    handler = SnapshotHandler(
        store=store,
        ciphertext_dir=ciphertext_dir,
        keys=keys,
        now=_now_utc,
    )
    observer = Observer()
    observer.schedule(handler, str(path), recursive=True)
    observer.start()
    _log.info("watching %s (Ctrl-C to stop)", path)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        _log.info("stopping")
    observer.stop()
    observer.join()
    return 0


def _default_prompt() -> Callable[[str], str]:
    import getpass

    return getpass.getpass


def _auth_from_env(env: dict[str, str]) -> tuple[PassphraseCache, Callable[[str], str]]:
    # Dev-only escape hatch so smoke tests and CI can run without a TTY
    # or keychain UI. Documented in test_steps.md; never use in production.
    insecure = env.get("BLINDPROOF_PASSPHRASE_INSECURE")
    if insecure is not None:
        return InMemoryPassphraseCache(initial=insecure), lambda _msg: insecure
    return KeyringPassphraseCache(), _default_prompt()


def main(argv: Sequence[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(message)s")

    store_dir = resolve_store_dir()
    store_dir.mkdir(parents=True, exist_ok=True)
    cache, prompt = _auth_from_env(dict(os.environ))

    if args.command == "init":
        init_store(store_dir, cache=cache, prompt=prompt)
        _log.info("initialised store at %s", store_dir)
        return 0

    if args.command == "watch":
        keys = load_keys(store_dir, cache=cache, prompt=prompt)
        store = SnapshotStore(store_dir / "snapshots.db")
        ciphertext_dir = _ensure_ciphertext_dir(store_dir)
        try:
            return watch_command(
                Path(args.path).expanduser(),
                store,
                ciphertext_dir,
                keys,
            )
        finally:
            store.close()

    if args.command == "restore":
        keys = load_keys(store_dir, cache=cache, prompt=prompt)
        store = SnapshotStore(store_dir / "snapshots.db")
        ciphertext_dir = _ensure_ciphertext_dir(store_dir)
        try:
            snap = store.get(args.snapshot_id)
            if snap is None:
                _log.error("no snapshot with id %d", args.snapshot_id)
                return 1
            plaintext = restore_snapshot(snap, ciphertext_dir, keys)
            if args.output:
                out = Path(args.output).expanduser()
                out.write_bytes(plaintext)
                _log.info(
                    "restored snapshot %d to %s (%d bytes)",
                    args.snapshot_id,
                    out,
                    len(plaintext),
                )
            else:
                sys.stdout.buffer.write(plaintext)
            return 0
        finally:
            store.close()

    if args.command == "enrol":
        server_password = prompt(f"Server password for {args.email}: ")
        client_obj = BackendClient(args.url)
        response = client_obj.enrol(args.email, server_password)
        save_backend_config(
            store_dir,
            {
                "url": args.url,
                "email": args.email,
                "token": response["token"],
            },
        )
        _log.info(
            "enrolled with %s as %s; token saved to %s/backend.json",
            args.url, args.email, store_dir,
        )
        return 0

    if args.command == "sync":
        config = load_backend_config(store_dir)
        if config is None:
            _log.error(
                "no backend configured — run `blindproof enrol` first"
            )
            return 1
        keys = load_keys(store_dir, cache=cache, prompt=prompt)
        store = SnapshotStore(store_dir / "snapshots.db")
        ciphertext_dir = _ensure_ciphertext_dir(store_dir)
        try:
            client_obj = BackendClient(config["url"], token=config["token"])
            uploaded = sync_snapshots(
                store, ciphertext_dir, keys, client_obj, _now_utc
            )
            _log.info("synced %d snapshot(s) to %s", uploaded, config["url"])
            return 0
        finally:
            store.close()

    return 1


if __name__ == "__main__":
    sys.exit(main())
