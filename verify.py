# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tom Dyson
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "opentimestamps-client",
#   "cryptography",
# ]
# ///
"""
verify.py — independent verifier for a BlindProof proof bundle.

Given a BlindProof proof-bundle zip (or an extracted directory of its
contents), this script:

  1. Verifies the Ed25519 signature in `bundle.sig.json` against the
     canonical bytes of `bundle.json` — the bundle's authenticity check.
  2. Verifies that `bundle_identifier_hex` inside `bundle.json` matches
     the SHA-256 of its own payload (content-addressing self-check).
  3. Optionally compares the signing public key's fingerprint against a
     pinned trust anchor — see ``EXPECTED_PUBLIC_KEY_FINGERPRINT``.
  4. Re-derives each daily Merkle root from its ordered leaves and
     compares against the root the bundle claims.
  5. Checks each OTS receipt against the Bitcoin blockchain. A local Bitcoin
     node (via the `ots` client, opentimestamps-client) is the only path that
     *independently confirms* the anchor, because it validates the chain
     itself. With no node reachable, the script can still *corroborate* the
     anchor against a public block explorer over a plain HTTPS request — but
     that is trust in the explorer, not independent confirmation (no
     proof-of-work or chain linkage is checked), so an explorer match is
     surfaced as a "not independently confirmed here" note rather than a
     confirmed-on-chain result. Genuine mismatches and known fake stubs still
     fail closed; the explorer can only ever add a note, never confirm
     independently and never fail the run. See --ots-explorer /
     --no-ots-explorer.
  6. Optionally, with ``--manuscript <path>``, recomputes the per-leaf
     HMAC for each revealed snapshot and reports whether the supplied
     manuscript matches any version captured in the bundle.

It has no dependency on BlindProof's infrastructure. Once a bundle is
issued, verification continues to work indefinitely — even if BlindProof
ceases to exist — because everything the script needs is in the bundle
itself, and Bitcoin + OpenTimestamps carry the anchor.

Run it with either:

    uv run verify.py path/to/BlindProof-<date>.zip

    python verify.py path/to/BlindProof-<date>.zip

A directory containing the unpacked zip contents is also accepted.

Trust anchor (``EXPECTED_PUBLIC_KEY_FINGERPRINT``)
--------------------------------------------------
By default this is ``None``: the verifier prints the bundle's signing
fingerprint and continues. To pin the production fingerprint, set the
constant below to the value BlindProof publishes (a 16-hex-character
string formatted as four space-separated groups of four, e.g.
"a1b2 c3d4 e5f6 0708"); any bundle signed under a different key will
then fail closed. A publisher can also pass ``--expect-fingerprint``
on the command line for a single run.

A failure mode message from the bundle publisher is not an error here —
the script reports what it can check and is transparent about what it
cannot.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SUPPORTED_VERSIONS = {"1"}
FAKE_RECEIPT_PREFIX = b"FAKE-OTS-RECEIPT-FOR-"

# BlindProof's production signing-key fingerprint, pinned here so any
# bundle signed under a different key fails closed by default. The
# fingerprint is the first 16 hex chars of SHA-256(public_key) grouped
# in fours; compare against BlindProof's published value if you want
# independent corroboration. ``--expect-fingerprint`` overrides this for
# a single run; set to ``None`` to disable the check entirely (the
# bundle's fingerprint is still printed for out-of-band comparison).
EXPECTED_PUBLIC_KEY_FINGERPRINT: str | None = "515e 2080 8334 3640"


@dataclass
class RootReport:
    index: int
    root_hash_hex: str
    leaf_count: int
    merkle_ok: bool
    merkle_detail: str = ""
    ots_ok: bool | None = None
    ots_detail: str = ""


@dataclass
class ManuscriptMatch:
    root_index: int
    leaf_index: int
    ciphertext_ref: str
    scheme: str
    captured_at: str | None = None


@dataclass
class VerifyReport:
    bundle_identifier_hex: str
    author_email: str
    enrollment_at: str | None
    roots: list[RootReport] = field(default_factory=list)
    # Authenticity — populated by ``verify_bundle_zip``; left ``None`` by
    # the legacy ``verify_bundle`` path that takes only ``bundle.json``.
    # ``None`` means the check wasn't performed and does not fail
    # ``all_pass``; ``False`` means the check was performed and failed and
    # does fail ``all_pass``.
    signature_ok: bool | None = None
    signature_detail: str = ""
    identifier_ok: bool | None = None
    identifier_detail: str = ""
    fingerprint_ok: bool | None = None
    fingerprint_detail: str = ""
    public_key_fingerprint: str = ""
    # Manuscript-match — populated only when ``--manuscript`` is supplied.
    # ``None`` means the check wasn't performed and does not poison
    # ``all_pass``. ``False`` means the check ran and no leaf matched —
    # which is a legitimate "this is not the same manuscript" signal and
    # *does* fail ``all_pass``, since the publisher asked us to confirm
    # the match.
    manuscript_match_ok: bool | None = None
    manuscript_match_detail: str = ""
    manuscript_matches: list[ManuscriptMatch] = field(default_factory=list)

    @property
    def all_pass(self) -> bool:
        # Fail closed on any explicitly-False authenticity check.
        if self.signature_ok is False:
            return False
        if self.identifier_ok is False:
            return False
        if self.fingerprint_ok is False:
            return False
        if self.manuscript_match_ok is False:
            return False
        for r in self.roots:
            if not r.merkle_ok:
                return False
            if r.ots_ok is False:  # None means unchecked — do not fail
                return False
        return True


def _build_merkle(leaves: list[bytes]) -> bytes:
    """SHA-256 Merkle root. Single-leaf trees return the leaf itself;
    on odd levels the last node is duplicated (Bitcoin-style)."""
    if not leaves:
        raise ValueError("cannot build a Merkle tree from zero leaves")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256(level[i] + level[i + 1]).digest()
            for i in range(0, len(level), 2)
        ]
    return level[0]


def _canonical(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _check_identifier(doc: dict) -> bool:
    claimed = doc.get("bundle_identifier_hex")
    if not isinstance(claimed, str):
        return False
    payload = {k: v for k, v in doc.items() if k != "bundle_identifier_hex"}
    return hashlib.sha256(_canonical(payload)).hexdigest() == claimed


OTSRunner = Callable[[bytes, bytes], tuple[bool | None, str]]
"""A callable that verifies an OTS receipt against a digest. Takes the raw
receipt bytes and the digest being anchored, returns (ots_ok, detail) where
``ots_ok`` is tri-state — see ``_classify_ots_output`` for the meaning of
``True`` / ``None`` / ``False``."""


# Markers in `ots verify` output that mean "this couldn't be confirmed here",
# as opposed to "the bundle is bad". Matched case-insensitively. The no-node
# case is the common one: opentimestamps-client can only confirm a Bitcoin
# attestation against a *local* Bitcoin node, so a publisher without Bitcoin
# Core installed hits this every time — and a valid, on-chain bundle must not
# fail on that account.
_OTS_NO_NODE_MARKERS = (
    "could not connect",
    "cookie file",
    "rpcpassword",
    "bitcoin node",
    "connection refused",
)
_OTS_PENDING_MARKERS = (
    "pending",
    "to verify manually",
    "bitcoin disabled",
)
# Markers that mean a genuine verification failure — the bundle's claim does
# not hold. These fail closed.
_OTS_FAILURE_MARKERS = (
    "does not match digest in timestamp",
    "file does not match",
    "not a timestamp file",
    "bitcoin verification failed",
    "invalid timestamp",
)


def _classify_ots_output(
    returncode: int, output: str
) -> tuple[bool | None, str]:
    """Map an ``ots verify`` run to ``(ots_ok, detail)``.

    ``ots_ok`` is tri-state, matching :class:`VerifyReport`:

    * ``True`` — anchored in Bitcoin and confirmed here.
    * ``None`` — could not be confirmed on this machine (no local Bitcoin
      node reachable, still awaiting confirmation, or ``ots`` not installed).
      This is NOT a failure: the commitment may well be anchored — the check
      simply cannot run here — so ``all_pass`` leaves it alone. Because
      opentimestamps-client only verifies a Bitcoin attestation against a
      local node, this is the *expected* outcome for a publisher without one.
    * ``False`` — a genuine failure: the receipt does not commit to the root,
      the receipt is malformed, or a reachable node reports the attestation
      is wrong. Fails closed.
    """
    text = output.strip()
    last = text.splitlines()[-1] if text else ""
    low = text.lower()

    if returncode == 0:
        return True, last or "Anchored in Bitcoin and confirmed."

    # Fail closed on the unambiguous "the claim is wrong" signals first.
    if any(m in low for m in _OTS_FAILURE_MARKERS):
        return False, last or "OpenTimestamps verification failed."

    if any(m in low for m in _OTS_NO_NODE_MARKERS):
        return None, (
            "Bitcoin anchor not confirmed here: no local Bitcoin node was "
            "reachable. opentimestamps-client checks a Bitcoin attestation "
            "against a local node, so this is expected on a machine without "
            "Bitcoin Core — it does not mean the timestamp is missing. To "
            "confirm the anchor independently, re-run on a host running "
            "bitcoind, or check the receipt at https://opentimestamps.org."
        )

    if any(m in low for m in _OTS_PENDING_MARKERS):
        return None, (
            "Bitcoin anchor still pending: the OpenTimestamps calendars have "
            "not yet folded this commitment into a Bitcoin block (this can "
            "take a few hours after a save). Re-run later to confirm."
        )

    return None, (
        "Bitcoin anchor not confirmed here — the OpenTimestamps result could "
        "not be interpreted, so it is reported as unverified rather than "
        "failed. Signature and Merkle structure are unaffected. Raw ots "
        f"output: {last}"
    )


def verify_bundle(bundle_json_bytes: bytes) -> VerifyReport:
    """Verify a bundle's Merkle structure. OTS verification is not
    performed here — run `verify_bundle_full()` for the end-to-end check
    including Bitcoin anchoring."""
    doc = json.loads(bundle_json_bytes)
    version = doc.get("version")
    if version not in SUPPORTED_VERSIONS:
        raise ValueError(
            f"unsupported bundle version {version!r} "
            f"(this verify.py supports {sorted(SUPPORTED_VERSIONS)})"
        )

    report = VerifyReport(
        bundle_identifier_hex=doc.get("bundle_identifier_hex", ""),
        author_email=doc.get("author_email", ""),
        enrollment_at=doc.get("enrollment_at"),
    )

    for i, root in enumerate(doc.get("roots", [])):
        leaves_hex: list[str] = root.get("leaves_hex", [])
        claimed_root_hex: str = root.get("root_hash_hex", "")
        try:
            leaves = [bytes.fromhex(h) for h in leaves_hex]
            computed_root = _build_merkle(leaves)
            ok = computed_root.hex() == claimed_root_hex
            detail = (
                "Merkle root re-derived and matches claim."
                if ok
                else (
                    f"Expected root {claimed_root_hex}, "
                    f"re-derived {computed_root.hex()}."
                )
            )
        except Exception as exc:
            ok = False
            detail = f"Merkle re-derivation failed: {exc}"

        report.roots.append(
            RootReport(
                index=i,
                root_hash_hex=claimed_root_hex,
                leaf_count=len(leaves_hex),
                merkle_ok=ok,
                merkle_detail=detail,
            )
        )

    return report


def _ots_cli_runner(receipt: bytes, digest: bytes) -> tuple[bool | None, str]:
    """Default OTS runner — writes the receipt to a tempfile and runs
    `ots verify -d <digest_hex> <timestamp_file>`, then classifies the
    result via ``_classify_ots_output``.

    The positional argument to `ots verify` is the *timestamp file* (the
    `.ots` sidecar), not the target. `-d` feeds the pre-computed digest the
    receipt commits to, which is what we have — we never have the original
    file, only its HMAC. Invoking `ots verify <target>` would treat <target>
    as a timestamp file and fail with "not a timestamp file".

    Returns the tri-state ``ots_ok`` (see ``_classify_ots_output``): a
    reachable-node confirmation is ``True``; a missing node, missing `ots`
    binary, or pending receipt is ``None`` (unconfirmed here, not a
    failure); a genuine mismatch is ``False``.
    """
    with tempfile.TemporaryDirectory() as tmp:
        ots_path = os.path.join(tmp, "root.bin.ots")
        with open(ots_path, "wb") as fh:
            fh.write(receipt)
        try:
            proc = subprocess.run(
                ["ots", "verify", "-d", digest.hex(), ots_path],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except FileNotFoundError:
            return None, (
                "`ots` command not found, so the Bitcoin anchor was not "
                "checked here. `uv run verify.py .` installs "
                "opentimestamps-client automatically via the PEP 723 header; "
                "or `pip install opentimestamps-client` and re-run."
            )
        except subprocess.TimeoutExpired:
            return None, (
                "`ots verify` timed out before the Bitcoin anchor could be "
                "checked (the OpenTimestamps calendars may be slow or "
                "unreachable). Signature and Merkle checks are unaffected; "
                "re-run to retry."
            )
        output = (proc.stdout or "") + (proc.stderr or "")
        return _classify_ots_output(proc.returncode, output)


# Without a local node, a publisher can still *corroborate* a Bitcoin anchor:
# read the attested block header from a public block explorer and reuse the
# OpenTimestamps library's own ``verify_against_blockheader`` (no novel crypto —
# we only add a stdlib HTTP fetch of a public header). This is trust in the
# explorer, NOT independent confirmation: we get a header the explorer chose and
# check only self-consistency + merkleroot match, with no proof-of-work or
# chain-linkage validation, so a cooperating/compromised explorer could serve a
# forged header. The match is therefore surfaced as a note (tri-state None),
# never as a confirmed-on-chain True — that is reserved for a local node, or a
# future SPV-to-checkpoint path. Endpoints are overridable (and explorers are
# independent of BlindProof) so no single explorer is a hard dependency. See
# issue #38 and the SPV follow-up for genuinely node-less confirmation.
_DEFAULT_OTS_EXPLORERS = (
    "https://blockstream.info/api",
    "https://mempool.space/api",
)
_OTS_EXPLORER_ENV = "BLINDPROOF_OTS_EXPLORERS"
_OTS_EXPLORER_TIMEOUT_SECONDS = 20


def _resolve_explorers(explorers=None) -> tuple[str, ...]:
    """Resolve the explorer base-URL list: an explicit argument wins, then the
    ``BLINDPROOF_OTS_EXPLORERS`` env var (comma-separated), then the built-in
    defaults. Trailing slashes are trimmed so URL joins stay clean."""
    if explorers:
        return tuple(u.rstrip("/") for u in explorers)
    raw = os.environ.get(_OTS_EXPLORER_ENV, "").strip()
    if raw:
        return tuple(
            u.strip().rstrip("/") for u in raw.split(",") if u.strip()
        )
    return _DEFAULT_OTS_EXPLORERS


def _http_get_text(opener: Callable, url: str, timeout: float) -> str:
    with opener(url, timeout=timeout) as resp:
        return resp.read().decode().strip()


def _fetch_block_header(
    height: int, *, explorers, opener: Callable, timeout: float
):
    """Fetch the header for Bitcoin block ``height`` from the first reachable
    explorer. Returns ``(CBlockHeader, base_url)`` on success or
    ``(None, reason)`` if every explorer failed.

    Esplora API shape (blockstream.info / mempool.space):
    ``GET /block-height/{h}`` → block hash; ``GET /block/{hash}/header`` →
    the raw 80-byte header as hex. We deserialise that with python-bitcoinlib
    (no hand-built byte-order juggling) and self-check that it hashes to the
    returned block hash, so a malformed or inconsistent explorer response is
    rejected rather than trusted."""
    from bitcoin.core import CBlockHeader, b2lx

    reasons = []
    for base in explorers:
        try:
            block_hash = _http_get_text(
                opener, f"{base}/block-height/{height}", timeout
            )
            header_hex = _http_get_text(
                opener, f"{base}/block/{block_hash}/header", timeout
            )
            header = CBlockHeader.deserialize(bytes.fromhex(header_hex))
            if b2lx(header.GetHash()) != block_hash:
                reasons.append(
                    f"{base}: returned header does not hash to block "
                    f"{block_hash}"
                )
                continue
            return header, base
        except Exception as exc:  # network error, bad hex, malformed header
            reasons.append(f"{base}: {exc}")
            continue
    return None, "; ".join(reasons) if reasons else "no explorers configured"


def _ots_explorer_runner(
    receipt: bytes,
    digest: bytes,
    *,
    explorers=None,
    opener: Callable | None = None,
    timeout: float = _OTS_EXPLORER_TIMEOUT_SECONDS,
) -> tuple[bool | None, str]:
    """Corroborate a receipt's Bitcoin anchor against a public block explorer,
    with no local node. Returns the tri-state ``ots_ok`` (see
    ``_classify_ots_output``) — but NEVER ``True``: an explorer match is trust
    in that explorer, not independent confirmation, so a match returns ``None``
    (a note). ``False`` is returned only for the explorer-independent
    digest-binding failure; an unreachable or mismatching explorer is ``None``.
    ``opener`` and ``explorers`` are injectable so tests stay hermetic."""
    if opener is None:
        opener = urllib.request.urlopen
    explorers = _resolve_explorers(explorers)

    try:
        from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
        from opentimestamps.core.serialize import BytesDeserializationContext
        from opentimestamps.core.timestamp import DetachedTimestampFile
    except ImportError as exc:
        return None, (
            "Bitcoin anchor not confirmed via explorer: the opentimestamps "
            f"library is unavailable ({exc})."
        )

    dtf = DetachedTimestampFile.deserialize(BytesDeserializationContext(receipt))

    # Bind the receipt to the root we were asked to verify — the same check
    # `ots verify -d <digest>` performs. A genuine receipt for a *different*
    # document must not be accepted as anchoring this root. This is independent
    # of any explorer, so it fails closed.
    if dtf.file_digest != digest:
        return False, (
            "OTS receipt does not commit to this Merkle root: the receipt's "
            f"digest ({dtf.file_digest.hex()}) does not match the root being "
            f"verified ({digest.hex()})."
        )

    btc = [
        (msg, att)
        for msg, att in dtf.timestamp.all_attestations()
        if isinstance(att, BitcoinBlockHeaderAttestation)
    ]
    if not btc:
        return None, (
            "Bitcoin anchor still pending: the OpenTimestamps calendars have "
            "not yet folded this commitment into a Bitcoin block (this can "
            "take a few hours after a save). Re-run later to confirm."
        )

    fetch_failures: list[str] = []
    mismatches: list[int] = []
    for msg, att in sorted(btc, key=lambda p: p[1].height):
        header, where = _fetch_block_header(
            att.height, explorers=explorers, opener=opener, timeout=timeout
        )
        if header is None:
            fetch_failures.append(where)
            continue
        try:
            block_time = att.verify_against_blockheader(msg, header)
        except Exception:
            mismatches.append(att.height)
            continue
        when = datetime.fromtimestamp(block_time, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"
        )
        # NOTE the tri-state: an explorer match is corroboration *trusted to
        # that explorer*, not independent confirmation, so it returns None (a
        # note) — never True. The explorer hands us a header it also chose; we
        # check only that the header is self-consistent and that its merkleroot
        # matches the receipt. There is no proof-of-work, difficulty, or
        # chain-linkage check, so a cooperating or compromised explorer could
        # supply a forged header (including a forged block time). True is
        # reserved for a local node — or a future SPV-to-checkpoint path — that
        # validated the chain itself.
        return None, (
            f"Consistent with Bitcoin block {att.height} ({when}) per public "
            f"block explorer {where} — trusted to that explorer, not "
            f"independently validated against Bitcoin's chain (no proof-of-work "
            f"or chain linkage is checked here). To confirm independently, "
            f"re-run with a local Bitcoin node or check the receipt at "
            f"https://opentimestamps.org."
        )

    # A fetched-but-wrong header is a third party's say-so — surface it, but do
    # NOT fail closed on it (return None, not False). Only the local-node path
    # is authoritative enough to report a genuine OTS FAIL.
    if mismatches:
        return None, (
            "Bitcoin anchor not confirmed via explorer: the explorer returned "
            f"block {mismatches[0]} whose merkleroot does not match this "
            "receipt. Not treating a third party's response as a failure — "
            "re-run on a host running bitcoind to check against a "
            "fully-validated chain."
        )
    if fetch_failures:
        return None, (
            "Bitcoin anchor not confirmed here: could not reach a public block "
            f"explorer ({'; '.join(fetch_failures)}). The receipt may well be "
            "anchored — re-run when online, on a host running bitcoind, or "
            "check the receipt at https://opentimestamps.org."
        )
    return None, "Bitcoin anchor not confirmed via explorer."


def make_default_ots_runner(
    *,
    explorers=None,
    use_explorer: bool = True,
    cli_runner: OTSRunner | None = None,
    explorer_runner: Callable | None = None,
) -> OTSRunner:
    """Build the default OTS runner: try the local node (`ots` CLI) first — the
    only path that independently confirms the anchor, since a node validates the
    chain itself — and only when it cannot confirm here (``None``: no node
    reachable, or pending) consult a public block explorer for a corroborating
    note. A CLI ``True``/``False`` is authoritative and returned as-is; the
    explorer can only ever turn a ``None`` into a more-informative ``None`` (a
    "consistent with block N per <explorer>" note), never into a ``True`` and
    never into a failure."""
    cli = cli_runner or _ots_cli_runner

    def runner(receipt: bytes, digest: bytes) -> tuple[bool | None, str]:
        ok, detail = cli(receipt, digest)
        if ok is None and use_explorer:
            if explorer_runner is not None:
                return explorer_runner(receipt, digest)
            return _ots_explorer_runner(receipt, digest, explorers=explorers)
        return ok, detail

    return runner


def verify_bundle_full(
    bundle_json_bytes: bytes,
    *,
    ots_runner: OTSRunner | None = None,
) -> VerifyReport:
    """Verify Merkle structure AND OTS receipts. `ots_runner` is
    injectable so tests don't shell out; in production it defaults to the
    local `ots` CLI with a public-block-explorer fallback that *corroborates*
    the Bitcoin anchor when no node is present (a note, not independent
    confirmation — see #38)."""
    report = verify_bundle(bundle_json_bytes)
    doc = json.loads(bundle_json_bytes)

    runner: OTSRunner = ots_runner or make_default_ots_runner()

    for i, root in enumerate(doc.get("roots", [])):
        rr = report.roots[i]
        receipt_b64 = root.get("receipt_b64")
        if receipt_b64 is None:
            rr.ots_detail = "No OTS receipt present for this root yet."
            continue

        receipt = base64.b64decode(receipt_b64)
        if receipt.startswith(FAKE_RECEIPT_PREFIX):
            rr.ots_ok = False
            rr.ots_detail = (
                "NOT ANCHORED: this receipt is a BlindProof POC test stub, "
                "not a real OpenTimestamps receipt. Bundles produced with "
                "the real OTS submitter will verify against Bitcoin."
            )
            continue

        try:
            digest = bytes.fromhex(rr.root_hash_hex)
            ok, detail = runner(receipt, digest)
            rr.ots_ok = ok  # tri-state: True / None (unconfirmed) / False
            if detail:
                rr.ots_detail = detail
            elif ok is True:
                rr.ots_detail = "Anchored in Bitcoin."
            elif ok is None:
                rr.ots_detail = "Bitcoin anchor not confirmed here."
            else:
                rr.ots_detail = "OpenTimestamps verification failed."
        except Exception as exc:
            rr.ots_ok = False
            rr.ots_detail = f"OTS verification raised: {exc}"

    return report


def _load_bundle_files(source: str | bytes) -> tuple[bytes, bytes]:
    """Return (bundle_json_bytes, sig_json_bytes) from either a zip path,
    a directory path, or raw zip bytes. Raises ``ValueError`` with a
    user-facing message when bundle.sig.json is absent — fail closed."""
    if isinstance(source, (bytes, bytearray)):
        with zipfile.ZipFile(io.BytesIO(source), "r") as zf:
            return _read_pair_from_zip(zf)

    p = Path(source)
    if p.is_dir():
        bj = p / "bundle.json"
        sj = p / "bundle.sig.json"
        if not bj.exists():
            raise ValueError(f"bundle.json not found in {p}")
        if not sj.exists():
            raise ValueError(f"bundle.sig.json not found in {p}")
        return bj.read_bytes(), sj.read_bytes()

    if p.is_file() and zipfile.is_zipfile(p):
        with zipfile.ZipFile(p, "r") as zf:
            return _read_pair_from_zip(zf)

    if p.is_file() and p.suffix == ".json":
        raise ValueError(
            f"{p} looks like a single JSON file. The verifier needs the "
            f"full proof-bundle zip (or a directory containing both "
            f"bundle.json and bundle.sig.json) so the Ed25519 signature "
            f"can be checked. Pass the BlindProof-<date>.zip the bundle "
            f"shipped as."
        )

    raise ValueError(
        f"could not read a proof bundle from {p}: expected a zip file or "
        f"a directory containing bundle.json + bundle.sig.json."
    )


def _read_pair_from_zip(zf: zipfile.ZipFile) -> tuple[bytes, bytes]:
    names = set(zf.namelist())
    if "bundle.json" not in names:
        raise ValueError("bundle.json missing from the proof bundle zip.")
    if "bundle.sig.json" not in names:
        raise ValueError(
            "bundle.sig.json missing from the proof bundle zip — refusing "
            "to verify an unsigned bundle."
        )
    return zf.read("bundle.json"), zf.read("bundle.sig.json")


def _verify_signature(
    canonical: bytes, sig_doc: dict
) -> tuple[bool, str, str]:
    """Verify the Ed25519 signature in ``sig_doc`` against ``canonical``.
    Returns (ok, detail, public_key_fingerprint).

    ``sig_doc`` is the parsed bundle.sig.json. The public key it carries
    is what we verify against — trust comes from comparing the
    fingerprint to a known good value (see ``_verify_fingerprint``)."""
    try:
        algorithm = sig_doc.get("algorithm", "")
        if algorithm != "Ed25519":
            return False, f"unsupported signature algorithm {algorithm!r}", ""
        sig_b64 = sig_doc["signature_b64"]
        pub_b64 = sig_doc["public_key_b64"]
        signature = base64.b64decode(sig_b64)
        public_key_bytes = base64.b64decode(pub_b64)
    except (KeyError, ValueError, TypeError) as exc:
        return False, f"malformed bundle.sig.json: {exc}", ""

    fingerprint = _fingerprint(public_key_bytes)

    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
            signature, canonical
        )
    except InvalidSignature:
        return (
            False,
            "Ed25519 signature does not match the canonical bundle bytes.",
            fingerprint,
        )
    except Exception as exc:  # malformed public key, etc.
        return False, f"signature check raised: {exc}", fingerprint

    return True, "Ed25519 signature verifies against bundle.json.", fingerprint


def _fingerprint(public_key_bytes: bytes) -> str:
    """Match the formatting in backend/api/signing.py: first 16 hex
    chars of SHA-256(pubkey), grouped in fours separated by spaces."""
    digest = hashlib.sha256(public_key_bytes).hexdigest()[:16]
    return " ".join(digest[i : i + 4] for i in range(0, 16, 4))


def _verify_fingerprint(
    actual: str, expected: str | None
) -> tuple[bool | None, str]:
    """Compare a pinned fingerprint to the bundle's. ``expected = None``
    means "no pin set" — return ``(None, …)`` so ``all_pass`` doesn't
    treat it as a failure, but always print the actual value for the
    publisher to compare out-of-band."""
    if expected is None:
        return None, (
            f"public key fingerprint: {actual} "
            f"(no trust anchor pinned; compare against BlindProof's "
            f"published fingerprint out-of-band, or pass "
            f"--expect-fingerprint to fail closed on mismatch)."
        )
    if actual.strip().lower() == expected.strip().lower():
        return True, f"public key fingerprint matches pinned anchor: {actual}"
    return (
        False,
        f"public key fingerprint mismatch — expected {expected!r}, "
        f"got {actual!r}.",
    )


PLAIN_TEXT_SUFFIXES = frozenset({".md", ".txt"})


def _read_manuscript_text(path: Path) -> str:
    """Match the client's plaintext extraction so the HMAC math closes:
    UTF-8 with optional BOM, normalise CRLF → LF. Author-supplied files
    are very likely to have at least one of those quirks."""
    raw = path.read_bytes()
    return raw.decode("utf-8-sig").replace("\r\n", "\n")


def _check_manuscript_match(
    doc: dict, manuscript_path: str
) -> tuple[bool, str, list[ManuscriptMatch]]:
    """Walk every reveal in the bundle; return (ok, detail, matches).

    A reveal entry consists of (leaf_index, scheme, reveal_key_hex,
    ciphertext_ref). For each, recompute HMAC-SHA256(reveal_key,
    manuscript_text) and compare against the leaf at ``leaf_index`` in
    the same root. ``ok`` is True iff at least one reveal matches.
    """
    p = Path(manuscript_path)
    if not p.exists():
        return False, f"manuscript file not found: {manuscript_path}", []
    if p.suffix and p.suffix not in PLAIN_TEXT_SUFFIXES:
        return False, (
            f"unsupported manuscript file type {p.suffix!r}; only "
            f"{sorted(PLAIN_TEXT_SUFFIXES)} are recognised by the verifier."
        ), []

    text = _read_manuscript_text(p)
    text_bytes = text.encode("utf-8")

    matches: list[ManuscriptMatch] = []
    total_reveals = 0
    for ri, root in enumerate(doc.get("roots", [])):
        leaves = root.get("leaves_hex", [])
        for reveal in root.get("reveals", []) or []:
            total_reveals += 1
            try:
                idx = int(reveal["leaf_index"])
                key = bytes.fromhex(reveal["reveal_key_hex"])
                expected_leaf_hex = leaves[idx]
            except (KeyError, ValueError, IndexError, TypeError):
                continue
            digest = hmac.new(key, text_bytes, hashlib.sha256).digest()
            if digest.hex() == expected_leaf_hex.lower():
                matches.append(
                    ManuscriptMatch(
                        root_index=ri,
                        leaf_index=idx,
                        ciphertext_ref=str(reveal.get("ciphertext_ref", "")),
                        scheme=str(reveal.get("scheme", "")),
                    )
                )

    if total_reveals == 0:
        return False, (
            "bundle contains no reveal entries — manuscript-match cannot "
            "be checked. Either the bundle was generated by a client "
            "that predates the reveal-token flow, or every snapshot in "
            "the bundle uses the legacy v1-mac-key scheme."
        ), []

    if matches:
        when = ", ".join(
            f"snapshot {m.ciphertext_ref} (root #{m.root_index + 1}, "
            f"leaf #{m.leaf_index + 1})"
            for m in matches
        )
        return True, (
            f"MATCHED: the manuscript matches {len(matches)} snapshot"
            f"{'s' if len(matches) != 1 else ''} in this bundle — {when}."
        ), matches

    return False, (
        f"NOT MATCHED: this manuscript does not match any of the "
        f"{total_reveals} revealed snapshot"
        f"{'s' if total_reveals != 1 else ''} in the bundle. The bundle "
        f"is structurally valid; the manuscript you supplied is not the "
        f"version of the file the author captured."
    ), []


def verify_bundle_zip(
    source: str | bytes,
    *,
    ots_runner: OTSRunner | None = None,
    expect_fingerprint: str | None = None,
    skip_ots: bool = False,
    manuscript_path: str | None = None,
) -> VerifyReport:
    """End-to-end verification entry point. ``source`` is a path to the
    BlindProof zip, a path to a directory containing the unpacked
    bundle, or raw zip bytes. Verifies signature, identifier,
    fingerprint, Merkle structure, and (unless skipped) OTS receipts.

    Fails closed on missing bundle.sig.json, invalid signature,
    identifier mismatch, or pinned fingerprint mismatch."""
    bundle_json_bytes, sig_json_bytes = _load_bundle_files(source)

    if skip_ots:
        report = verify_bundle(bundle_json_bytes)
    else:
        report = verify_bundle_full(bundle_json_bytes, ots_runner=ots_runner)

    # 1. Signature
    try:
        sig_doc = json.loads(sig_json_bytes)
    except json.JSONDecodeError as exc:
        report.signature_ok = False
        report.signature_detail = f"bundle.sig.json is not valid JSON: {exc}"
        return report

    sig_ok, sig_detail, fingerprint = _verify_signature(
        bundle_json_bytes, sig_doc
    )
    report.signature_ok = sig_ok
    report.signature_detail = sig_detail
    report.public_key_fingerprint = fingerprint

    # 2. Identifier
    try:
        doc = json.loads(bundle_json_bytes)
    except json.JSONDecodeError as exc:
        report.identifier_ok = False
        report.identifier_detail = f"bundle.json is not valid JSON: {exc}"
        return report

    id_ok = _check_identifier(doc)
    report.identifier_ok = id_ok
    report.identifier_detail = (
        "bundle_identifier_hex matches SHA-256 of the canonical payload."
        if id_ok
        else (
            "bundle_identifier_hex does not match SHA-256 of the "
            "canonical payload — bundle.json may have been altered."
        )
    )

    # 3. Fingerprint (only meaningful if signature_ok — a forged
    # signature might carry a forged pubkey too, but at least we tried).
    expected = expect_fingerprint if expect_fingerprint is not None else EXPECTED_PUBLIC_KEY_FINGERPRINT
    fp_ok, fp_detail = _verify_fingerprint(fingerprint, expected)
    report.fingerprint_ok = fp_ok
    report.fingerprint_detail = fp_detail

    # 4. Manuscript match (only when the publisher passed --manuscript).
    if manuscript_path is not None:
        m_ok, m_detail, matches = _check_manuscript_match(doc, manuscript_path)
        report.manuscript_match_ok = m_ok
        report.manuscript_match_detail = m_detail
        report.manuscript_matches = matches

    return report


def _render_report(report: VerifyReport) -> str:
    lines = [
        "BlindProof bundle verification",
        "==============================",
        f"Bundle identifier: {report.bundle_identifier_hex}",
        f"Author:            {report.author_email}",
        f"Enrolled at:       {report.enrollment_at}",
    ]
    if report.signature_ok is not None:
        sig_status = "PASS" if report.signature_ok else "FAIL"
        lines.append(f"")
        lines.append(f"  [{sig_status}] signature: {report.signature_detail}")
        id_status = "PASS" if report.identifier_ok else "FAIL"
        lines.append(f"  [{id_status}] identifier: {report.identifier_detail}")
        if report.fingerprint_ok is True:
            lines.append(f"  [PASS] fingerprint: {report.fingerprint_detail}")
        elif report.fingerprint_ok is False:
            lines.append(f"  [FAIL] fingerprint: {report.fingerprint_detail}")
        else:
            lines.append(f"  [WARN] {report.fingerprint_detail}")
    if report.manuscript_match_ok is True:
        lines.append(f"  [PASS] manuscript: {report.manuscript_match_detail}")
    elif report.manuscript_match_ok is False:
        lines.append(f"  [FAIL] manuscript: {report.manuscript_match_detail}")
    lines.append("")
    lines.append(f"Merkle roots checked: {len(report.roots)}")
    for r in report.roots:
        status = "PASS" if r.merkle_ok else "FAIL"
        lines.append(
            f"  [{status}] root #{r.index + 1} "
            f"({r.leaf_count} {'leaf' if r.leaf_count == 1 else 'leaves'}) — "
            f"{r.merkle_detail}"
        )
        if r.ots_ok is True:
            lines.append(f"         OTS: anchored in Bitcoin. {r.ots_detail}")
        elif r.ots_ok is False:
            lines.append(f"         OTS FAIL: {r.ots_detail}")
        elif r.ots_detail:
            lines.append(f"         OTS: {r.ots_detail}")

    lines.append("")
    lines.append("Overall: " + ("PASS" if report.all_pass else "FAIL"))
    # When the verdict is PASS but a Bitcoin anchor wasn't confirmed on this
    # machine, say so under the verdict — a reader skimming to "PASS" should
    # not take it as a confirmed-on-chain claim it isn't.
    if report.all_pass:
        unconfirmed = sum(1 for r in report.roots if r.ots_ok is None)
        if unconfirmed:
            lines.append(
                f"         (Signature and Merkle structure verified. "
                f"{unconfirmed} Bitcoin anchor"
                f"{'' if unconfirmed == 1 else 's'} not confirmed on this "
                f"machine — see the OTS notes above for how to confirm.)"
            )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "bundle",
        help=(
            "path to the BlindProof proof-bundle zip (preferred), or to a "
            "directory containing bundle.json + bundle.sig.json."
        ),
    )
    parser.add_argument(
        "--expect-fingerprint",
        default=None,
        help=(
            "pin a public-key fingerprint (e.g. 'a1b2 c3d4 e5f6 0708'). "
            "Verification fails closed if the bundle was signed under a "
            "different key. Overrides EXPECTED_PUBLIC_KEY_FINGERPRINT."
        ),
    )
    parser.add_argument(
        "--skip-ots",
        action="store_true",
        help=(
            "skip the OpenTimestamps/Bitcoin checks (signature + Merkle "
            "structure are still verified). Useful when the `ots` CLI "
            "isn't installed or the network is unavailable."
        ),
    )
    parser.add_argument(
        "--ots-explorer",
        action="append",
        default=None,
        metavar="URL",
        help=(
            "public block-explorer API base URL used to corroborate the "
            "Bitcoin anchor when no local node is present (Esplora-compatible, "
            "e.g. https://blockstream.info/api). Repeatable; tried in order. "
            "Overrides the defaults and the BLINDPROOF_OTS_EXPLORERS env var. "
            "An explorer match is a note trusted to that explorer, not "
            "independent confirmation."
        ),
    )
    parser.add_argument(
        "--no-ots-explorer",
        action="store_true",
        help=(
            "do not consult a public block explorer; check the Bitcoin anchor "
            "only against a local Bitcoin node (`ots verify`), the sole path "
            "that independently confirms it. Without a node the anchor is "
            "reported 'not confirmed here'."
        ),
    )
    parser.add_argument(
        "--manuscript",
        default=None,
        help=(
            "path to a manuscript file (.md or .txt) the bundle is "
            "claimed to match. The verifier will recompute the per-leaf "
            "HMAC for each revealed snapshot and report MATCHED if any "
            "leaf's commitment is reproduced from the supplied bytes. "
            "Without this flag, the manuscript-match check is skipped."
        ),
    )
    args = parser.parse_args(argv)

    ots_runner = None
    if not args.skip_ots:
        ots_runner = make_default_ots_runner(
            explorers=args.ots_explorer,
            use_explorer=not args.no_ots_explorer,
        )

    try:
        report = verify_bundle_zip(
            args.bundle,
            ots_runner=ots_runner,
            expect_fingerprint=args.expect_fingerprint,
            skip_ots=args.skip_ots,
            manuscript_path=args.manuscript,
        )
    except (ValueError, FileNotFoundError) as exc:
        print(f"verify.py: {exc}", file=sys.stderr)
        return 2

    print(_render_report(report))
    return 0 if report.all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
