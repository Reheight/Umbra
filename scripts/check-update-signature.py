#!/usr/bin/env python3
"""Check an update package's signature before it is published.

    python3 scripts/check-update-signature.py PACKAGE.sig VERSION PUBKEY

PACKAGE.sig is the `.sig` file `tauri build` writes beside an update package
(PACKAGE is the file next to it), VERSION the release's version and PUBKEY
the app's `plugins.updater.pubkey` (empty: only the version is checked).

The app refuses a package unless its minisign signature verifies against
that public key and the signature's trusted comment names the version the
manifest announces (`requireSignedVersion`). A release that fails here would
be refused by every installed copy, so it is stopped before it is published.

Needs only Python 3 and the openssl command (Ed25519 verification).
"""

import base64
import hashlib
import os
import subprocess
import sys
import tempfile

# DER prefix of an Ed25519 SubjectPublicKeyInfo; the 32 key bytes follow.
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def fail(msg):
    print(f"::error::{msg}")
    sys.exit(1)


def lines(b64_text, what):
    try:
        text = base64.b64decode(b64_text.strip(), validate=True).decode()
    except Exception:
        fail(f"{what} is not base64-encoded minisign text")
    return [line for line in text.splitlines() if line.strip()]


def ed25519_ok(pk, msg, sig):
    """Verify with openssl, which every runner has."""
    with tempfile.TemporaryDirectory() as d:
        pem = os.path.join(d, "pk.pem")
        with open(pem, "w") as f:
            f.write("-----BEGIN PUBLIC KEY-----\n")
            f.write(base64.b64encode(ED25519_SPKI + pk).decode() + "\n")
            f.write("-----END PUBLIC KEY-----\n")
        m, s = os.path.join(d, "msg"), os.path.join(d, "sig")
        with open(m, "wb") as f:
            f.write(msg)
        with open(s, "wb") as f:
            f.write(sig)
        r = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pem, "-rawin", "-in", m, "-sigfile", s],
            capture_output=True,
        )
        return r.returncode == 0


def main():
    if len(sys.argv) != 4:
        fail("usage: check-update-signature.py PACKAGE.sig VERSION PUBKEY")
    sig_path, version, pubkey = sys.argv[1:]
    name = os.path.basename(sig_path)

    with open(sig_path) as f:
        sig_lines = lines(f.read(), name)
    if len(sig_lines) != 4 or not sig_lines[2].startswith("trusted comment: "):
        fail(f"{name} is not a minisign signature")
    raw = base64.b64decode(sig_lines[1])
    if len(raw) != 74 or raw[:2] not in (b"ED", b"Ed"):
        fail(f"{name} has an unknown signature algorithm")
    alg, key_id, signature = raw[:2], raw[2:10], raw[10:]
    trusted = sig_lines[2][len("trusted comment: "):]
    global_sig = base64.b64decode(sig_lines[3])

    fields = dict(f.split(":", 1) for f in trusted.split("\t") if ":" in f)
    signed = fields.get("version", "").removeprefix("v")
    if signed != version.removeprefix("v"):
        fail(f"{name} is signed for version {signed or '(none)'}, not {version}: installed copies would refuse it")

    if not pubkey.strip():
        print(f"{name}: signed for {version} (no updater key in the app yet, so the key is not checked)")
        return
    pk_lines = lines(pubkey, "plugins.updater.pubkey")
    pk_raw = base64.b64decode(pk_lines[-1])
    if len(pk_raw) != 42 or pk_raw[:2] != b"Ed":
        fail("plugins.updater.pubkey is not a minisign public key")
    if pk_raw[2:10] != key_id:
        fail(f"{name} was signed by key {key_id[::-1].hex().upper()}, but the app trusts {pk_raw[2:10][::-1].hex().upper()}: installed copies would refuse it")
    pk = pk_raw[10:]

    package = sig_path[: -len(".sig")]
    with open(package, "rb") as f:
        data = f.read()
    msg = hashlib.blake2b(data).digest() if alg == b"ED" else data
    if not ed25519_ok(pk, msg, signature):
        fail(f"{name} does not verify against {os.path.basename(package)}")
    if not ed25519_ok(pk, signature + trusted.encode(), global_sig):
        fail(f"{name}: the trusted comment's signature does not verify")
    print(f"{name}: signed for {version} by the app's updater key")


main()
