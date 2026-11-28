"""Cryptography for the USB key and for biometric templates.

USB key file: an Ed25519 private key encrypted with a key derived from the user's PIN (scrypt) using AES-256-GCM.
The public header (device id, public key) is bound to the ciphertext as AEAD associated data. The server verifies
signatures against the public key stored in SQLite, so a copied file is useless without the PIN, and a file copied
to another stick is additionally rejected by the volume-serial binding (see service.py).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT, VERSION = "netsentinel-usbkey", 1
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
MIN_PIN_LEN = 6
DEVICE_ID_RE = re.compile(r"USB-[0-9A-F]{16}")
MAX_KEYFILE_BYTES = 8192


class KeyFileError(Exception):
    pass


class BadPin(KeyFileError):
    pass


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


def pin_problem(pin: str) -> Optional[str]:
    if not isinstance(pin, str) or len(pin) < MIN_PIN_LEN:
        return f"PIN/passphrase must be at least {MIN_PIN_LEN} characters"
    if len(set(pin)) < 3:
        return "PIN/passphrase is too repetitive"
    return None


def _kdf(pin: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(pin.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=256 * 1024 * 1024)


def new_device_id() -> str:
    return "USB-" + secrets.token_hex(8).upper()


def public_raw(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(pub_raw: bytes) -> str:
    return hashlib.sha256(pub_raw).hexdigest()


def _aad(device_id: str, public_key_b64: str) -> bytes:
    return f"{FORMAT}|{VERSION}|{device_id}|{public_key_b64}".encode("ascii")


def create_keyfile(device_id: str, pin: str, server_box: Optional["SecretBox"] = None) -> tuple[dict, bytes]:
    """Generate a key pair and return (key-file document, raw public key). The private key exists only inside the
    encrypted document; callers must not keep it."""
    problem = pin_problem(pin)
    if problem:
        raise ValueError(problem)
    priv = Ed25519PrivateKey.generate()
    pub = public_raw(priv)
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _kdf(pin, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    pub_b64 = b64e(pub)
    ct = AESGCM(key).encrypt(nonce, raw, _aad(device_id, pub_b64))
    doc = {"format": FORMAT, "version": VERSION, "device_id": device_id, "public_key": pub_b64,
           "fingerprint": fingerprint(pub),
           "kdf": {"alg": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "salt": b64e(salt)},
           "cipher": {"alg": "AES-256-GCM", "nonce": b64e(nonce)}, "ciphertext": b64e(ct)}
    # Optional server-side wrapping allows policies that do not require a separate PIN factor.
    # The wrapping key never leaves the NetSentinel host; the USB file alone is insufficient.
    if server_box is not None:
        doc["server_wrapped"] = b64e(server_box.seal(raw, _aad(device_id, pub_b64)))
    return doc, pub


def parse_keyfile(text: str) -> dict:
    """Parse and strictly validate an untrusted key file (it lives on a removable device)."""
    if len(text.encode("utf-8", "ignore")) > MAX_KEYFILE_BYTES:
        raise KeyFileError("key file too large")
    try:
        doc = json.loads(text)
        if doc["format"] != FORMAT or doc["version"] != VERSION:
            raise KeyFileError("unsupported key file version")
        if not DEVICE_ID_RE.fullmatch(doc["device_id"]):
            raise KeyFileError("bad device id")
        kdf = doc["kdf"]
        if kdf["alg"] != "scrypt" or not (2 ** 14 <= int(kdf["n"]) <= 2 ** 16) or not (1 <= int(kdf["r"]) <= 16) \
                or not (1 <= int(kdf["p"]) <= 4):
            raise KeyFileError("unacceptable KDF parameters")      # stops a crafted file forcing huge memory use
        if doc["cipher"]["alg"] != "AES-256-GCM":
            raise KeyFileError("unsupported cipher")
        if len(b64d(doc["public_key"])) != 32 or len(b64d(kdf["salt"])) < 16 or len(b64d(doc["cipher"]["nonce"])) != 12:
            raise KeyFileError("bad field length")
        b64d(doc["ciphertext"])
        if "server_wrapped" in doc:
            b64d(doc["server_wrapped"])
        return doc
    except KeyFileError:
        raise
    except Exception as ex:
        raise KeyFileError(f"invalid key file ({type(ex).__name__})")


def unlock_keyfile(doc: dict, pin: str) -> Ed25519PrivateKey:
    kdf = doc["kdf"]
    key = _kdf(pin or "", b64d(kdf["salt"]), int(kdf["n"]), int(kdf["r"]), int(kdf["p"]))
    try:
        raw = AESGCM(key).decrypt(b64d(doc["cipher"]["nonce"]), b64d(doc["ciphertext"]),
                                  _aad(doc["device_id"], doc["public_key"]))
    except InvalidTag:
        raise BadPin("wrong PIN or damaged key file")
    priv = Ed25519PrivateKey.from_private_bytes(raw)
    if public_raw(priv) != b64d(doc["public_key"]):
        raise KeyFileError("key file public key does not match its private key")
    return priv



def unlock_keyfile_server(doc: dict, server_box: "SecretBox") -> Ed25519PrivateKey:
    """Unlock the server-wrapped USB private key when policy does not require a user PIN."""
    try:
        wrapped = b64d(doc["server_wrapped"])
        raw = server_box.open(wrapped, _aad(doc["device_id"], doc["public_key"]))
    except (KeyError, InvalidTag, ValueError) as exc:
        raise KeyFileError("USB key is not server-wrapped or cannot be unlocked on this NetSentinel host") from exc
    priv = Ed25519PrivateKey.from_private_bytes(raw)
    if public_raw(priv) != b64d(doc["public_key"]):
        raise KeyFileError("USB key public key does not match its private key")
    return priv

def challenge_message(ticket_id: str, device_id: str, challenge: bytes) -> bytes:
    """What the USB key signs. Binds the signature to ONE login attempt and ONE device, so it cannot be replayed."""
    return b"NetSentinel-USB-v1\x00" + ticket_id.encode() + b"\x00" + device_id.encode() + b"\x00" + challenge


def sign(priv: Ed25519PrivateKey, message: bytes) -> bytes:
    return priv.sign(message)


def verify(public_key_b64: str, message: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(b64d(public_key_b64)).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


class SecretBox:
    """AES-256-GCM sealing for biometric templates. The key comes from NS_MFA_SECRET (base64, 32 bytes) or a
    key file created on first use outside the database, so a stolen .db file alone does not expose templates."""

    def __init__(self, key_path: str):
        env = os.getenv("NS_MFA_SECRET", "").strip()
        if env:
            key = b64d(env)
            if len(key) != 32:
                raise ValueError("NS_MFA_SECRET must be 32 bytes, base64 encoded")
        else:
            p = Path(key_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            if not p.exists():
                try:
                    fd = os.open(str(p), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    with os.fdopen(fd, "wb") as f:
                        f.write(secrets.token_bytes(32))
                except FileExistsError:
                    pass
            key = p.read_bytes()
            if len(key) != 32:
                raise ValueError(f"{key_path} is damaged (expected 32 bytes)")
        self._aes = AESGCM(key)

    def seal(self, data: bytes, aad: bytes = b"") -> bytes:
        nonce = os.urandom(12)
        return b"NS1" + nonce + self._aes.encrypt(nonce, data, aad)

    def open(self, blob: bytes, aad: bytes = b"") -> bytes:
        if not blob.startswith(b"NS1"):
            raise ValueError("unknown template format")
        return self._aes.decrypt(blob[3:15], blob[15:], aad)
