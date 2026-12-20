"""Šifrovanje glavnog ključa lozinkom i kratkotrajno otključavanje u RAM-u."""

import base64
import getpass
import json
import os
import sys
import time
from contextvars import ContextVar
from pathlib import Path
from cryptography.fernet import Fernet
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KDF_NAME = "scrypt-n32768-r8-p1"
AAD = b"SecureTestData/master-key/v1/scrypt-n32768-r8-p1"
ACTIVE_KEY = ContextVar("securetestdata_active_key", default=None)
ALLOW_PROMPT = ContextVar("securetestdata_allow_prompt", default=True)
CLI_CACHE = {}


def protected_path(path):
    path = Path(path)
    if path.name.endswith(".key.enc"):
        return path
    return Path(str(path) + ".enc")


def derive_password_key(password, salt):
    # Scrypt usporava pogađanje lozinke i zahteva približno 32 MiB memorije.
    if not isinstance(password, str) or not password or len(password) > 256:
        raise ValueError("Invalid vault passphrase")
    kdf = Scrypt(salt=salt, length=32, n=32768, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def encode(value):
    return base64.b64encode(value).decode("ascii")


def decode(value):
    if not isinstance(value, str):
        raise ValueError("Invalid protected key format")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, UnicodeEncodeError):
        raise ValueError("Invalid protected key format") from None


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field in protected key")
        result[key] = value
    return result


def read_envelope(path):
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > 4096:
        raise ValueError("Invalid protected key file")
    try:
        document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_json)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Invalid protected key format") from None
    if not isinstance(document, dict) or set(document) != {"version", "kdf", "salt", "nonce", "ciphertext"}:
        raise ValueError("Invalid protected key format")
    if type(document["version"]) is not int or document["version"] != 1 or document["kdf"] != KDF_NAME:
        raise ValueError("Unsupported protected key format")
    salt = decode(document["salt"])
    nonce = decode(document["nonce"])
    ciphertext = decode(document["ciphertext"])
    if len(salt) != 16 or len(nonce) != 12 or len(ciphertext) != 60:
        raise ValueError("Invalid protected key lengths")
    return salt, nonce, ciphertext


def decrypt_key(path, password):
    salt, nonce, ciphertext = read_envelope(path)
    wrapping_key = derive_password_key(password, salt)
    try:
        key = AESGCM(wrapping_key).decrypt(nonce, ciphertext, AAD)
        Fernet(key)
    except (InvalidTag, ValueError):
        raise ValueError("Unlock rejected: wrong passphrase or damaged protected key.") from None
    return key


def protect_key(path, password):
    path = Path(path)
    destination = protected_path(path)
    if path.is_symlink() or destination.exists() or destination.is_symlink():
        raise ValueError("Key protection refuses an existing envelope or symlink")
    if not isinstance(password, str) or len(password) < 14 or len(password) > 256 or not password.strip():
        raise ValueError("Use a vault passphrase of 14 to 256 characters")
    key = path.read_bytes().strip()
    Fernet(key)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    wrapping_key = derive_password_key(password, salt)
    ciphertext = AESGCM(wrapping_key).encrypt(nonce, key, AAD)
    document = {"version": 1, "kdf": KDF_NAME, "salt": encode(salt),
                "nonce": encode(nonce), "ciphertext": encode(ciphertext)}
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(document, file, indent=2)
            file.flush()
            os.fsync(file.fileno())
        # Original ne uklanjamo dok ne proverimo dešifrovanje novog fajla.
        if decrypt_key(destination, password) != key:
            raise ValueError("Protected key verification failed")
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    # Nije bezbedno brisanje sektora diska; stare kopije i bekapi mogu postojati.
    # Ako uklanjanje ne uspe, zadržavamo proverenu šifrovanu kopiju i prijavljujemo grešku.
    path.unlink()
    return destination


def finish_plaintext_removal(path, password):
    # Oporavak ako je OS prethodno odbio uklanjanje običnog ključa.
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Plaintext key cannot be a symlink")
    key = decrypt_key(protected_path(path), password)
    if path.read_bytes().strip() != key:
        raise ValueError("Plaintext and encrypted key do not match; removal refused")
    path.unlink()


def read_master_key(path):
    path = Path(path).resolve()
    envelope = protected_path(path)
    if envelope.exists():
        active = ACTIVE_KEY.get()
        if active is not None and active[0] == str(path):
            return active[1]
        if not ALLOW_PROMPT.get():
            raise ValueError("Key vault is locked. An administrator must unlock it first.")
        # CLI pita u terminalu, nikada kroz web zahtev ili argument komandne linije.
        read_envelope(envelope)  # Ograniči veličinu i format pre CLI keširanja.
        identity = (str(path), envelope.read_bytes())
        if identity in CLI_CACHE:
            return CLI_CACHE[identity]
        if not sys.stdin.isatty():
            raise ValueError("Protected key needs an interactive terminal passphrase")
        password = getpass.getpass("Vault passphrase (not displayed): ")
        key = decrypt_key(envelope, password)
        CLI_CACHE.clear()
        CLI_CACHE[identity] = key
        return key
    return path.read_bytes().strip()


class KeyGate:
    def __init__(self, path, seconds=300):
        self.path = Path(path).resolve()
        self.seconds = seconds
        self.key = None
        self.expires = 0

    def protected(self):
        return protected_path(self.path).exists()

    def available(self):
        if not self.protected():
            return True
        if time.monotonic() >= self.expires:
            self.lock()
        return self.key is not None

    def unlock(self, password):
        # Neuspešan pokušaj ostavlja trezor zaključan.
        self.lock()
        self.key = decrypt_key(protected_path(self.path), password)
        self.expires = time.monotonic() + self.seconds

    def lock(self):
        # Python ne garantuje fizičko brisanje svih kopija bajtova iz RAM-a.
        self.key = None
        self.expires = 0

    def active_key(self):
        if self.protected() and self.available():
            return (str(self.path), self.key)
        return None
