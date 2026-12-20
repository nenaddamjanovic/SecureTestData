"""Učitava ključ i šifruje ili dešifruje mapu ID-jeva i tokena."""

import json
import os
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from crypto_methods import MapCipher, derive_key
from key_protection import read_master_key


def load_cipher(key_file=None, algorithm="fernet"):
    # Okruženje sadrži putanju datoteke, a ne samu vrednost ključa.
    # Web aplikacija prosleđuje putanju direktno, bez izmene globalnog okruženja.
    if key_file is None:
        key_file = os.environ.get("SECURETESTDATA_KEY_FILE")
    if not key_file:
        raise ValueError("Set SECURETESTDATA_KEY_FILE to your key file first.")
    key_path = Path(key_file)
    key = read_master_key(key_path)
    cipher = MapCipher(key, algorithm)
    return cipher


def encrypt_mapping(mapping, cipher):
    # Otvoreni JSON nastaje samo u memoriji, ne u posebnoj datoteci.
    document = {"version": 1, "student_ids": mapping}
    json_text = json.dumps(document)
    payload = json_text.encode("utf-8")
    encrypted = cipher.encrypt(payload)

    recovered_payload = cipher.decrypt(encrypted)
    if recovered_payload != payload:
        raise ValueError("Encryption round-trip verification failed")
    return encrypted


def read_mapping(path, cipher):
    try:
        encrypted = path.read_bytes()
        payload = cipher.decrypt(encrypted)
        json_text = payload.decode("utf-8")
        document = json.loads(json_text)
    except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError):
        # Jedna poruka za pogrešan ključ i nevažeću ili izmenjenu mapu.
        raise ValueError(
            "Decryption rejected: wrong key or modified/invalid map."
        ) from None

    # Izmena: odbijamo i neispravan JSON sadržaj nakon validnog dešifrovanja.
    if not isinstance(document, dict) or set(document) != {"version", "student_ids"}:
        raise ValueError("Unsupported token-map format")
    if type(document.get("version")) is not int or document["version"] != 1:
        raise ValueError("Unsupported token-map format")
    mapping = document.get("student_ids")
    if not isinstance(mapping, dict):
        raise ValueError("Unsupported token-map format")
    if not mapping:
        raise ValueError("Empty token map")
    tokens = set()
    for original_id, token in mapping.items():
        if not isinstance(original_id, str) or not original_id.strip():
            raise ValueError("Invalid original ID in token map")
        if not isinstance(token, str) or not token.strip() or token in tokens:
            raise ValueError("Invalid or duplicate token in map")
        tokens.add(token)
    return mapping


def load_token_key(key_file=None):
    # HMAC ima svoj potključ, odvojen od Ferneta i AEAD algoritama.
    cipher = load_cipher(key_file)
    return derive_key(cipher.master_key, "student-id/hmac-sha256")
