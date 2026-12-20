"""Provereni algoritmi za mapu; odvojeni potključevi za različite namene."""

import base64
import os
from cryptography.fernet import Fernet, InvalidToken
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

ALGORITHMS = {"fernet": "Fernet (AES-128-CBC + HMAC-SHA256)",
              "aes256gcm": "AES-256-GCM", "chacha20": "ChaCha20-Poly1305"}
HEADERS = {"aes256gcm": b"STD-MAP-AESGCM-v1\x00", "chacha20": b"STD-MAP-CHACHA-v1\x00"}


def derive_key(master_key, purpose):
    # Postojeći Fernet ključ je 32 nasumična bajta u Base64 zapisu.
    # HKDF odvaja ključeve po nameni; ne koristimo isti ključ u dva algoritma.
    Fernet(master_key)  # Provera formata pre korišćenja.
    raw = base64.urlsafe_b64decode(master_key)
    kdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=("SecureTestData/v1/" + purpose).encode("utf-8"))
    return kdf.derive(raw)


class MapCipher:
    def __init__(self, master_key, algorithm="fernet"):
        if algorithm not in ALGORITHMS:
            raise ValueError("Unsupported map encryption algorithm")
        self.master_key = master_key
        self.algorithm = algorithm
        self.fernet = Fernet(master_key)

    def aead(self, algorithm):
        key = derive_key(self.master_key, "map/" + algorithm)
        if algorithm == "aes256gcm":
            return AESGCM(key)
        return ChaCha20Poly1305(key)

    def encrypt(self, payload):
        if self.algorithm == "fernet":
            # Stari format ostaje potpuno isti.
            return self.fernet.encrypt(payload)
        header = HEADERS[self.algorithm]
        nonce = os.urandom(12)
        # Novi nasumični nonce pri svakom šifrovanju; ne sme se ponoviti sa istim ključem.
        encrypted = self.aead(self.algorithm).encrypt(nonce, payload, header)
        return header + nonce + encrypted

    def decrypt(self, encrypted):
        # Algoritam se prepoznaje iz datoteke: restore ne traži novi CLI argument.
        for algorithm, header in HEADERS.items():
            if encrypted.startswith(header):
                content = encrypted[len(header):]
                if len(content) < 28:  # 12 bajtova nonce + najmanje 16 bajtova taga.
                    raise InvalidToken
                try:
                    return self.aead(algorithm).decrypt(content[:12], content[12:], header)
                except InvalidTag:
                    raise InvalidToken from None
        return self.fernet.decrypt(encrypted)
