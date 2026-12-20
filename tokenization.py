"""Nasumični tokeni, HMAC pseudonimi i numerička tokenizacija sa mapom."""

import hashlib
import hmac
import re
import secrets


def make_token(original_id, rule, used_tokens, original_ids, token_key=None):
    method = rule["method"]
    if method == "hmac_token":
        if token_key is None:
            raise ValueError("HMAC tokenization requires a private token key")
        # Scope razdvaja organizacije/skupove. Ne stavljamo tajnu u JSON politiku.
        message = (rule["scope"] + "\x00" + original_id).encode("utf-8")
        digest = hmac.new(token_key, message, hashlib.sha256).hexdigest()
        token = "stu_" + digest
        if token in used_tokens or token in original_ids:
            raise ValueError("HMAC collision detected; no export created")
        return token
    if method == "numeric_token":
        if re.fullmatch(r"[0-9]{1,18}", original_id) is None:
            raise ValueError("Numeric tokens need ASCII numeric source IDs, 1 to 18 digits")
        width = len(original_id)
        capacity = 10 ** width
        excluded = set()
        for value in original_ids | used_tokens:
            if len(value) == width and value.isascii() and value.isdigit():
                excluded.add(value)
        if len(excluded) >= capacity:
            raise ValueError("Numeric token domain exhausted")
        # Ograničen broj pokušaja sprečava beskonačnu petlju u malom domenu.
        for attempt in range(10000):
            token = str(secrets.randbelow(capacity)).zfill(width)
            if token not in excluded:
                return token
        raise ValueError("Numeric token domain too crowded; choose random_token")
    if method != "random_token":
        raise ValueError("Unsupported token method")
    for attempt in range(10000):
        token = "stu_" + secrets.token_hex(16)
        if token not in used_tokens and token not in original_ids:
            return token
    raise ValueError("Could not generate a unique random token")


def token_matches(token, method=None):
    if method == "numeric_token":
        return re.fullmatch(r"[0-9]{1,18}", token) is not None
    if method == "hmac_token":
        return re.fullmatch(r"stu_[0-9a-f]{64}", token) is not None
    if method == "random_token":
        return re.fullmatch(r"stu_[0-9a-f]{32}", token) is not None
    # Bez spoljne politike možemo prepoznati oblik, ali ne i dokazati način nastanka.
    return token_matches(token, "random_token") or token_matches(token, "hmac_token") or token_matches(token, "numeric_token")
