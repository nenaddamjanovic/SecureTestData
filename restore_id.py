"""Vraća jedan originalni ID uz odgovarajuću mapu i tajni ključ."""

import argparse
import os
from pathlib import Path
from vault import load_cipher, read_mapping


def find_original_id(mapping, requested_token):
    matches = []
    for original_id, stored_token in mapping.items():
        if stored_token == requested_token:
            matches.append(original_id)
    if len(matches) != 1:
        raise ValueError("Token not found in this map")
    return matches[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--map", type=Path, required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--key-file", type=Path, help="Explicit path to the existing Fernet key")
    args = parser.parse_args()
    # Izmena: ključ može biti zadat argumentom; ne generišemo ga automatski.
    if args.key_file is not None:
        os.environ["SECURETESTDATA_KEY_FILE"] = str(args.key_file.resolve())
    try:
        cipher = load_cipher()
        mapping = read_mapping(args.map, cipher)
        original_id = find_original_id(mapping, args.token)
        # Namerno prikazujemo samo ID tražen za demonstraciju oporavka.
        print(f"Original student ID: {original_id}")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")
