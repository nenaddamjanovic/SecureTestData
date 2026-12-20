"""Pravi lokalni Fernet ključ bez prikazivanja ili prepisivanja tajne."""

import argparse
import os
from pathlib import Path
from cryptography.fernet import Fernet


def generate_key(path):
    # Šifrovani ključ takođe računamo kao postojeći: nikada ga tiho ne zamenjujemo.
    if Path(str(path) + ".enc").exists():
        raise FileExistsError("A protected key already exists. Keep the existing key.")
    path.parent.mkdir(parents=True, exist_ok=True)
    # O_EXCL zajedno sa O_CREAT sprečava prepisivanje postojećeg ključa.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    file_descriptor = os.open(str(path), flags, 0o600)
    # 0o600 važi na POSIX-u; Windows nasleđuje NTFS dozvole fascikle.
    with os.fdopen(file_descriptor, "wb") as file:
        key = Fernet.generate_key()
        file.write(key)
    print("Key created. Its value is intentionally not displayed.")
    print("Keep this file private; losing it prevents recovery of mapped IDs.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    default_key_path = Path(__file__).resolve().parent / ".secrets" / "token_map.key"
    parser.add_argument("--output", type=Path, default=default_key_path)
    args = parser.parse_args()
    try:
        generate_key(args.output)
    except OSError as error:
        parser.exit(1, f"Key generation failed: {error}\n")
