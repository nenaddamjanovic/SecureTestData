"""Kopira stanje stare aplikacije u NOVI, još nepokrenuti folder. Izvor se ne menja."""

import argparse
import shutil
import sqlite3
import tempfile
from pathlib import Path
from database import read_database
from vault import load_cipher
from key_protection import protected_path, read_envelope

BASE_DIR = Path(__file__).resolve().parent
STATE_DIRS = [".secrets", "data", "private", "instance"]


def migrate_from(source, destination=BASE_DIR):
    source = Path(source).resolve()
    destination = Path(destination).resolve()
    if source == destination or source in destination.parents or destination in source.parents:
        raise ValueError("Old and new application folders must be separate, not nested")
    if not (source / "instance" / "web.db").is_file():
        raise ValueError("The source folder must contain instance/web.db")
    # Odredište sme da ima samo prazne strukture iz ZIP-a.
    for name in STATE_DIRS:
        target = destination / name
        if target.is_symlink():
            raise ValueError("Destination state directories cannot be symlinks")
        if target.exists():
            for path in target.rglob("*"):
                if path.is_symlink() or (path.is_file() and path.name != ".gitkeep"):
                    raise FileExistsError("New folder already has data or keys. Migration refused.")
        origin = source / name
        if origin.exists():
            if origin.is_symlink():
                raise ValueError("Source state cannot contain symlinks")
            for path in origin.rglob("*"):
                if path.is_symlink():
                    raise ValueError("Source state cannot contain symlinks")
    # Kopiju proveravamo pre unošenja u novu aplikaciju.
    with tempfile.TemporaryDirectory(prefix="securetestdata-migration-") as temporary:
        stage = Path(temporary)
        for name in STATE_DIRS:
            origin = source / name
            if origin.exists():
                shutil.copytree(origin, stage / name)
            else:
                (stage / name).mkdir()
        key_path = stage / ".secrets" / "token_map.key"
        if protected_path(key_path).exists():
            read_envelope(protected_path(key_path))
        else:
            load_cipher(key_path)
        if len((stage / ".secrets" / "flask_session.key").read_bytes()) != 32:
            raise ValueError("Invalid session key")
        read_database(stage / "data" / "source.db", "source")
        connection = sqlite3.connect(stage / "instance" / "web.db")
        try:
            if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("User database integrity check failed")
            if connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] < 2:
                raise ValueError("Missing demo users")
            # Ne prebacujemo aktivne sesije: tražimo novu prijavu, lozinke ostaju iste.
            connection.execute("DELETE FROM auth_sessions")
            connection.commit()
        finally:
            connection.close()
        created = []
        try:
            for name in STATE_DIRS:
                target = destination / name
                if target.exists():
                    shutil.rmtree(target)  # Ovde su dozvoljeni isključivo .gitkeep fajlovi.
                created.append(target)
                shutil.copytree(stage / name, target)
        except Exception:
            for target in created:
                shutil.rmtree(target)
            raise
    print("State copied. Old folder unchanged; passwords, keys and runs preserved.")
    print("Next: python setup_demo.py ; then python app.py")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from", dest="source", type=Path, required=True)
    args = parser.parse_args()
    try:
        migrate_from(args.source)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Migration refused: {error}\n")
