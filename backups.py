"""Šifrovani backup školskog/laboratorijskog skupa i kontrolisani rollback.

Ne kopiramo naloge, sesije ili ključeve. Svaki oporavak pravi novi testni run.
"""

import base64
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from crypto_methods import derive_key
from database import read_database
from dataset import write_csv
from lab_data import generate_lab, schema
from vault import load_cipher
from web_store import query

BASE = Path(__file__).resolve().parent
SCOPES = ("school", "lab_school", "lab_customers")
MAX_BYTES = 64 * 1024 * 1024
HEADER = b"STD-BACKUP-v1\n"


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def identity(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{32}", value) is None:
        raise ValueError("Invalid backup/run ID")
    return value


def write_private(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(value)
        file.flush()
        os.fsync(file.fileno())


def sqlite_snapshot(path):
    # SQLite Backup API pravi konzistentan snimak, uključujući WAL izmene.
    with tempfile.TemporaryDirectory(prefix="securetestdata-backup-") as temporary:
        target = Path(temporary) / "snapshot.db"
        source = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
        destination = sqlite3.connect(target)
        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()
        return target.read_bytes()


class BackupStore:
    def __init__(self, root):
        self.root = Path(root)
        self.store = self.root / "instance/web.db"
        self.folder = self.root / "private/backups"
        self.key = self.root / ".secrets/token_map.key"
        self.lock = threading.RLock()
        # Dodatne tabele: postojeći redovi i šema runs ostaju isti.
        query(self.store, "CREATE TABLE IF NOT EXISTS dataset_state (scope TEXT PRIMARY KEY, active_id TEXT)")
        query(self.store, """CREATE TABLE IF NOT EXISTS dataset_backups (
            id TEXT PRIMARY KEY, scope TEXT NOT NULL, created_at TEXT NOT NULL,
            reason TEXT NOT NULL, previous_id TEXT, complete INTEGER NOT NULL, user_id INTEGER)""")
        query(self.store, """CREATE TABLE IF NOT EXISTS rollback_events (
            id INTEGER PRIMARY KEY, backup_id TEXT NOT NULL, safety_id TEXT NOT NULL,
            scope TEXT NOT NULL, active_id TEXT, user_id INTEGER, created_at TEXT NOT NULL)""")

    def cipher(self):
        master = load_cipher(self.key).master_key
        # Backup ima sopstveni namenski potključ; ne uključuje ključeve u sadržaj.
        return Fernet(base64.urlsafe_b64encode(derive_key(master, "dataset-backup/v1")))

    def active(self, scope):
        if scope not in SCOPES:
            raise ValueError("Unknown backup scope")
        state = query(self.store, "SELECT active_id FROM dataset_state WHERE scope=?", (scope,), one=True)
        if state is not None:
            return state["active_id"]
        # Pri nadogradnji prepoznajemo poslednji postojeći run, bez menjanja istorije.
        if scope == "school":
            record = query(self.store, "SELECT id FROM runs WHERE kind='transform' ORDER BY created_at DESC,rowid DESC LIMIT 1", one=True)
            return record["id"] if record else None
        folder = self.root / "instance/lab_runs"
        records = []
        for path in folder.glob("*.json"):
            record = json.loads(path.read_text())
            if record.get("domain") == scope[4:]:
                records.append(record)
        return max(records, key=lambda x: x["created_at"])["id"] if records else None

    def activate(self, scope, run_id):
        if scope not in SCOPES:
            raise ValueError("Unknown backup scope")
        if run_id is not None:
            identity(run_id)
        query(self.store, "INSERT OR REPLACE INTO dataset_state VALUES (?,?)", (scope, run_id))

    def runs_paths(self, scope, run_id):
        identity(run_id)
        if scope == "school":
            return self.root / "data/runs" / run_id, self.root / "private/web" / run_id
        return self.root / "data/lab_runs" / run_id, self.root / "private/lab_runs" / run_id

    def record(self, scope, run_id):
        if scope == "school":
            record = query(self.store, "SELECT * FROM runs WHERE id=? AND kind='transform'", (identity(run_id),), one=True)
            if record is None:
                raise ValueError("Active run missing")
            return record
        record = json.loads((self.root / "instance/lab_runs" / (identity(run_id) + ".json")).read_text())
        if record.get("domain") != scope[4:] or record.get("id") != run_id:
            raise ValueError("Lab run scope mismatch")
        return record

    def output_names(self, scope):
        if scope == "school":
            return ["students.csv", "grades.csv", "test.db", "report.json"]
        parent, _, child, _ = schema(scope[4:])
        return [parent + ".csv", child + ".csv", "report.json"]

    def map_name(self, scope):
        return "token_map.enc" if scope == "school" else "column_maps.enc"

    def source_files(self, scope, source_dir=None):
        if scope == "school":
            files = {"source/source.db": sqlite_snapshot(self.root / "data/source.db")}
            # CSV ogledala čuvamo kakva jesu; aplikacija kao izvor koristi source.db.
            for name in ["students.csv", "grades.csv"]:
                path = self.root / "data/original" / name
                if path.is_file():
                    files["source/" + name] = path.read_bytes()
            return files
        files = {}
        if source_dir is not None:
            for table in generate_lab(scope[4:], 100):
                files["source/" + table + ".csv"] = (Path(source_dir) / (table + ".csv")).read_bytes()
        else:
            with tempfile.TemporaryDirectory(prefix="securetestdata-lab-backup-") as temporary:
                for table, rows in generate_lab(scope[4:], 100).items():
                    path = Path(temporary) / (table + ".csv")
                    write_csv(path, rows)
                    files["source/" + path.name] = path.read_bytes()
        return files

    def create(self, scope, user_id=None, source_dir=None, reason="Before transformation"):
        with self.lock:
            if scope not in SCOPES:
                raise ValueError("Unknown backup scope")
            cipher = self.cipher()  # Zaključan trezor sprečava i backup i transformaciju.
            previous = self.active(scope)
            record = self.record(scope, previous) if previous else None
            files = self.source_files(scope, source_dir)
            complete = True
            if previous:
                output, private = self.runs_paths(scope, previous)
                for name in self.output_names(scope):
                    path = output / name
                    if path.is_file():
                        if name.endswith(".db"):
                            try:
                                files["output/" + name] = sqlite_snapshot(path)
                            except sqlite3.Error:
                                # Oštećenu trenutnu testnu bazu sačuvamo kao dokaz u safety kopiji.
                                files["output/" + name] = path.read_bytes()
                                complete = False
                        else:
                            files["output/" + name] = path.read_bytes()
                    else:
                        complete = False
                path = private / self.map_name(scope)
                if path.is_file():
                    files["private/" + path.name] = path.read_bytes()
                else:
                    complete = False
                policy_path = (self.root / "policies" / (record["policy"] + ".json")) if scope == "school" else BASE / "lab_policies" / (scope[4:] + "_" + record["policy"] + ".json")
                files["policy.json"] = policy_path.read_bytes()
            if sum(len(value) for value in files.values()) > MAX_BYTES // 2:
                raise ValueError("Backup exceeds the local prototype limit")
            backup_id = uuid.uuid4().hex
            payload = {"version": 1, "id": backup_id, "scope": scope, "created_at": timestamp(),
                       "active": record, "complete": complete,
                       "files": {name: base64.b64encode(value).decode("ascii") for name, value in files.items()}}
            raw = json.dumps(payload).encode("utf-8")
            encrypted = cipher.encrypt(raw)
            if cipher.decrypt(encrypted) != raw:
                raise ValueError("Backup round-trip failed")
            path = self.folder / (backup_id + ".enc")
            write_private(path, HEADER + encrypted)
            try:
                # Windows fix: prvo commit/rollback, zatim obavezno close().
                with closing(sqlite3.connect(self.store)) as connection, connection:
                    connection.execute("INSERT INTO dataset_backups VALUES (?,?,?,?,?,?,?)",
                        (backup_id, scope, payload["created_at"], reason, previous, int(complete), user_id))
                    # Izričito upamtimo i stanje bez aktivne verzije, pre pravljenja novih fajlova.
                    connection.execute("INSERT OR IGNORE INTO dataset_state VALUES (?,?)", (scope, previous))
            except Exception:
                path.unlink()
                raise
            return backup_id

    def list(self):
        return query(self.store, "SELECT * FROM dataset_backups ORDER BY created_at DESC,rowid DESC")

    def read(self, backup_id):
        identity(backup_id)
        record = query(self.store, "SELECT * FROM dataset_backups WHERE id=?", (backup_id,), one=True)
        if record is None:
            raise ValueError("Unknown backup")
        path = self.folder / (backup_id + ".enc")
        if path.is_symlink() or path.stat().st_size > MAX_BYTES:
            raise ValueError("Unsupported backup file")
        value = path.read_bytes()
        if not value.startswith(HEADER):
            raise ValueError("Unsupported backup header")
        try:
            payload = json.loads(self.cipher().decrypt(value[len(HEADER):]))
            if payload.get("version") != 1 or payload.get("id") != backup_id or payload.get("scope") != record["scope"]:
                raise ValueError("Backup identity mismatch")
            scope = payload["scope"]
            if scope not in SCOPES:
                raise ValueError("Unknown backup scope")
            names = set(self.output_names(scope))
            allowed = {"policy.json", "source/source.db", "private/" + self.map_name(scope)}
            for name in names:
                allowed.add("output/" + name)
                if name.endswith(".csv"):
                    allowed.add("source/" + name)
            if not isinstance(payload["files"], dict) or set(payload["files"]) - allowed:
                raise ValueError("Unexpected backup content")
            files = {}
            for name, text in payload["files"].items():
                files[name] = base64.b64decode(text, validate=True)
            if sum(len(x) for x in files.values()) > MAX_BYTES // 2:
                raise ValueError("Backup too large")
            if payload["active"] is not None:
                identity(payload["active"]["id"])
            return payload, files
        except (InvalidToken, KeyError, TypeError, UnicodeError, json.JSONDecodeError):
            raise ValueError("Backup rejected: wrong key, modified file or invalid content") from None

    def _restore_source(self, files):
        # Menjamo sadržaj source.db pomoću SQLite Backup API-ja, bez ručnog kopiranja otvorene baze.
        with tempfile.TemporaryDirectory(prefix="securetestdata-restore-source-") as temporary:
            path = Path(temporary) / "source.db"
            path.write_bytes(files["source/source.db"])
            read_database(path, "source")
            source = sqlite3.connect(path)
            destination = sqlite3.connect(self.root / "data/source.db")
            try:
                source.backup(destination)
            finally:
                destination.close()
                source.close()
        for name in ["students.csv", "grades.csv"]:
            if "source/" + name not in files:
                continue
            target = self.root / "data/original" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            temp = target.with_name(name + "." + uuid.uuid4().hex + ".tmp")
            try:
                write_private(temp, files["source/" + name])
                os.replace(temp, target)
            finally:
                temp.unlink(missing_ok=True)

    def restore(self, backup_id, user_id=None):
        with self.lock:
            payload, files = self.read(backup_id)
            scope = payload["scope"]
            record = payload["active"]
            if not payload["complete"]:
                raise ValueError("This snapshot has an incomplete prior test copy")
            if record:
                policy_path = self.root / "policies" / (record["policy"] + ".json") if scope == "school" else BASE / "lab_policies" / (scope[4:] + "_" + record["policy"] + ".json")
                if policy_path.read_bytes() != files["policy.json"]:
                    raise ValueError("Policy changed since backup; restore requires the matching trusted policy")
            # Proveravamo autentičan snimak pre promena u aktivnom stanju.
            with tempfile.TemporaryDirectory(prefix="securetestdata-restore-check-") as temporary:
                stage = Path(temporary)
                for name, value in files.items():
                    path = stage / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(value)
                if scope == "school":
                    read_database(stage / "source/source.db", "source")
                if record:
                    if scope == "school":
                        from validate_output import validate_output
                        options = dict(source_database=stage / "source/source.db", map_path=stage / "private/token_map.enc", policy_path=policy_path, key_file=self.key)
                        results = [validate_output(input_dir=stage / "output", **options),
                                   validate_output(database_path=stage / "output/test.db", **options)]
                    else:
                        from flex_validate import validate_flex
                        results = [validate_flex(stage / "output", policy_path, stage / "private/column_maps.enc", self.key, stage / "source")]
                    if not all(result["valid"] for result in results):
                        raise ValueError("Backup dataset validation failed; active state unchanged")
            safety = self.create(scope, user_id, reason="Before rollback")
            _, safety_files = self.read(safety)
            new_id = uuid.uuid4().hex if record else None
            created = []
            source_touched = False
            try:
                if record:
                    output, private = self.runs_paths(scope, new_id)
                    for folder in [output, private]:
                        folder.mkdir(parents=True, exist_ok=False, mode=0o700)
                        created.append(folder)
                    for name in self.output_names(scope):
                        (output / name).write_bytes(files["output/" + name])
                    write_private(private / self.map_name(scope), files["private/" + self.map_name(scope)])
                    report = json.loads((output / "report.json").read_text())
                    report["rollback"] = {"backup_id": backup_id, "previous_run": record["id"], "restored_at": timestamp()}
                    (output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
                    if scope != "school":
                        restored = dict(record)
                        restored.update(id=new_id, created_at=timestamp(), restored_from=record["id"])
                        restored.pop("validation", None)
                        meta = self.root / "instance/lab_runs" / (new_id + ".json")
                        write_private(meta, json.dumps(restored).encode())
                        created.append(meta)
                if scope == "school":
                    source_touched = True
                    self._restore_source(files)
                # Aktiviramo tek pripremljenu i proverenu kopiju; nalozi/sesije ostaju isti.
                # Windows fix: prvo commit/rollback, zatim obavezno close().
                with closing(sqlite3.connect(self.store)) as connection, connection:
                    if record and scope == "school":
                        connection.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?)",
                            (new_id, record["policy"], timestamp(), record["students"], record["grades"], 0, "transform", record["id"]))
                    connection.execute("INSERT OR REPLACE INTO dataset_state VALUES (?,?)", (scope, new_id))
                    connection.execute("INSERT INTO rollback_events (backup_id,safety_id,scope,active_id,user_id,created_at) VALUES (?,?,?,?,?,?)",
                                       (backup_id, safety, scope, new_id, user_id, timestamp()))
            except Exception:
                if source_touched:
                    self._restore_source(safety_files)
                for path in reversed(created):
                    if path.is_dir():
                        shutil.rmtree(path)
                    else:
                        path.unlink(missing_ok=True)
                raise
            return {"scope": scope, "active_id": new_id, "safety_backup": safety}
