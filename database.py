"""SQLite skladište: parametrizovani upiti, strani ključevi i nove izlazne baze."""

import os
import sqlite3
from pathlib import Path
from dataset import STUDENT_FIELDS, GRADE_FIELDS, MASKED_FIELDS, validate_source, validate_masked


def write_database(path, students, grades, kind):
    path = Path(path).resolve()
    if kind == "source":
        validate_source(students, grades)
    elif kind == "masked":
        validate_masked(students, grades)
    else:
        raise ValueError("Unknown database kind")
    fields = list(students[0].keys())
    # Nazive SQL kolona prihvatamo samo iz svoje liste, ne iz proizvoljnog SQL-a.
    for field in fields:
        if field not in STUDENT_FIELDS + MASKED_FIELDS:
            raise ValueError("Unsupported SQL column")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)
    connection = None
    try:
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA foreign_keys = ON")
        definitions = []
        for field in fields:
            definition = f'"{field}" TEXT NOT NULL CHECK(length(trim("{field}")) > 0)'
            if field == "student_id":
                definition = '"student_id" TEXT PRIMARY KEY NOT NULL CHECK(length(trim(student_id)) > 0)'
            definitions.append(definition)
        connection.execute("CREATE TABLE students (" + ", ".join(definitions) + ")")
        connection.execute("""CREATE TABLE grades (
            grade_id TEXT PRIMARY KEY NOT NULL CHECK(length(trim(grade_id)) > 0),
            student_id TEXT NOT NULL REFERENCES students(student_id),
            subject TEXT NOT NULL CHECK(length(trim(subject)) > 0),
            grade INTEGER NOT NULL CHECK(typeof(grade) = 'integer' AND grade BETWEEN 1 AND 5)
        )""")
        connection.execute("CREATE TABLE metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        connection.execute("INSERT INTO metadata VALUES (?, ?)", ("version", "1"))
        connection.execute("INSERT INTO metadata VALUES (?, ?)", ("kind", kind))
        marks = ",".join(["?"] * len(fields))
        for student in students:
            values = []
            for field in fields:
                values.append(str(student[field]))
            connection.execute("INSERT INTO students VALUES (" + marks + ")", values)
        for grade in grades:
            connection.execute("INSERT INTO grades VALUES (?, ?, ?, ?)",
                               (grade["grade_id"], grade["student_id"], grade["subject"], int(grade["grade"])))
        connection.commit()
    except Exception:
        # Bazu smo napravili mi; stara baza nije mogla biti prepisana zbog O_EXCL.
        if connection is not None:
            connection.close()
            connection = None
        path.unlink(missing_ok=True)
        raise
    finally:
        if connection is not None:
            connection.close()


def read_database(path, expected_kind=None):
    path = Path(path).resolve()
    # mode=ro sprečava da greška u putanji napravi novu praznu bazu.
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        connection.execute("PRAGMA query_only = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        metadata = dict(connection.execute("SELECT name, value FROM metadata"))
        kind = metadata.get("kind")
        if metadata.get("version") != "1" or kind not in ["source", "masked"]:
            raise ValueError("Unsupported database metadata")
        if expected_kind is not None and kind != expected_kind:
            raise ValueError(f"Expected a {expected_kind} database")
        results = []
        for table in ["students", "grades"]:
            cursor = connection.execute(f'SELECT * FROM "{table}" ORDER BY rowid')
            fields = []
            for column in cursor.description:
                fields.append(column[0])
            rows = []
            for values in cursor:
                row = {}
                for index, field in enumerate(fields):
                    value = values[index]
                    row[field] = None if value is None else str(value)
                rows.append(row)
            results.append(rows)
        students, grades = results
        if kind == "source":
            validate_source(students, grades)
        else:
            validate_masked(students, grades)
        return students, grades
    finally:
        connection.close()
