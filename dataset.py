"""Zajedničko učitavanje i validacija školskog dataseta."""

import csv
from datetime import date

STUDENT_FIELDS = ["student_id", "first_name", "last_name", "email", "date_of_birth"]
GRADE_FIELDS = ["grade_id", "student_id", "subject", "grade"]
MASKED_FIELDS = ["student_id", "first_name", "last_name", "email", "birth_year", "birth_year_band", "date_of_birth"]


def validate_rows(rows, fields):
    if not rows:
        raise ValueError("Empty dataset")
    for row in rows:
        if list(row.keys()) != fields:
            raise ValueError("Unexpected columns or malformed row")
        for value in row.values():
            if value is None or not str(value).strip():
                raise ValueError("Missing or malformed values")


def read_csv(path, required_fields=None):
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        fields = reader.fieldnames
        if not fields or len(fields) != len(set(fields)):
            raise ValueError(f"Missing or duplicate columns in {path.name}")
        if required_fields is not None and fields != required_fields:
            raise ValueError(f"Unexpected columns in {path.name}: expected {required_fields}")
        rows = []
        for row in reader:
            rows.append(row)
    validate_rows(rows, fields)
    return rows


def write_csv(path, rows):
    # Ovaj pomoćni zapis koristi i test koji namerno menja svoju kopiju.
    fields = list(rows[0].keys())
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def unique_ids(rows, field):
    values = set()
    for row in rows:
        value = row[field]
        if value in values:
            raise ValueError(f"Duplicate values in {field}")
        values.add(value)
    return values


def validate_relations(students, grades):
    student_ids = unique_ids(students, "student_id")
    unique_ids(grades, "grade_id")
    for grade in grades:
        if grade["student_id"] not in student_ids:
            raise ValueError("A grade references an unknown student")
        # int() sam prihvata 2.0 kao float; čitamo strogo tekstualni ceo broj.
        value = str(grade["grade"])
        if value not in ["1", "2", "3", "4", "5"]:
            raise ValueError("Grades must be integers from 1 to 5")
    return student_ids


def validate_source(students, grades):
    validate_rows(students, STUDENT_FIELDS)
    validate_rows(grades, GRADE_FIELDS)
    validate_relations(students, grades)
    for student in students:
        date.fromisoformat(student["date_of_birth"])


def validate_masked(students, grades):
    fields = list(students[0].keys()) if students else []
    if fields[:3] != ["student_id", "first_name", "last_name"]:
        raise ValueError("Unexpected masked student columns")
    for field in fields:
        if field not in MASKED_FIELDS:
            raise ValueError(f"Unexpected masked column: {field}")
    if "birth_year" in fields and "birth_year_band" in fields:
        raise ValueError("Conflicting birth columns")
    validate_rows(students, fields)
    validate_rows(grades, GRADE_FIELDS)
    validate_relations(students, grades)
    validate_birth_values(students)


def validate_birth_values(students):
    fields = list(students[0].keys()) if students else []
    if "birth_year" in fields and "birth_year_band" in fields:
        raise ValueError("Conflicting birth columns")
    if "date_of_birth" in fields and ("birth_year" in fields or "birth_year_band" in fields):
        raise ValueError("Conflicting birth columns")
    for student in students:
        if "date_of_birth" in fields:
            value = str(student["date_of_birth"])
            if date.fromisoformat(value).isoformat() != value:
                raise ValueError("Invalid ISO birth date")
        if "birth_year" in fields:
            value = str(student["birth_year"])
            if not value.isdigit() or not 1 <= int(value) <= 9999:
                raise ValueError("Invalid birth year")
        if "birth_year_band" in fields:
            pieces = str(student["birth_year_band"]).split("-")
            if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
                raise ValueError("Invalid birth year band")
            if not 1 <= int(pieces[0]) <= int(pieces[1]) <= 9999:
                raise ValueError("Invalid birth year band")
