"""Ponovo proverava stvarni CSV/SQLite izvoz; ne koristi stare PASS vrednosti."""

import argparse
import csv
import json
import os
import re
import sqlite3
from pathlib import Path
from database import read_database
from dataset import (read_csv, validate_rows, validate_birth_values,
                     STUDENT_FIELDS, GRADE_FIELDS, MASKED_FIELDS)
from policy_engine import read_policy
from vault import load_cipher, read_mapping, load_token_key
from tokenization import token_matches, make_token


def validate_output(input_dir=None, database_path=None, original_dir=None,
                    source_database=None, map_path=None, policy_path=None, key_file=None):
    checks = []
    policy = read_policy(policy_path) if policy_path is not None else None

    def add(name, passed, message):
        checks.append({"name": name, "passed": bool(passed), "message": message})

    try:
        if (input_dir is None) == (database_path is None):
            raise ValueError("Choose one CSV directory or one SQLite database")
        if database_path is not None:
            students, grades = read_database(database_path, "masked")
        else:
            input_dir = Path(input_dir)
            students = read_csv(input_dir / "students.csv")
            grades = read_csv(input_dir / "grades.csv", GRADE_FIELDS)
        fields = list(students[0].keys())
        if fields[:3] != ["student_id", "first_name", "last_name"]:
            raise ValueError("Missing masked identifier or name columns")
        for field in fields:
            if field not in MASKED_FIELDS:
                raise ValueError("Unexpected column in masked students")
        validate_rows(students, fields)
        validate_rows(grades, GRADE_FIELDS)
    except (OSError, ValueError, csv.Error, sqlite3.Error) as error:
        add("dataset_readable", False, str(error))
        return {"valid": False, "checks": checks}

    add("dataset_readable", True, "Current dataset loaded; old report.json is not used.")
    student_ids = set()
    for student in students:
        student_ids.add(student["student_id"])
    grade_ids = set()
    links_valid = True
    grades_valid = True
    for grade in grades:
        grade_ids.add(grade["grade_id"])
        if grade["student_id"] not in student_ids:
            links_valid = False
        if str(grade["grade"]) not in ["1", "2", "3", "4", "5"]:
            grades_valid = False
    add("tokens_unique", len(student_ids) == len(students), "Student tokens must be unique.")
    add("grade_ids_unique", len(grade_ids) == len(grades), "Grade IDs must be unique.")
    add("all_grade_links_valid", links_valid, "Every grade must reference an existing student.")
    add("grade_range_valid", grades_valid, "Grades must be integers from 1 to 5.")
    tokens_valid = True
    for token in student_ids:
        if not token_matches(token, policy["students"]["student_id"]["method"] if policy else None):
            tokens_valid = False
    add("token_format_valid", tokens_valid, "Token shape must match the supplied policy; shape alone does not prove security.")
    try:
        validate_birth_values(students)
        add("birth_values_valid", True, "Retained birth years or bands are structurally valid.")
    except ValueError:
        add("birth_values_valid", False, "Invalid birth year or year band.")

    # Politika određuje očekivane kolone; ne verujemo politici iz izmenjivog izveštaja.
    if policy_path is not None:
        expected = ["student_id", "first_name", "last_name"]
        rules = policy["students"]
        if rules["email"]["method"] == "test_email":
            expected.append("email")
        method = rules["date_of_birth"]["method"]
        if method == "year":
            expected.append("birth_year")
        elif method == "year_band":
            expected.append("birth_year_band")
        elif method == "synthetic_date":
            expected.append("date_of_birth")
        add("policy_columns_match", fields == expected, "Columns must match the selected external policy.")

    mapping = None
    if map_path is not None:
        mapping = read_mapping(Path(map_path), load_cipher(key_file))
        add("map_matches_student_tokens", set(mapping.values()) == student_ids,
            "The decrypted map must contain exactly the exported student tokens.")

    if original_dir is not None or source_database is not None:
        if source_database is not None:
            originals, original_grades = read_database(source_database, "source")
        else:
            original_dir = Path(original_dir)
            originals = read_csv(original_dir / "students.csv", STUDENT_FIELDS)
            original_grades = read_csv(original_dir / "grades.csv", GRADE_FIELDS)
        add("student_count_preserved", len(students) == len(originals), "Compare with the supplied source.")
        add("grade_count_preserved", len(grades) == len(original_grades), "Compare with the supplied source.")
        originals_by_grade = {}
        for grade in original_grades:
            originals_by_grade[grade["grade_id"]] = grade
        values_preserved = len(originals_by_grade) == len(original_grades) and grade_ids == set(originals_by_grade)
        links_consistent = mapping is not None
        for grade in grades:
            original = originals_by_grade.get(grade["grade_id"])
            if original is None:
                values_preserved = False
                links_consistent = False
                continue
            if grade["subject"] != original["subject"] or str(grade["grade"]) != str(original["grade"]):
                values_preserved = False
            if mapping is not None and grade["student_id"] != mapping.get(original["student_id"]):
                links_consistent = False
        add("grade_values_preserved", values_preserved, "Compare grades and subjects by grade ID, not row order.")
        if mapping is not None:
            source_ids = set()
            for student in originals:
                source_ids.add(student["student_id"])
            add("map_matches_source_ids", set(mapping) == source_ids, "Map must belong to this source dataset.")
            add("token_mapping_consistent", links_consistent, "Check each grade against its original student's mapped token.")
            add("original_student_ids_absent", not (source_ids & student_ids), "Original IDs must not appear as student tokens.")
            if policy is not None:
                from policy_engine import transform_student
                by_token = {}
                for student in students:
                    by_token[student["student_id"]] = student
                rules_valid = True
                numeric_valid = True
                hmac_valid = True
                token_key = None
                method = policy["students"]["student_id"]["method"]
                if method == "hmac_token":
                    token_key = load_token_key(key_file)
                for number, original in enumerate(originals, start=1):
                    token = mapping.get(original["student_id"])
                    actual = by_token.get(token)
                    if actual is None:
                        rules_valid = False
                        continue
                    # Faker nije determinističan: ostale kolone ipak proveravamo tačno.
                    class PlaceholderFaker:
                        def first_name(self):
                            return actual["first_name"]
                        def last_name(self):
                            return actual["last_name"]
                    expected_row = transform_student(original, number, token, policy, PlaceholderFaker())
                    for field, value in expected_row.items():
                        if field == "date_of_birth" and policy["students"]["date_of_birth"]["method"] == "synthetic_date":
                            continue
                        if str(actual.get(field)) != str(value):
                            rules_valid = False
                    if method == "numeric_token" and len(token) != len(original["student_id"]):
                        numeric_valid = False
                    if method == "hmac_token":
                        expected_token = make_token(original["student_id"], policy["students"]["student_id"], set(), source_ids, token_key)
                        if token != expected_token:
                            hmac_valid = False
                add("masking_rules_match", rules_valid, "Check reproducible masking rules against the source; Faker provenance is not verifiable here.")
                if method == "numeric_token":
                    add("numeric_format_preserved", numeric_valid, "Numeric ID length and digits must be preserved.")
                if method == "hmac_token":
                    add("hmac_tokens_match", hmac_valid, "Recompute HMAC using the private key and expected scope.")
    if policy is not None and policy["students"]["date_of_birth"]["method"] == "synthetic_date":
        from format_contracts import check_contract, sqlite_schema_matches
        checks.extend(check_contract(students, grades,
            originals if original_dir is not None or source_database is not None else None, mapping))
        if database_path is not None and source_database is not None:
            add("sqlite_schema_contract", sqlite_schema_matches(source_database, database_path),
                "SQLite column types, null/primary-key constraints and foreign keys match the source schema.")
    valid = True
    for check in checks:
        if not check["passed"]:
            valid = False
    return {"valid": valid, "students": len(students), "grades": len(grades), "checks": checks}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--input", type=Path, help="Current masked CSV directory")
    inputs.add_argument("--database", type=Path, help="Current masked SQLite database")
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--original", type=Path, help="Trusted source CSV directory")
    sources.add_argument("--source-database", type=Path, help="Trusted source SQLite database")
    parser.add_argument("--map", type=Path, help="Encrypted map for stronger correspondence checks")
    parser.add_argument("--policy", type=Path, help="Expected JSON policy")
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--json", action="store_true", help="Print a machine-readable validation result")
    args = parser.parse_args()
    if args.key_file is not None:
        os.environ["SECURETESTDATA_KEY_FILE"] = str(args.key_file.resolve())
    try:
        result = validate_output(args.input, args.database, args.original,
                                 args.source_database, args.map, args.policy)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            for check in result["checks"]:
                status = "PASS" if check["passed"] else "FAIL"
                print(f"{status}: {check['name']} - {check['message']}")
        if not result["valid"]:
            parser.exit(1)
    except (OSError, ValueError, csv.Error, sqlite3.Error) as error:
        parser.exit(1, f"Validation failed: {error}\n")
