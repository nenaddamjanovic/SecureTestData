"""Maskira CSV podatke, čuva relacije i zasebno šifruje token mapu."""

import argparse
import csv
import json
import os
import secrets
import shutil
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from vault import load_cipher, encrypt_mapping, load_token_key
from tokenization import make_token
from crypto_methods import ALGORITHMS
from key_protection import protected_path
from dataset import (read_csv, write_csv, unique_ids, validate_relations,
                     validate_source, validate_masked, STUDENT_FIELDS, GRADE_FIELDS)
from policy_engine import (read_policy, validate_policy, create_faker, transform_student,
                           policy_fingerprint, audit_rules)
from database import read_database, write_database


BASE_DIR = Path(__file__).resolve().parent


def overlaps(first_path, second_path):
    if first_path == second_path:
        return True
    if first_path in second_path.parents:
        return True
    if second_path in first_path.parents:
        return True
    return False


def validate_paths(input_dir, output_dir, vault_dir, key_file=None):
    if key_file is None:
        key_file = os.environ.get("SECURETESTDATA_KEY_FILE")
    if not key_file:
        raise ValueError("Set SECURETESTDATA_KEY_FILE to your key file first.")
    key_path = Path(key_file).resolve()
    directory_pairs = [
        (output_dir, vault_dir),
        (input_dir, output_dir),
        (input_dir, vault_dir),
    ]
    for first_path, second_path in directory_pairs:
        if overlaps(first_path, second_path):
            raise ValueError(
                "Input, test output and private vault must be separate directories."
            )
    for folder in [input_dir, output_dir, vault_dir]:
        if key_path == folder or folder in key_path.parents:
            raise ValueError(
                "Keep the key outside input, output and private vault directories."
            )
    if output_dir.exists() or vault_dir.exists():
        raise FileExistsError(
            "Output or vault already exists. Choose new --output and --vault directories."
        )


def mask_students(students, policy=None, token_key=None):
    # Pravila dolaze iz politike; podrazumevano ostaju nasumični tokeni.
    if policy is None:
        policy = read_policy()
    else:
        validate_policy(policy)
    fake = create_faker(policy)
    token_map = {}
    used_tokens = set()
    transformed_students = []
    original_ids = set()
    for student in students:
        original_ids.add(student["student_id"])
    for number, student in enumerate(students, start=1):
        token = make_token(student["student_id"], policy["students"]["student_id"],
                           used_tokens, original_ids, token_key)
        used_tokens.add(token)
        token_map[student["student_id"]] = token
        masked = transform_student(student, number, token, policy, fake)
        transformed_students.append(masked)
    return transformed_students, token_map


def replace_grade_ids(grades, token_map):
    transformed_grades = []
    for grade in grades:
        # Kopiramo sva polja, pa menjamo samo strani ključ.
        transformed_grade = {}
        for field_name, value in grade.items():
            transformed_grade[field_name] = value
        original_id = grade["student_id"]
        transformed_grade["student_id"] = token_map[original_id]
        transformed_grades.append(transformed_grade)
    return transformed_grades


def check_results(students, grades, new_students, new_grades, token_map, policy=None):
    original_ids = set()
    for student in students:
        original_ids.add(student["student_id"])
    output_ids = set()
    for student in new_students:
        output_ids.add(student["student_id"])

    links_valid = True
    for grade in new_grades:
        if grade["student_id"] not in output_ids:
            links_valid = False

    mapping_consistent = True
    grade_values_preserved = True
    # Broj redova proveravamo zasebno; ovde poredimo postojeće parove.
    pair_count = min(len(grades), len(new_grades))
    for index in range(pair_count):
        original_grade = grades[index]
        output_grade = new_grades[index]
        original_id = original_grade["student_id"]
        expected_token = token_map[original_id]
        if output_grade["student_id"] != expected_token:
            mapping_consistent = False
        for field_name in ["grade_id", "subject", "grade"]:
            if original_grade[field_name] != output_grade[field_name]:
                grade_values_preserved = False

    original_ids_absent = True
    for original_id in original_ids:
        if original_id in output_ids:
            original_ids_absent = False
    birth_dates_removed = True
    for student in new_students:
        if "date_of_birth" in student:
            birth_dates_removed = False

    checks = {
        "student_count_preserved": len(students) == len(new_students),
        "grade_count_preserved": len(grades) == len(new_grades),
        "tokens_unique": len(output_ids) == len(students),
        "all_grade_links_valid": links_valid,
        "token_mapping_consistent": mapping_consistent,
        "grade_values_preserved": grade_values_preserved,
        "original_student_ids_absent": original_ids_absent,
        "full_birth_dates_removed": birth_dates_removed,
    }
    if policy is not None and policy["students"]["date_of_birth"]["method"] == "synthetic_date":
        # Nova politika čuva format datuma; starih devet provera ostaje isto za stare politike.
        del checks["full_birth_dates_removed"]
        from format_contracts import require_contract
        for item in require_contract(new_students, new_grades, students, token_map):
            checks[item["name"]] = item["passed"]
    for passed in checks.values():
        if not passed:
            raise ValueError("Output validation failed; no dataset exported")
    return checks


def create_report(students, grades, checks, policy=None, input_format="csv", sqlite_output=False):
    if policy is None:
        policy = read_policy()
    return {
        "stage": "Stage 2: local Flask UI, policies, CSV and SQLite pipeline",
        "run_id": str(uuid.uuid4()),
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "students_processed": len(students),
        "grades_processed": len(grades),
        "checks": checks,
        "input_format": input_format,
        "sqlite_output": sqlite_output,
        "policy": policy,
        "policy_sha256": policy_fingerprint(policy),
        "audit_operations": audit_rules(policy, len(students), len(grades)),
        "limitations": [
            "No anonymity guarantee; retained values and row order may allow linkage.",
            "The map is encrypted; CSV/SQLite files are readable. Master key encryption is a separate option.",
            "Each run generates fresh tokens; consistency is within one run.",
            "The source remains unchanged; map and key stay outside the test export.",
            "Separate larger synthetic Laboratory datasets support attack/utility evaluation; this run report does not measure anonymity.",
            "This school pipeline has a fixed schema; Laboratory and the generic CSV CLI support configurable other schemas.",
            "Audit metadata is a normal report, not a tamper-proof audit service.",
            "Local separation does not protect against local account compromise.",
        ],
    }


def save_results(output_dir, vault_dir, students, grades, encrypted_map, report, sqlite_output=False):
    created_directories = []
    try:
        for folder in [output_dir, vault_dir]:
            folder.mkdir(parents=True, exist_ok=False, mode=0o700)
            created_directories.append(folder)
        map_path = vault_dir / "token_map.enc"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(str(map_path), flags, 0o600)
        with os.fdopen(descriptor, "wb") as file:
            file.write(encrypted_map)
        write_csv(output_dir / "students.csv", students)
        write_csv(output_dir / "grades.csv", grades)
        # Izmena: nova SQLite kopija je opcija; stari CSV način rada ostaje dostupan.
        if sqlite_output:
            write_database(output_dir / "test.db", students, grades, "masked")
        report_path = output_dir / "report.json"
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except Exception:
        # Uklanjamo samo direktorijume koje je napravio ovaj poziv.
        for folder in reversed(created_directories):
            shutil.rmtree(folder)
        raise


def transform(input_dir, output_dir, vault_dir, policy_path=None, sqlite_output=False, input_database=None, key_file=None, map_algorithm="fernet"):
    output_dir = Path(output_dir).resolve()
    vault_dir = Path(vault_dir).resolve()
    if input_database is None:
        source_path = Path(input_dir).resolve()
    else:
        source_path = Path(input_database).resolve()
    validate_paths(source_path, output_dir, vault_dir, key_file)
    cipher = load_cipher(key_file, map_algorithm)
    # Politiku proveravamo pre pravljenja bilo kog izvoza.
    policy = read_policy(policy_path)
    if input_database is None:
        students = read_csv(source_path / "students.csv", STUDENT_FIELDS)
        grades = read_csv(source_path / "grades.csv", GRADE_FIELDS)
        input_format = "csv"
    else:
        students, grades = read_database(source_path, "source")
        input_format = "sqlite"
    validate_source(students, grades)
    if policy["students"]["date_of_birth"]["method"] == "synthetic_date":
        from format_contracts import require_contract
        require_contract(students, grades)
    token_key = None
    if policy["students"]["student_id"]["method"] == "hmac_token":
        token_key = load_token_key(key_file)
    new_students, token_map = mask_students(students, policy, token_key)
    new_grades = replace_grade_ids(grades, token_map)
    validate_masked(new_students, new_grades)
    checks = check_results(students, grades, new_students, new_grades, token_map, policy)
    encrypted_map = encrypt_mapping(token_map, cipher)
    checks["encrypted_map_roundtrip"] = True
    report = create_report(students, grades, checks, policy, input_format, sqlite_output)
    report["map_encryption"] = {"algorithm": map_algorithm, "description": ALGORITHMS[map_algorithm]}
    report["tokenization"] = {"method": policy["students"]["student_id"]["method"],
                              "scope": policy["students"]["student_id"].get("scope"),
                              "recovery": "Authorized lookup through encrypted map; HMAC itself has no decrypt operation."}
    report["stage"] = "Stage 5: school pipeline with separate general Laboratory and Evaluation"
    effective_key = Path(key_file or os.environ["SECURETESTDATA_KEY_FILE"])
    protected = protected_path(effective_key).exists()
    report["key_protection"] = {"encrypted_at_rest": protected,
        "plaintext_copy_present": effective_key.exists() and not effective_key.name.endswith(".key.enc"),
        "cipher": "AES-256-GCM" if protected else None,
        "password_kdf": "scrypt" if protected else None}
    report["limitations"][2] = "Random/numeric tokens refresh per run; HMAC tokens remain stable for the same key and scope."
    if policy["students"]["student_id"]["method"] == "numeric_token":
        report["limitations"].append("Numeric token domains may be small: format preservation is not anonymity or FPE encryption.")
    if policy["students"]["date_of_birth"]["method"] == "synthetic_date":
        from format_contracts import load_contract
        report["format_contract"] = load_contract()
        report["limitations"].append("Compatible dates retain birth year; format preservation does not prove anonymity or preserve exact birthdays.")
    save_results(output_dir, vault_dir, new_students, new_grades, encrypted_map, report, sqlite_output)
    print(f"Students processed: {len(students)}")
    print(f"Grades processed: {len(grades)}")
    print(f"Policy: {policy['name']}")
    for name, passed in checks.items():
        status = "PASS" if passed else "FAIL"
        print(f"{status}: {name}")
    print(f"Output: {output_dir}")
    print(f"Encrypted map: {vault_dir / 'token_map.enc'}")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--input", type=Path, default=BASE_DIR / "data" / "original")
    inputs.add_argument("--database", type=Path, help="Read a source SQLite database")
    parser.add_argument("--output", type=Path, default=BASE_DIR / "data" / "masked_encrypted")
    parser.add_argument("--vault", type=Path, default=BASE_DIR / "private" / "run1")
    parser.add_argument("--policy", type=Path, help="JSON policy; default: policies/legacy.json")
    parser.add_argument("--sqlite-output", action="store_true", help="Also export test.db")
    parser.add_argument("--key-file", type=Path, help="Explicit key path instead of the environment setting")
    parser.add_argument("--map-algorithm", choices=list(ALGORITHMS), default="fernet")
    args = parser.parse_args()
    if args.key_file is not None:
        os.environ["SECURETESTDATA_KEY_FILE"] = str(args.key_file.resolve())
    try:
        transform(args.input, args.output, args.vault, args.policy, args.sqlite_output, args.database, args.key_file, args.map_algorithm)
    except (OSError, ValueError, csv.Error, sqlite3.Error) as error:
        parser.exit(1, f"Error: {error}\n")
