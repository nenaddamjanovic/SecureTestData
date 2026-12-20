"""Uvozi sintetički CSV izvor u novu SQLite bazu bez prepisivanja."""

import argparse
import sqlite3
from pathlib import Path
from dataset import read_csv, STUDENT_FIELDS, GRADE_FIELDS
from database import write_database

BASE_DIR = Path(__file__).resolve().parent


def import_source(input_dir, output_path):
    students = read_csv(input_dir / "students.csv", STUDENT_FIELDS)
    grades = read_csv(input_dir / "grades.csv", GRADE_FIELDS)
    write_database(output_path, students, grades, "source")
    return len(students), len(grades)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=BASE_DIR / "data" / "original")
    parser.add_argument("--output", type=Path, default=BASE_DIR / "data" / "source.db")
    args = parser.parse_args()
    try:
        students, grades = import_source(args.input, args.output)
        print(f"SQLite source created: {args.output}")
        print(f"Students: {students}; grades: {grades}")
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Error: {error}\n")
