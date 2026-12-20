"""Pravi sintetičke učenike i ocene za demonstraciju projekta."""

import argparse
import csv
import random
from datetime import date, timedelta
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
FIRST_NAMES = [
    "Ana", "Marko", "Nina", "Luka", "Sara", "Petar", "Mila", "Nikola",
    "Nenad", "Jovan",
]
LAST_NAMES = [
    "Radovanović", "Novak", "Horvat", "Petrovic", "Jovic", "Kovac", "Ilic",
    "Markovic", "Damjanovic",
]
SUBJECTS = ["Mathematics", "English", "History", "Biology", "Geography"]


def write_csv(path, rows):
    # Ključevi prvog reda određuju nazive i redosled kolona.
    column_names = list(rows[0].keys())
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=column_names)
        writer.writeheader()
        writer.writerows(rows)


def create_records(count=20, seed=42):
    # Seed je samo za ponovljive demo podatke, nikada za tajne.
    if type(count) is not int or not 1 <= count <= 10000:
        raise ValueError("Student count must be between 1 and 10000")
    rng = random.Random(seed)
    students = []
    grades = []
    earliest_birthday = date(2012, 1, 1)

    for number in range(1, count + 1):
        student_id = str(1000 + number)
        first_name = rng.choice(FIRST_NAMES)
        last_name = rng.choice(LAST_NAMES)
        days_to_add = rng.randrange(1096)
        birthday = earliest_birthday + timedelta(days=days_to_add)

        student = {
            "student_id": student_id,
            "first_name": first_name,
            "last_name": last_name,
            "email": f"pupil{number:03d}@example.test",
            "date_of_birth": birthday.isoformat(),
        }
        students.append(student)

        for subject in SUBJECTS:
            # Isti ID povezuje ocenu sa upravo napravljenim učenikom.
            grade = {
                "grade_id": str(len(grades) + 1),
                "student_id": student_id,
                "subject": subject,
                "grade": rng.randint(1, 5),
            }
            grades.append(grade)

    return students, grades


def generate_data(output_dir, count=20, seed=42):
    # Izmena: podrazumevano 20 učenika; veći skup koristimo za buduću evaluaciju.
    students, grades = create_records(count, seed)
    students_path = output_dir / "students.csv"
    grades_path = output_dir / "grades.csv"
    if students_path.exists() or grades_path.exists():
        raise FileExistsError(
            "Output files already exist. Choose a new --output directory."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    write_csv(students_path, students)
    write_csv(grades_path, grades)
    print("SYNTHETIC DEMO DATA ONLY - no real student records.")
    print(f"Students: {len(students)}")
    print(f"Grades: {len(grades)}")
    print(f"Output: {output_dir.resolve()}")
    print("Source data ready. Next run init_database.py or transform_data.py.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, default=BASE_DIR / "data" / "original"
    )
    parser.add_argument("--students", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    try:
        generate_data(args.output, args.students, args.seed)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")
