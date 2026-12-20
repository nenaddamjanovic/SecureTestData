"""Pokretanje: py -m unittest -v test_security.py. Koristi privremene podatke."""

import contextlib
import csv
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet
from generate_data import generate_data
from generate_key import generate_key
from restore_id import find_original_id
from transform_data import transform, read_csv, write_csv, mask_students
from vault import load_cipher, read_mapping


class SecurityTests(unittest.TestCase):
    def setUp(self):
        # Svaki test dobija svoje podatke i ključ u privremenoj fascikli.
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base / "original"
        self.output = self.base / "masked"
        self.vault = self.base / "private"
        self.key = self.base / "secrets" / "demo.key"
        with contextlib.redirect_stdout(io.StringIO()):
            generate_data(self.source)
            generate_key(self.key)
        self.env = patch.dict(os.environ, {"SECURETESTDATA_KEY_FILE": str(self.key)})
        self.env.start()
        self.addCleanup(self.env.stop)

    def run_transform(self):
        # Utišavamo samo normalne poruke, ne rezultate unittest runnera.
        with contextlib.redirect_stdout(io.StringIO()):
            transform(self.source, self.output, self.vault)

    def load_students(self):
        return read_csv(self.source / "students.csv", [
            "student_id", "first_name", "last_name", "email", "date_of_birth"
        ])

    def load_grades(self):
        return read_csv(self.source / "grades.csv", [
            "grade_id", "student_id", "subject", "grade"
        ])

    def test_roundtrip_and_csv_correspondence(self):
        self.run_transform()
        mapping = read_mapping(self.vault / "token_map.enc", load_cipher())
        with (self.output / "students.csv").open(encoding="utf-8-sig", newline="") as file:
            students = list(csv.DictReader(file))
        csv_tokens = set()
        for student in students:
            csv_tokens.add(student["student_id"])
        output_files = set()
        for path in self.output.iterdir():
            output_files.add(path.name)
        self.assertEqual(len(mapping), 20)
        self.assertEqual(mapping["1001"], students[0]["student_id"])
        self.assertEqual(set(mapping.values()), csv_tokens)
        self.assertEqual(output_files, {"students.csv", "grades.csv", "report.json"})

    def test_wrong_key_rejected(self):
        self.run_transform()
        wrong_cipher = Fernet(Fernet.generate_key())
        with self.assertRaisesRegex(ValueError, "Decryption rejected"):
            read_mapping(self.vault / "token_map.enc", wrong_cipher)

    def test_modified_map_rejected(self):
        self.run_transform()
        path = self.vault / "token_map.enc"
        data = bytearray(path.read_bytes())
        middle_index = len(data) // 2
        if data[middle_index] == ord("A"):
            data[middle_index] = ord("B")
        else:
            data[middle_index] = ord("A")
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "Decryption rejected"):
            read_mapping(path, load_cipher())

    def test_missing_key_setting_creates_no_output(self):
        del os.environ["SECURETESTDATA_KEY_FILE"]
        with self.assertRaisesRegex(ValueError, "Set SECURETESTDATA_KEY_FILE"):
            self.run_transform()
        self.assertFalse(self.output.exists())
        self.assertFalse(self.vault.exists())

    def test_existing_key_not_overwritten(self):
        before = self.key.read_bytes()
        with self.assertRaises(FileExistsError):
            generate_key(self.key)
        self.assertEqual(before, self.key.read_bytes())

    def test_map_cannot_be_inside_export(self):
        with self.assertRaisesRegex(ValueError, "separate directories"):
            transform(self.source, self.output, self.output / "private")
        self.assertFalse(self.output.exists())

    def test_existing_export_not_overwritten(self):
        self.run_transform()
        before = (self.output / "students.csv").read_bytes()
        with self.assertRaises(FileExistsError):
            self.run_transform()
        self.assertEqual(before, (self.output / "students.csv").read_bytes())

    def test_generator_counts_and_relations(self):
        students = self.load_students()
        grades = self.load_grades()
        counts = {}
        for student in students:
            counts[student["student_id"]] = 0
        for grade in grades:
            self.assertIn(grade["student_id"], counts)
            counts[grade["student_id"]] = counts[grade["student_id"]] + 1
        self.assertEqual(len(students), 20)
        self.assertEqual(len(grades), 100)
        for count in counts.values():
            self.assertEqual(count, 5)

    def test_generator_does_not_overwrite(self):
        path = self.source / "students.csv"
        before = path.read_bytes()
        with self.assertRaises(FileExistsError):
            generate_data(self.source)
        self.assertEqual(before, path.read_bytes())

    def test_unknown_student_rejected(self):
        grades = self.load_grades()
        grades[0]["student_id"] = "UNKNOWN"
        write_csv(self.source / "grades.csv", grades)
        with self.assertRaisesRegex(ValueError, "unknown student"):
            self.run_transform()
        self.assertFalse(self.output.exists())

    def test_duplicate_student_rejected(self):
        students = self.load_students()
        students[1]["student_id"] = students[0]["student_id"]
        write_csv(self.source / "students.csv", students)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.run_transform()

    def test_invalid_grade_rejected(self):
        grades = self.load_grades()
        grades[0]["grade"] = "6"
        write_csv(self.source / "grades.csv", grades)
        with self.assertRaisesRegex(ValueError, "from 1 to 5"):
            self.run_transform()

    def test_empty_field_rejected(self):
        students = self.load_students()
        students[0]["email"] = "   "
        write_csv(self.source / "students.csv", students)
        with self.assertRaisesRegex(ValueError, "Missing or malformed"):
            self.run_transform()

    def test_malformed_key_rejected(self):
        self.key.write_bytes(b"not-a-valid-fernet-key")
        with self.assertRaises(ValueError):
            self.run_transform()
        self.assertFalse(self.output.exists())
        self.assertFalse(self.vault.exists())

    def test_recovery_and_unknown_token(self):
        self.run_transform()
        mapping = read_mapping(self.vault / "token_map.enc", load_cipher())
        original_id = find_original_id(mapping, mapping["1001"])
        self.assertEqual(original_id, "1001")
        with self.assertRaisesRegex(ValueError, "Token not found"):
            find_original_id(mapping, "stu_unknown")

    def test_token_collision_retried(self):
        students = self.load_students()
        # Samo u testu nameštamo ponovljen token da proverimo while petlju.
        fake_values = ["a" * 32, "a" * 32, "b" * 32]
        with patch("transform_data.secrets.token_hex", side_effect=fake_values):
            masked, mapping = mask_students(students[:2])
        self.assertNotEqual(masked[0]["student_id"], masked[1]["student_id"])
        self.assertEqual(len(mapping), 2)

    def test_key_cannot_be_inside_export(self):
        bad_path = self.output / "secret.key"
        os.environ["SECURETESTDATA_KEY_FILE"] = str(bad_path)
        with self.assertRaisesRegex(ValueError, "Keep the key outside"):
            self.run_transform()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
