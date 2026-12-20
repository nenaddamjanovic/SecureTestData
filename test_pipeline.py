"""Provere novih politika, SQLite obrade i naknadne validacije."""

import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet
from generate_data import generate_data, create_records
from generate_key import generate_key
from transform_data import transform, mask_students
from dataset import read_csv, write_csv
from database import write_database, read_database
from init_database import import_source
from policy_engine import read_policy, validate_policy, POLICY_DIR
from validate_output import validate_output
from vault import load_cipher, read_mapping


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base / "original"
        self.output = self.base / "output"
        self.vault = self.base / "private"
        self.key = self.base / "keys" / "map.key"
        self.quiet = contextlib.redirect_stdout(io.StringIO())
        self.quiet.__enter__()
        self.addCleanup(self.quiet.__exit__, None, None, None)
        generate_data(self.source)
        generate_key(self.key)
        setting = patch.dict(os.environ, {"SECURETESTDATA_KEY_FILE": str(self.key)})
        setting.start()
        self.addCleanup(setting.stop)

    def run_pipeline(self, policy="legacy", sqlite=False, source_db=None):
        return transform(self.source, self.output, self.vault,
                         POLICY_DIR / (policy + ".json"), sqlite, source_db)

    def custom_policy(self, policy):
        path = self.base / "custom.json"
        path.write_text(json.dumps(policy), encoding="utf-8")
        return path

    def load_masked(self):
        return read_csv(self.output / "students.csv"), read_csv(self.output / "grades.csv")

    def test_legacy_policy_keeps_original_columns_and_values(self):
        self.run_pipeline()
        students, grades = self.load_masked()
        self.assertEqual(list(students[0]), ["student_id", "first_name", "last_name", "email", "birth_year"])
        self.assertEqual(students[0]["first_name"], "Student")
        self.assertEqual(students[0]["last_name"], "001")
        self.assertEqual(students[0]["birth_year"], "2013")
        self.assertEqual(grades[0]["grade"], "2")

    def test_basic_policy_uses_faker_and_keeps_links(self):
        self.run_pipeline("basic")
        students, grades = self.load_masked()
        self.assertTrue(students[0]["first_name"])
        self.assertNotEqual(students[0]["first_name"], "Student")
        self.assertTrue(students[0]["email"].endswith("@example.test"))
        self.assertEqual(students[0]["student_id"], grades[0]["student_id"])

    def test_strict_policy_drops_email_and_generalizes_year(self):
        self.run_pipeline("strict")
        students, grades = self.load_masked()
        self.assertNotIn("email", students[0])
        self.assertNotIn("birth_year", students[0])
        self.assertNotIn("date_of_birth", students[0])
        self.assertEqual(students[0]["birth_year_band"], "2010-2014")

    def test_custom_rule_changes_output_without_python_change(self):
        policy = read_policy()
        policy["students"]["first_name"]["value"] = "Learner"
        policy["students"]["date_of_birth"] = {"method": "drop"}
        transform(self.source, self.output, self.vault, self.custom_policy(policy))
        students, grades = self.load_masked()
        self.assertEqual(students[0]["first_name"], "Learner")
        self.assertNotIn("birth_year", students[0])

    def test_unsupported_method_fails_before_output(self):
        policy = read_policy()
        policy["students"]["email"]["method"] = "keep"
        with self.assertRaisesRegex(ValueError, "Unsupported method"):
            transform(self.source, self.output, self.vault, self.custom_policy(policy))
        self.assertFalse(self.output.exists())
        self.assertFalse(self.vault.exists())

    def test_missing_policy_column_rejected(self):
        policy = read_policy()
        del policy["students"]["email"]
        with self.assertRaisesRegex(ValueError, "explicit rule"):
            validate_policy(policy)

    def test_non_string_policy_method_rejected_cleanly(self):
        for value in [None, [], {}, 42]:
            with self.subTest(value=value):
                policy = read_policy()
                policy["students"]["email"]["method"] = value
                with self.assertRaises(ValueError):
                    validate_policy(policy)

    def test_unknown_policy_column_rejected(self):
        policy = read_policy()
        policy["students"]["phone"] = {"method": "keep"}
        with self.assertRaises(ValueError):
            validate_policy(policy)

    def test_policy_extra_options_rejected(self):
        policy = read_policy()
        policy["students"]["student_id"]["seed"] = 42
        with self.assertRaises(ValueError):
            validate_policy(policy)

    def test_policy_cannot_change_foreign_key_rule(self):
        policy = read_policy()
        policy["grades"]["student_id"] = {"method": "random_token"}
        with self.assertRaisesRegex(ValueError, "reference"):
            validate_policy(policy)

    def test_policy_cannot_silently_change_grades(self):
        policy = read_policy()
        policy["grades"]["grade"] = {"method": "shuffle"}
        with self.assertRaises(ValueError):
            validate_policy(policy)

    def test_invalid_year_band_width_rejected(self):
        for width in [0, -1, True, 101, "5"]:
            with self.subTest(width=width):
                policy = read_policy(POLICY_DIR / "strict.json")
                policy["students"]["date_of_birth"]["width"] = width
                with self.assertRaisesRegex(ValueError, "width"):
                    validate_policy(policy)

    def test_duplicate_json_keys_rejected(self):
        path = self.base / "duplicate.json"
        path.write_text('{"version":1,"version":1}')
        with self.assertRaisesRegex(ValueError, "Duplicate JSON"):
            read_policy(path)

    def test_invalid_json_and_policy_version_rejected(self):
        path = self.base / "broken.json"
        path.write_text('{broken')
        with self.assertRaises(ValueError):
            read_policy(path)
        policy = read_policy()
        policy["version"] = 2
        with self.assertRaisesRegex(ValueError, "version"):
            validate_policy(policy)

    def test_unknown_source_column_rejected(self):
        students = read_csv(self.source / "students.csv")
        for student in students:
            student["unexpected_pii"] = "private"
        write_csv(self.source / "students.csv", students)
        with self.assertRaisesRegex(ValueError, "Unexpected columns"):
            self.run_pipeline()
        self.assertFalse(self.output.exists())

    def test_source_sqlite_roundtrip_and_no_overwrite(self):
        path = self.base / "source.db"
        import_source(self.source, path)
        before = path.read_bytes()
        students, grades = read_database(path, "source")
        self.assertEqual(len(students), 20)
        self.assertEqual(len(grades), 100)
        self.assertEqual(students[0]["student_id"], "1001")
        with self.assertRaises(FileExistsError):
            import_source(self.source, path)
        self.assertEqual(before, path.read_bytes())

    def test_missing_database_does_not_create_file(self):
        path = self.base / "missing.db"
        with self.assertRaises(sqlite3.Error):
            read_database(path)
        self.assertFalse(path.exists())

    def test_transform_from_database_preserves_source(self):
        path = self.base / "source.db"
        import_source(self.source, path)
        before = path.read_bytes()
        report = self.run_pipeline("basic", True, path)
        self.assertEqual(report["input_format"], "sqlite")
        self.assertEqual(before, path.read_bytes())
        students, grades = read_database(self.output / "test.db", "masked")
        self.assertEqual(len(students), 20)
        self.assertEqual(len(grades), 100)
        result = validate_output(database_path=self.output / "test.db", source_database=path,
                                 map_path=self.vault / "token_map.enc")
        self.assertTrue(result["valid"], result)

    def test_all_policies_export_equivalent_csv_and_sqlite(self):
        for name in ["legacy", "basic", "strict"]:
            with self.subTest(policy=name):
                self.output = self.base / (name + "_output")
                self.vault = self.base / (name + "_vault")
                self.run_pipeline(name, True)
                self.assertEqual(self.load_masked(), read_database(self.output / "test.db", "masked"))

    def test_wrong_database_kind_rejected(self):
        self.run_pipeline(sqlite=True)
        with self.assertRaisesRegex(ValueError, "source database"):
            read_database(self.output / "test.db", "source")

    def test_sqlite_constraints_reject_bad_relationship_and_grade(self):
        self.run_pipeline(sqlite=True)
        connection = sqlite3.connect(self.output / "test.db")
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE grades SET student_id = 'missing' WHERE grade_id = '1'")
            connection.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE grades SET grade = 9 WHERE grade_id = '1'")
            connection.rollback()
        finally:
            connection.close()

    def test_sql_parameters_preserve_quotes_as_data(self):
        students = read_csv(self.source / "students.csv")
        students[0]["last_name"] = "O'Brien; DROP TABLE students;"
        write_csv(self.source / "students.csv", students)
        path = self.base / "source.db"
        import_source(self.source, path)
        loaded, grades = read_database(path)
        self.assertEqual(loaded[0]["last_name"], students[0]["last_name"])
        self.assertEqual(len(loaded), 20)

    def test_export_failure_rolls_back_csv_and_vault(self):
        with patch("transform_data.write_database", side_effect=sqlite3.OperationalError("simulated")):
            with self.assertRaises(sqlite3.OperationalError):
                self.run_pipeline(sqlite=True)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.vault.exists())

    def test_sqlite_failure_removes_only_new_database(self):
        path = self.base / "broken.db"
        students, grades = create_records()
        with patch("database.sqlite3.connect", side_effect=sqlite3.OperationalError("simulated")):
            with self.assertRaises(sqlite3.OperationalError):
                write_database(path, students, grades, "source")
        self.assertFalse(path.exists())

    def test_validator_detects_csv_relationship_tampering(self):
        self.run_pipeline()
        students, grades = self.load_masked()
        students[0]["student_id"] = "stu_" + "0" * 32
        write_csv(self.output / "students.csv", students)
        result = validate_output(input_dir=self.output)
        checks = {}
        for check in result["checks"]:
            checks[check["name"]] = check["passed"]
        self.assertFalse(result["valid"])
        self.assertFalse(checks["all_grade_links_valid"])

    def test_validator_ignores_stale_report(self):
        self.run_pipeline()
        students, grades = self.load_masked()
        grades[0]["grade"] = "9"
        write_csv(self.output / "grades.csv", grades)
        result = validate_output(input_dir=self.output)
        self.assertFalse(result["valid"])
        report = json.loads((self.output / "report.json").read_text())
        self.assertTrue(report["checks"]["grade_values_preserved"])

    def test_validator_needs_source_to_detect_legal_grade_change(self):
        self.run_pipeline()
        students, grades = self.load_masked()
        grades[0]["grade"] = "3"
        write_csv(self.output / "grades.csv", grades)
        self.assertTrue(validate_output(input_dir=self.output)["valid"])
        self.assertFalse(validate_output(input_dir=self.output, original_dir=self.source)["valid"])

    def test_validator_detects_wrong_but_existing_student_link(self):
        self.run_pipeline()
        students, grades = self.load_masked()
        grades[0]["student_id"] = students[1]["student_id"]
        write_csv(self.output / "grades.csv", grades)
        self.assertTrue(validate_output(input_dir=self.output)["valid"])
        result = validate_output(input_dir=self.output, original_dir=self.source,
                                 map_path=self.vault / "token_map.enc")
        self.assertFalse(result["valid"])

    def test_validator_accepts_reordered_grade_rows(self):
        self.run_pipeline()
        students, grades = self.load_masked()
        grades.reverse()
        write_csv(self.output / "grades.csv", grades)
        result = validate_output(input_dir=self.output, original_dir=self.source,
                                 map_path=self.vault / "token_map.enc")
        self.assertTrue(result["valid"], result)

    def test_validator_checks_selected_policy_columns(self):
        self.run_pipeline("legacy")
        result = validate_output(input_dir=self.output, policy_path=POLICY_DIR / "strict.json")
        self.assertFalse(result["valid"])

    def test_validator_rejects_malformed_year(self):
        self.run_pipeline()
        students, grades = self.load_masked()
        students[0]["birth_year"] = "tomorrow"
        write_csv(self.output / "students.csv", students)
        self.assertFalse(validate_output(input_dir=self.output)["valid"])

    def test_validator_missing_input_does_not_create_directories(self):
        path = self.base / "missing"
        self.assertFalse(validate_output(input_dir=path)["valid"])
        self.assertFalse(path.exists())

    def test_report_contains_audit_but_no_key_or_id_map(self):
        report = self.run_pipeline("basic")
        text = json.dumps(report)
        self.assertEqual(len(report["audit_operations"]), 9)
        self.assertEqual(len(report["policy_sha256"]), 64)
        self.assertNotIn(self.key.read_text().strip(), text)
        self.assertNotIn("pupil001@example.test", text)
        self.assertNotIn('"1001"', text)
        self.assertNotIn("student_ids", report)

    def test_generator_supports_larger_dataset(self):
        students, grades = create_records(100)
        self.assertEqual(len(students), 100)
        self.assertEqual(len(grades), 500)
        for count in [0, -1, 10001, True]:
            with self.assertRaises(ValueError):
                create_records(count)

    def test_invalid_decrypted_map_structure_rejected(self):
        cipher = load_cipher()
        path = self.base / "invalid.enc"
        for document in [[], {"version": 2, "student_ids": {}},
                         {"version": 1, "student_ids": {"1": "same", "2": "same"}}]:
            path.write_bytes(cipher.encrypt(json.dumps(document).encode("utf-8")))
            with self.assertRaises(ValueError):
                read_mapping(path, cipher)


if __name__ == "__main__":
    unittest.main()
