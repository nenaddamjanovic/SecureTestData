"""Regresija novih algoritama, tokena, migracije i autorizovanog vraćanja ID-ja."""

import contextlib
import copy
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet, InvalidToken
from crypto_methods import MapCipher, ALGORITHMS, HEADERS, derive_key
from tokenization import make_token
from vault import load_cipher, read_mapping, encrypt_mapping
from policy_engine import read_policy, POLICY_DIR, validate_policy
from transform_data import transform, mask_students
from validate_output import validate_output
from database import read_database
from dataset import read_csv, write_csv
from setup_demo import setup_demo
from migrate_from import migrate_from
from app import create_app, BASE_DIR
from web_store import query


class CryptoTests(unittest.TestCase):
    def test_all_algorithms_roundtrip_and_random_ciphertext(self):
        key = Fernet.generate_key()
        for algorithm in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                cipher = MapCipher(key, algorithm)
                first = cipher.encrypt(b"private map")
                second = cipher.encrypt(b"private map")
                self.assertNotEqual(first, second)
                # Čitanje ne zavisi od algoritma izabranog za sledeće pisanje.
                self.assertEqual(MapCipher(key).decrypt(first), b"private map")
                self.assertNotIn(b"private map", first)

    def test_wrong_key_and_tamper_rejected_by_all_algorithms(self):
        key = Fernet.generate_key()
        for algorithm in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                encrypted = MapCipher(key, algorithm).encrypt(b"secret")
                with self.assertRaises(InvalidToken):
                    MapCipher(Fernet.generate_key()).decrypt(encrypted)
                changed = bytearray(encrypted)
                changed[-1] ^= 1
                with self.assertRaises(InvalidToken):
                    MapCipher(key).decrypt(bytes(changed))

    def test_aead_header_nonce_truncation_and_algorithm_substitution_rejected(self):
        key = Fernet.generate_key()
        for algorithm, header in HEADERS.items():
            encrypted = MapCipher(key, algorithm).encrypt(b"data")
            for index in [0, len(header), len(encrypted)-1]:
                changed = bytearray(encrypted)
                changed[index] ^= 1
                with self.assertRaises(InvalidToken):
                    MapCipher(key).decrypt(bytes(changed))
            with self.assertRaises(InvalidToken):
                MapCipher(key).decrypt(header + b"short")
            other = "chacha20" if algorithm == "aes256gcm" else "aes256gcm"
            with self.assertRaises(InvalidToken):
                MapCipher(key).decrypt(HEADERS[other] + encrypted[len(header):])

    def test_old_fernet_interoperability_both_directions(self):
        key = Fernet.generate_key()
        self.assertEqual(MapCipher(key).decrypt(Fernet(key).encrypt(b"old")), b"old")
        self.assertEqual(Fernet(key).decrypt(MapCipher(key).encrypt(b"new")), b"new")

    def test_keys_are_domain_separated(self):
        key = Fernet.generate_key()
        purposes = ["map/aes256gcm", "map/chacha20", "student-id/hmac-sha256"]
        keys = set()
        for purpose in purposes:
            value = derive_key(key, purpose)
            self.assertEqual(value, derive_key(key, purpose))
            self.assertEqual(len(value), 32)
            keys.add(value)
        self.assertEqual(len(keys), 3)

    def test_unsupported_algorithm_and_bad_key_rejected(self):
        with self.assertRaises(ValueError):
            MapCipher(Fernet.generate_key(), "aes-ecb")
        with self.assertRaises(ValueError):
            MapCipher(b"bad")

    def test_hmac_stability_key_and_scope_separation(self):
        rule = {"method": "hmac_token", "scope": "school-a"}
        key = derive_key(Fernet.generate_key(), "test")
        first = make_token("1001", rule, set(), {"1001"}, key)
        self.assertEqual(first, make_token("1001", rule, set(), {"1001"}, key))
        self.assertNotEqual(first, make_token("1002", rule, set(), {"1001"}, key))
        self.assertNotEqual(first, make_token("1001", {"method": "hmac_token", "scope": "school-b"}, set(), {"1001"}, key))
        self.assertNotEqual(first, make_token("1001", rule, set(), {"1001"}, b"x"*32))
        with self.assertRaises(ValueError):
            make_token("1001", rule, set(), {"1001"})

    def test_hmac_collision_fails_closed(self):
        rule = {"method": "hmac_token", "scope": "a"}
        token = make_token("1001", rule, set(), set(), b"k"*32)
        with self.assertRaises(ValueError):
            make_token("1001", rule, {token}, set(), b"k"*32)

    def test_numeric_leading_zeros_exclusions_and_exhaustion(self):
        rule = {"method": "numeric_token"}
        with patch("tokenization.secrets.randbelow", side_effect=[1001, 0]):
            self.assertEqual(make_token("1001", rule, set(), {"1001"}), "0000")
        with self.assertRaises(ValueError):
            make_token("1", rule, set(), set("0123456789"))
        for value in ["abc", "١٢٣", "1"*19]:
            with self.assertRaises(ValueError):
                make_token(value, rule, set(), {value})
        with patch("tokenization.secrets.randbelow", return_value=1):
            with self.assertRaises(ValueError):
                make_token("1", rule, set(), {"1"})

    def test_policy_scope_validation_and_no_unknown_options(self):
        policy = read_policy(POLICY_DIR / "stable.json")
        for scope in ["", None, "a\x00b", "x"*65]:
            policy["students"]["student_id"]["scope"] = scope
            with self.assertRaises(ValueError):
                validate_policy(policy)


class AdvancedIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "old"
        shutil.copytree(BASE_DIR / "policies", self.root / "policies")
        self.passwords = {"admin": "Admin-test-password-2026", "tester": "Tester-test-password-2026"}
        with contextlib.redirect_stdout(io.StringIO()):
            setup_demo(self.root, passwords=self.passwords)
        self.key = self.root / ".secrets" / "token_map.key"
        self.app = create_app(self.root, {"TESTING": True})
        self.client = self.app.test_client()
        self.store = self.root / "instance" / "web.db"

    def login(self, username="admin"):
        self.client.get("/login")
        self.client.post("/login", data={"username": username, "password": self.passwords[username], "csrf_token": self.csrf()})

    def csrf(self):
        with self.client.session_transaction() as state:
            return state["csrf"]

    def new_run(self, policy="basic", algorithm="fernet"):
        with contextlib.redirect_stdout(io.StringIO()):
            response = self.client.post("/transform", data={"policy": policy, "map_algorithm": algorithm, "csrf_token": self.csrf()})
        self.assertEqual(response.status_code, 302)
        run_id = response.location.rsplit("/",1)[-1]
        self.assertEqual(len(run_id), 32)
        return run_id

    def test_all_six_policies_times_three_algorithms_and_strong_validation(self):
        for policy in ["legacy", "basic", "strict", "stable", "numeric", "minimal"]:
            for algorithm in ALGORITHMS:
                with self.subTest(policy=policy, algorithm=algorithm):
                    output = self.root / "data" / f"{policy}-{algorithm}"
                    vault = self.root / "private" / f"{policy}-{algorithm}"
                    policy_path = self.root / "policies" / (policy + ".json")
                    with contextlib.redirect_stdout(io.StringIO()):
                        report = transform(None, output, vault, policy_path, True, self.root / "data/source.db", self.key, algorithm)
                    self.assertTrue(all(report["checks"].values()))
                    self.assertEqual(report["map_encryption"]["algorithm"], algorithm)
                    students, grades = read_database(output / "test.db", "masked")
                    self.assertEqual((len(students), len(grades)), (20,100))
                    for source in [dict(input_dir=output), dict(database_path=output / "test.db")]:
                        result = validate_output(**source, source_database=self.root / "data/source.db", map_path=vault / "token_map.enc", policy_path=policy_path, key_file=self.key)
                        self.assertTrue(result["valid"], result)
                    mapping = read_mapping(vault / "token_map.enc", load_cipher(self.key))
                    self.assertIn("1001", mapping)
                    before = (vault / "token_map.enc").read_bytes()
                    with self.assertRaises(FileExistsError):
                        transform(None, output, vault, policy_path, True, self.root / "data/source.db", self.key, algorithm)
                    self.assertEqual(before, (vault / "token_map.enc").read_bytes())

    def test_web_encryption_choices_recovery_and_audit(self):
        self.login()
        for algorithm in ALGORITHMS:
            run_id = self.new_run("stable", algorithm)
            page = self.client.get(f"/runs/{run_id}").get_data(as_text=True)
            self.assertIn(ALGORITHMS[algorithm], page)
            mapping = read_mapping(self.root / "private/web" / run_id / "token_map.enc", load_cipher(self.key))
            response = self.client.post(f"/runs/{run_id}/recover", data={"token": mapping["1001"], "csrf_token": self.csrf()})
            self.assertIn("<strong>1001</strong>", response.get_data(as_text=True))
        events = query(self.store, "SELECT * FROM recovery_events")
        self.assertEqual(len(events), 3)
        self.assertEqual(set(events[0]), {"id", "run_id", "user_id", "created_at", "success"})

    def test_invalid_algorithm_no_output_and_tester_recovery_forbidden(self):
        self.login()
        response = self.client.post("/transform", data={"policy": "basic", "map_algorithm": "ecb", "csrf_token": self.csrf()})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(query(self.store, "SELECT * FROM runs"), [])
        run_id = self.new_run("numeric", "aes256gcm")
        self.client.post("/logout", data={"csrf_token": self.csrf()})
        self.login("tester")
        self.assertEqual(self.client.get(f"/runs/{run_id}/recover").status_code,403)
        self.assertEqual(self.client.post(f"/runs/{run_id}/recover", data={"token": "0000", "csrf_token": self.csrf()}).status_code,403)
        self.assertEqual(self.client.get("/methods").status_code,200)
        self.assertEqual(query(self.store, "SELECT * FROM recovery_events"), [])

    def test_unknown_token_and_corrupt_map_show_error_not_id(self):
        self.login()
        run_id = self.new_run("numeric", "chacha20")
        response = self.client.post(f"/runs/{run_id}/recover", data={"token": "missing", "csrf_token": self.csrf()})
        self.assertIn("Token not found", response.get_data(as_text=True))
        (self.root / "private/web" / run_id / "token_map.enc").write_bytes(b"corrupt")
        response = self.client.post(f"/runs/{run_id}/recover", data={"token": "1001", "csrf_token": self.csrf()})
        self.assertIn("Recovery rejected", response.get_data(as_text=True))
        self.assertNotIn("<strong>1001</strong>", response.get_data(as_text=True))

    def test_masking_edits_fail_validation(self):
        self.login()
        run_id = self.new_run("minimal", "aes256gcm")
        output = self.root / "data/runs" / run_id
        students = read_csv(output / "students.csv")
        students[0]["first_name"] = "accidental original name"
        write_csv(output / "students.csv", students)
        result = validate_output(input_dir=output, source_database=self.root / "data/source.db", map_path=self.root / "private/web" / run_id / "token_map.enc", policy_path=self.root / "policies/minimal.json", key_file=self.key)
        self.assertFalse(result["valid"])
        self.assertIn("masking_rules_match", [c["name"] for c in result["checks"] if not c["passed"]])

    def test_numeric_demo_and_leading_zero_sqlite_preservation(self):
        self.login()
        run_id = self.new_run("numeric", "aes256gcm")
        response = self.client.post(f"/runs/{run_id}/demo", data={"change": "broken_link", "csrf_token": self.csrf()})
        demo_id = response.location.rsplit("/",1)[-1]
        result = validate_output(input_dir=self.root / "data/runs" / demo_id, source_database=self.root / "data/source.db", map_path=self.root / "private/web" / demo_id / "token_map.enc", policy_path=self.root / "policies/numeric.json", key_file=self.key)
        self.assertFalse(result["valid"])
        from database import write_database
        students, grades = read_database(self.root / "data/source.db", "source")
        policy = read_policy(POLICY_DIR / "numeric.json")
        with patch("tokenization.secrets.randbelow", side_effect=range(20)):
            masked, mapping = mask_students(students, policy)
        from transform_data import replace_grade_ids
        path = self.root / "data/zeros.db"
        write_database(path, masked, replace_grade_ids(grades,mapping), "masked")
        loaded, _ = read_database(path,"masked")
        self.assertEqual(loaded[0]["student_id"],"0000")

    def test_migration_bad_source_leaves_old_and_new_untouched(self):
        destination = Path(self.tmp.name) / "new"
        destination.mkdir()
        original_database = (self.root / "data/source.db").read_bytes()
        original_key = self.key.read_bytes()
        self.key.unlink()
        with self.assertRaises(OSError):
            migrate_from(self.root, destination)
        self.assertEqual(list(destination.iterdir()), [])
        self.assertEqual((self.root / "data/source.db").read_bytes(), original_database)
        self.key.write_bytes(original_key)
        (destination / ".secrets").mkdir()
        marker = destination / ".secrets/keep.key"
        marker.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            migrate_from(self.root, destination)
        self.assertEqual(marker.read_bytes(), b"existing")

    def test_hmac_recomputation_rejects_valid_shape_in_reencrypted_map(self):
        self.login()
        run_id = self.new_run("stable", "aes256gcm")
        output = self.root / "data/runs" / run_id
        map_path = self.root / "private/web" / run_id / "token_map.enc"
        cipher = load_cipher(self.key, "aes256gcm")
        mapping = read_mapping(map_path, cipher)
        old_token = mapping["1001"]
        new_token = "stu_" + "0" * 64
        mapping["1001"] = new_token
        # Modelujemo grešku autorizovanog procesa: i mapa i CSV imaju istu pogrešnu zamenu.
        for filename in ["students.csv", "grades.csv"]:
            rows = read_csv(output / filename)
            for row in rows:
                if row["student_id"] == old_token:
                    row["student_id"] = new_token
            write_csv(output / filename, rows)
        map_path.write_bytes(encrypt_mapping(mapping, cipher))
        result = validate_output(input_dir=output, source_database=self.root / "data/source.db", map_path=map_path, policy_path=self.root / "policies/stable.json", key_file=self.key)
        outcomes = {}
        for check in result["checks"]:
            outcomes[check["name"]] = check["passed"]
        self.assertTrue(outcomes["token_format_valid"])
        self.assertTrue(outcomes["token_mapping_consistent"])
        self.assertFalse(outcomes["hmac_tokens_match"])
        self.assertFalse(result["valid"])

    def test_migration_preserves_data_keys_passwords_and_old_runs(self):
        self.login()
        run_id = self.new_run()
        destination = Path(self.tmp.name) / "new"
        shutil.copytree(BASE_DIR / "policies", destination / "policies")
        with contextlib.redirect_stdout(io.StringIO()):
            migrate_from(self.root, destination)
            setup_demo(destination)
        for relative in [".secrets/token_map.key", ".secrets/flask_session.key", "data/source.db", f"private/web/{run_id}/token_map.enc", f"data/runs/{run_id}/students.csv"]:
            self.assertEqual((destination / relative).read_bytes(),(self.root / relative).read_bytes())
        users_old=query(self.store,"SELECT username,password_hash,role FROM users ORDER BY id")
        self.assertEqual(users_old,query(destination / "instance/web.db","SELECT username,password_hash,role FROM users ORDER BY id"))
        self.assertEqual(query(destination / "instance/web.db","SELECT * FROM auth_sessions"),[])
        # Stara mapa se čita u novom modulu bez konverzije.
        read_mapping(destination / "private/web" / run_id / "token_map.enc",load_cipher(destination / ".secrets/token_map.key"))
        with self.assertRaises(FileExistsError):
            migrate_from(self.root,destination)
        with self.assertRaises(ValueError):
            migrate_from(self.root,self.root)
        app=create_app(destination,{"TESTING":True})
        client=app.test_client()
        client.get("/login")
        with client.session_transaction() as state:
            csrf=state["csrf"]
        self.assertEqual(client.post("/login",data={"username":"admin","password":self.passwords["admin"],"csrf_token":csrf}).status_code,302)
        self.assertEqual(client.get(f"/runs/{run_id}").status_code,200)


if __name__ == "__main__":
    unittest.main()
