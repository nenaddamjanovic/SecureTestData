"""Provere web tokova, backend dozvola, CSRF-a i prikaza grešaka."""

import contextlib
import io
import json
import re
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from app import create_app, BASE_DIR
from setup_demo import setup_demo
from database import read_database
from web_store import query


class WebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        shutil.copytree(BASE_DIR / "policies", self.root / "policies")
        self.passwords = {"admin": "Admin-test-password-2026", "tester": "Tester-test-password-2026"}
        with contextlib.redirect_stdout(io.StringIO()):
            setup_demo(self.root, passwords=self.passwords)
        self.app = create_app(self.root, {"TESTING": True})
        self.client = self.app.test_client()
        self.store = self.root / "instance" / "web.db"

    def csrf(self, client=None):
        client = client or self.client
        client.get("/login")
        with client.session_transaction() as state:
            return state["csrf"]

    def login(self, username="admin", client=None):
        client = client or self.client
        return client.post("/login", data={"username": username, "password": self.passwords[username],
                                          "csrf_token": self.csrf(client)})

    def token(self):
        with self.client.session_transaction() as state:
            return state["csrf"]

    def new_run(self, policy="basic"):
        with contextlib.redirect_stdout(io.StringIO()):
            response = self.client.post("/transform", data={"policy": policy, "csrf_token": self.token()})
        self.assertEqual(response.status_code, 302)
        return response.location.rsplit("/", 1)[-1]

    def validate(self, run_id, format_name="csv"):
        response = self.client.post(f"/runs/{run_id}/validate", data={"format": format_name, "csrf_token": self.token()})
        self.assertEqual(response.status_code, 302)
        row = query(self.store, "SELECT result_json FROM validations WHERE run_id = ? ORDER BY id DESC", (run_id,), one=True)
        return json.loads(row["result_json"])

    def test_setup_stores_hashes_and_does_not_overwrite_secrets(self):
        rows = query(self.store, "SELECT * FROM users")
        for row in rows:
            self.assertTrue(row["password_hash"].startswith("scrypt:"))
            self.assertNotEqual(row["password_hash"], self.passwords[row["username"]])
        key = self.root / ".secrets" / "token_map.key"
        before = key.read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(setup_demo(self.root), [])
        self.assertEqual(before, key.read_bytes())
        self.assertEqual(len(query(self.store, "SELECT * FROM users")), 2)

    def test_anonymous_pages_require_login(self):
        for path in ["/", "/data", "/transform", "/source"]:
            self.assertEqual(self.client.get(path).status_code, 302)

    def test_wrong_password_rejected_and_throttled(self):
        for index in range(5):
            response = self.client.post("/login", data={"username": "admin", "password": "wrong", "csrf_token": self.csrf()})
            self.assertEqual(response.status_code, 401)
        self.assertEqual(self.login().status_code, 429)

    def test_all_post_forms_require_csrf(self):
        self.assertEqual(self.client.post("/login", data={"username": "admin", "password": self.passwords["admin"]}).status_code, 400)
        self.login()
        self.assertEqual(self.client.post("/transform", data={"policy": "basic"}).status_code, 400)
        self.assertEqual(self.client.post("/logout").status_code, 400)

    def test_non_ascii_csrf_is_rejected_without_server_error(self):
        self.csrf()
        self.assertEqual(self.client.post("/login", data={"csrf_token": "nevažeći"}).status_code, 400)

    def test_tester_cannot_run_admin_operations(self):
        self.login("tester")
        self.assertEqual(self.client.get("/transform").status_code, 403)
        self.assertEqual(self.client.get("/source").status_code, 403)
        self.assertEqual(self.client.post("/transform", data={"policy": "basic", "csrf_token": self.token()}).status_code, 403)
        self.assertEqual(query(self.store, "SELECT * FROM runs"), [])

    def test_dynamic_masking_has_no_original_pii_in_tester_response(self):
        before = (self.root / "data" / "source.db").read_bytes()
        self.login("tester")
        response = self.client.get("/data?dataset=live&role=admin&raw=1")
        text = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Dynamic masking", text)
        self.assertNotIn("pupil001@example.test", text)
        self.assertNotIn("2013-07-17", text)
        self.assertIn("2010-2014", text)
        self.assertIn("stu_", text)
        self.assertEqual(before, (self.root / "data" / "source.db").read_bytes())

    def test_admin_can_view_synthetic_original(self):
        self.login()
        text = self.client.get("/data").get_data(as_text=True)
        self.assertIn("pupil001@example.test", text)
        self.assertIn("2013-07-17", text)

    def test_transform_creates_separate_csv_sqlite_and_map(self):
        self.login()
        source = (self.root / "data" / "source.db").read_bytes()
        first = self.new_run("basic")
        second = self.new_run("strict")
        self.assertNotEqual(first, second)
        for run_id in [first, second]:
            output = self.root / "data" / "runs" / run_id
            self.assertTrue((output / "test.db").exists())
            self.assertFalse((output / "token_map.enc").exists())
            self.assertTrue((self.root / "private" / "web" / run_id / "token_map.enc").exists())
            students, grades = read_database(output / "test.db", "masked")
            self.assertEqual((len(students), len(grades)), (20, 100))
        self.assertEqual(source, (self.root / "data" / "source.db").read_bytes())

    def test_policy_paths_and_unknown_run_ids_rejected(self):
        self.login()
        response = self.client.post("/transform", data={"policy": "../../private/map", "csrf_token": self.token()})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/runs/" + "0" * 32).status_code, 404)
        self.assertEqual(self.client.get("/runs/not-a-run").status_code, 404)

    def test_tester_can_validate_and_download_only_approved_files(self):
        self.login()
        run_id = self.new_run()
        self.client.post("/logout", data={"csrf_token": self.token()})
        self.login("tester")
        self.assertTrue(self.validate(run_id)["valid"])
        self.assertTrue(self.validate(run_id, "sqlite")["valid"])
        for filename in ["students.csv", "grades.csv", "report.json", "test.db"]:
            response = self.client.get(f"/runs/{run_id}/download/{filename}")
            self.assertEqual(response.status_code, 200)
            self.assertIn("attachment", response.headers["Content-Disposition"])
            response.close()
        for filename in ["token_map.enc", "token_map.key", "source.db", "web.db"]:
            self.assertEqual(self.client.get(f"/runs/{run_id}/download/{filename}").status_code, 404)
        self.assertEqual(self.client.get("/.secrets/token_map.key").status_code, 404)
        self.assertEqual(self.client.get(f"/private/web/{run_id}/token_map.enc").status_code, 404)

    def test_download_rejects_symlink_outside_export(self):
        self.login()
        run_id = self.new_run()
        path = self.root / "data" / "runs" / run_id / "report.json"
        path.unlink()
        try:
            path.symlink_to(self.root / ".secrets" / "token_map.key")
        except OSError:
            self.skipTest("This operating system/user cannot create symbolic links")
        self.assertEqual(self.client.get(f"/runs/{run_id}/download/report.json").status_code, 404)

    def test_demo_copies_show_fail_without_changing_original(self):
        self.login()
        run_id = self.new_run()
        path = self.root / "data" / "runs" / run_id / "students.csv"
        before = path.read_bytes()
        for change in ["broken_link", "invalid_grade", "changed_grade"]:
            response = self.client.post(f"/runs/{run_id}/demo", data={"change": change, "csrf_token": self.token()})
            self.assertEqual(response.status_code, 302)
            demo_id = response.location.rsplit("/", 1)[-1]
            self.assertFalse(self.validate(demo_id)["valid"])
            page = self.client.get(response.location).get_data(as_text=True)
            self.assertIn('class="status fail"', page)
            self.assertFalse((self.root / "data" / "runs" / demo_id / "test.db").exists())
        self.assertEqual(before, path.read_bytes())
        self.assertTrue(self.validate(run_id)["valid"])

    def test_tester_cannot_create_tampered_copy(self):
        self.login()
        run_id = self.new_run()
        self.client.post("/logout", data={"csrf_token": self.token()})
        self.login("tester")
        response = self.client.post(f"/runs/{run_id}/demo", data={"change": "broken_link", "csrf_token": self.token()})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(len(query(self.store, "SELECT * FROM runs")), 1)

    def test_logout_revokes_replayed_cookie(self):
        self.login()
        cookie = self.client.get_cookie("securetestdata").value
        self.client.post("/logout", data={"csrf_token": self.token()})
        self.client.set_cookie("securetestdata", cookie)
        self.assertEqual(self.client.get("/").status_code, 302)

    def test_expired_session_is_rejected(self):
        self.login()
        query(self.store, "UPDATE auth_sessions SET expires_at = ?", (int(time.time()) - 1,))
        self.assertEqual(self.client.get("/data").status_code, 302)

    def test_security_headers_and_cookie_flags(self):
        response = self.client.get("/login")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("script-src 'none'", response.headers["Content-Security-Policy"])
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=Lax", response.headers["Set-Cookie"])

    def test_untrusted_host_is_rejected(self):
        self.assertEqual(self.client.get("/login", base_url="http://attacker.example").status_code, 400)

    def test_setup_rejects_lost_map_key(self):
        key = self.root / ".secrets" / "token_map.key"
        key.unlink()
        private = self.root / "private"
        private.mkdir()
        (private / "old.enc").write_bytes(b"old encrypted map")
        with self.assertRaisesRegex(ValueError, "key is missing"):
            setup_demo(self.root)
        self.assertFalse(key.exists())


if __name__ == "__main__":
    unittest.main()
