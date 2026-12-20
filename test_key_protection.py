"""Zaštita ključa, kompatibilnost mapa i backend dozvole za trezor."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet
from app import BASE_DIR, create_app
from setup_demo import setup_demo
from vault import load_cipher, encrypt_mapping, read_mapping
from key_protection import (protect_key, protected_path, decrypt_key, KeyGate,
                            ACTIVE_KEY, ALLOW_PROMPT, read_envelope, CLI_CACHE)
from web_store import query
from migrate_from import migrate_from
from generate_key import generate_key

PASSWORD = "Test vault passphrase 2026!"


class KeyFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key_path = Path(self.tmp.name) / "token_map.key"
        self.key = Fernet.generate_key()
        self.key_path.write_bytes(self.key)
        CLI_CACHE.clear()

    def test_protect_preserves_same_key_and_removes_plaintext(self):
        result = protect_key(self.key_path, PASSWORD)
        self.assertFalse(self.key_path.exists())
        self.assertTrue(result.exists())
        self.assertNotIn(self.key, result.read_bytes())
        self.assertNotIn(PASSWORD.encode(), result.read_bytes())
        self.assertEqual(decrypt_key(result, PASSWORD), self.key)

    def test_wrong_password_and_each_modified_field_are_rejected(self):
        envelope = protect_key(self.key_path, PASSWORD)
        with self.assertRaises(ValueError):
            decrypt_key(envelope, "wrong")
        original = json.loads(envelope.read_text())
        for field in ["salt", "nonce", "ciphertext"]:
            with self.subTest(field=field):
                document = dict(original)
                from key_protection import decode, encode
                value = bytearray(decode(document[field]))
                value[0] ^= 1
                document[field] = encode(value)
                envelope.write_text(json.dumps(document))
                with self.assertRaises(ValueError):
                    decrypt_key(envelope, PASSWORD)
        envelope.write_text(json.dumps(original))
        self.assertEqual(decrypt_key(envelope, PASSWORD), self.key)

    def test_bad_format_huge_parameters_and_duplicate_fields_rejected(self):
        envelope = protect_key(self.key_path, PASSWORD)
        original = json.loads(envelope.read_text())
        for change in [{"version": True}, {"kdf": "scrypt-n999999999"}, {"salt": "not base64"}, {"nonce": "AA=="}, {"extra": 1}]:
            document = dict(original)
            document.update(change)
            envelope.write_text(json.dumps(document))
            with self.assertRaises(ValueError):
                read_envelope(envelope)
        envelope.write_text('{"version":1,"version":1}')
        with self.assertRaises(ValueError):
            read_envelope(envelope)

    def test_weak_password_and_overwrite_refused_without_losing_key(self):
        for password in ["short", " " * 20, "x" * 257]:
            with self.assertRaises(ValueError):
                protect_key(self.key_path,password)
            self.assertEqual(self.key_path.read_bytes(), self.key)
        protect_key(self.key_path,PASSWORD)
        encrypted = protected_path(self.key_path).read_bytes()
        with self.assertRaises(ValueError):
            protect_key(self.key_path,PASSWORD)
        self.assertEqual(encrypted,protected_path(self.key_path).read_bytes())
        with self.assertRaises(FileExistsError):
            generate_key(self.key_path)
        self.assertFalse(self.key_path.exists())

    def test_verification_failure_keeps_plaintext_and_cleans_incomplete_envelope(self):
        with patch("key_protection.decrypt_key",side_effect=ValueError("simulated")):
            with self.assertRaises(ValueError):
                protect_key(self.key_path,PASSWORD)
        self.assertEqual(self.key_path.read_bytes(),self.key)
        self.assertFalse(protected_path(self.key_path).exists())

    def test_plaintext_removal_failure_keeps_verified_envelope_and_can_finish(self):
        from key_protection import finish_plaintext_removal
        with patch.object(Path, "unlink", side_effect=PermissionError("simulated lock")):
            with self.assertRaises(PermissionError):
                protect_key(self.key_path, PASSWORD)
        self.assertEqual(self.key_path.read_bytes(), self.key)
        self.assertEqual(decrypt_key(protected_path(self.key_path), PASSWORD), self.key)
        finish_plaintext_removal(self.key_path, PASSWORD)
        self.assertFalse(self.key_path.exists())

    def test_gate_expiration_and_locked_web_never_prompts(self):
        protect_key(self.key_path,PASSWORD)
        gate=KeyGate(self.key_path)
        with patch("key_protection.time.monotonic",return_value=100):
            gate.unlock(PASSWORD)
            self.assertTrue(gate.available())
        with patch("key_protection.time.monotonic",return_value=401):
            self.assertFalse(gate.available())
            self.assertIsNone(gate.key)
        token=ALLOW_PROMPT.set(False)
        try:
            with patch("key_protection.getpass.getpass") as prompt:
                with self.assertRaises(ValueError):
                    load_cipher(self.key_path)
                prompt.assert_not_called()
        finally:
            ALLOW_PROMPT.reset(token)

    def test_all_old_map_ciphers_work_after_key_protection(self):
        files=[]
        for algorithm in ["fernet","aes256gcm","chacha20"]:
            file=Path(self.tmp.name)/(algorithm+".enc")
            file.write_bytes(encrypt_mapping({"1001":"stu_demo"},load_cipher(self.key_path,algorithm)))
            files.append(file)
        protect_key(self.key_path,PASSWORD)
        gate=KeyGate(self.key_path)
        gate.unlock(PASSWORD)
        token=ACTIVE_KEY.set(gate.active_key())
        prompt=ALLOW_PROMPT.set(False)
        try:
            for file in files:
                self.assertEqual(read_mapping(file,load_cipher(self.key_path)),{"1001":"stu_demo"})
        finally:
            ACTIVE_KEY.reset(token)
            ALLOW_PROMPT.reset(prompt)

    def test_cli_prompts_once_per_process_and_can_use_explicit_enc_path(self):
        envelope=protect_key(self.key_path,PASSWORD)
        with patch("key_protection.sys.stdin.isatty",return_value=True), patch("key_protection.getpass.getpass",return_value=PASSWORD) as prompt:
            self.assertEqual(load_cipher(self.key_path).master_key,self.key)
            self.assertEqual(load_cipher(self.key_path).master_key,self.key)
            self.assertEqual(prompt.call_count,1)
            self.assertEqual(load_cipher(envelope).master_key,self.key)


class KeyWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/"old"
        shutil.copytree(BASE_DIR/"policies",self.root/"policies")
        self.passwords={"admin":"Admin-test-password-2026","tester":"Tester-test-password-2026"}
        with contextlib.redirect_stdout(io.StringIO()):
            setup_demo(self.root,passwords=self.passwords)
        self.app=create_app(self.root,{"TESTING":True})
        self.client=self.app.test_client()
        self.store=self.root/"instance/web.db"
        self.key=self.root/".secrets/token_map.key"

    def csrf(self,client=None):
        client=client or self.client
        with client.session_transaction() as state:
            return state["csrf"]

    def login(self,username="admin",client=None):
        client=client or self.client
        client.get("/login")
        client.post("/login",data={"username":username,"password":self.passwords[username],"csrf_token":self.csrf(client)})

    def action(self,action,password=PASSWORD,confirm=None):
        return self.client.post("/key-security",data={"action":action,"vault_password":password,"vault_confirm":password if confirm is None else confirm,"csrf_token":self.csrf()})

    def new_run(self):
        with contextlib.redirect_stdout(io.StringIO()):
            response=self.client.post("/transform",data={"policy":"stable","map_algorithm":"aes256gcm","csrf_token":self.csrf()})
        self.assertEqual(response.status_code,302)
        return response.location.rsplit("/",1)[-1]

    def test_enable_unlock_recover_old_map_and_lock_without_cookie_secrets(self):
        self.login()
        run_id=self.new_run()
        mapping=read_mapping(self.root/"private/web"/run_id/"token_map.enc",load_cipher(self.key))
        raw=self.key.read_bytes()
        self.assertEqual(self.action("protect").status_code,302)
        self.assertFalse(self.key.exists())
        self.assertFalse(self.app.extensions["key_gate"].available())
        response=self.client.post(f"/runs/{run_id}/recover",data={"token":mapping["1001"],"csrf_token":self.csrf()})
        self.assertEqual(response.location,"/key-security")
        self.assertEqual(self.action("unlock").status_code,302)
        response=self.client.post(f"/runs/{run_id}/recover",data={"token":mapping["1001"],"csrf_token":self.csrf()})
        self.assertIn("<strong>1001</strong>",response.get_data(as_text=True))
        state=dict(self.client.get("/key-security").headers)
        self.assertNotIn(raw.decode(),str(state))
        with self.client.session_transaction() as cookie:
            self.assertNotIn(raw.decode(),str(dict(cookie)))
            self.assertNotIn(PASSWORD,str(dict(cookie)))
        self.assertEqual(self.action("lock").status_code,302)
        self.assertFalse(self.app.extensions["key_gate"].available())

    def test_wrong_confirmation_and_password_do_not_destroy_key(self):
        self.login()
        raw=self.key.read_bytes()
        self.assertEqual(self.action("protect",confirm="different").status_code,400)
        self.assertEqual(self.key.read_bytes(),raw)
        self.action("protect")
        self.assertEqual(self.action("unlock","wrong").status_code,400)
        self.assertFalse(self.app.extensions["key_gate"].available())
        self.assertEqual(decrypt_key(protected_path(self.key),PASSWORD),raw)

    def test_tester_and_anonymous_cannot_manage_key_and_csrf_required(self):
        self.assertEqual(self.client.get("/key-security").status_code,302)
        self.login("tester")
        self.assertEqual(self.client.get("/key-security").status_code,403)
        self.assertEqual(self.client.post("/key-security",data={"action":"protect","vault_password":PASSWORD,"vault_confirm":PASSWORD,"csrf_token":self.csrf()}).status_code,403)
        self.assertTrue(self.key.exists())
        self.client.post("/logout",data={"csrf_token":self.csrf()})
        self.login()
        self.assertEqual(self.client.post("/key-security",data={"action":"protect"}).status_code,400)

    def test_locked_gate_blocks_new_runs_and_validation_but_not_masked_views(self):
        self.login()
        run_id=self.new_run()
        self.action("protect")
        self.assertEqual(self.client.get(f"/data?dataset={run_id}").status_code,200)
        response=self.client.get(f"/runs/{run_id}/download/students.csv")
        self.assertEqual(response.status_code,200)
        response.close()
        response=self.client.post("/transform",data={"policy":"basic","csrf_token":self.csrf()})
        self.assertEqual(response.location,"/key-security")
        self.client.post(f"/runs/{run_id}/validate",data={"format":"csv","csrf_token":self.csrf()})
        self.assertEqual(query(self.store,"SELECT * FROM validations"),[])
        self.assertEqual(len(query(self.store,"SELECT * FROM runs")),1)
        self.action("unlock")
        response=self.client.post(f"/runs/{run_id}/validate",data={"format":"sqlite","csrf_token":self.csrf()})
        result=json.loads(query(self.store,"SELECT result_json FROM validations",one=True)["result_json"])
        self.assertTrue(result["valid"])
        new_run=self.new_run()
        self.assertEqual(len(new_run),32)
        report=json.loads((self.root/"data/runs"/new_run/"report.json").read_text())
        self.assertTrue(report["key_protection"]["encrypted_at_rest"])
        self.assertFalse(report["key_protection"]["plaintext_copy_present"])

    def test_unlock_is_global_backend_only_and_admin_logout_relocks(self):
        self.login()
        run_id=self.new_run()
        self.action("protect")
        self.action("unlock")
        tester=self.app.test_client()
        self.login("tester",tester)
        self.assertEqual(tester.get("/key-security").status_code,403)
        tester.post(f"/runs/{run_id}/validate",data={"format":"csv","csrf_token":self.csrf(tester)})
        result=json.loads(query(self.store,"SELECT result_json FROM validations",one=True)["result_json"])
        self.assertTrue(result["valid"])
        self.client.post("/logout",data={"csrf_token":self.csrf()})
        self.assertFalse(self.app.extensions["key_gate"].available())

    def test_restart_relocks_setup_does_not_replace_encrypted_key(self):
        self.login()
        self.action("protect")
        self.action("unlock")
        before=protected_path(self.key).read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            setup_demo(self.root)
        self.assertEqual(before,protected_path(self.key).read_bytes())
        self.assertFalse(self.key.exists())
        restarted=create_app(self.root,{"TESTING":True})
        self.assertFalse(restarted.extensions["key_gate"].available())

    def test_unlock_bruteforce_is_throttled_and_events_contain_no_secrets(self):
        self.login()
        self.action("protect")
        for index in range(5):
            self.assertEqual(self.action("unlock","wrong").status_code,400)
        self.assertEqual(self.action("unlock").status_code,429)
        events=query(self.store,"SELECT * FROM key_events")
        self.assertNotIn(PASSWORD,str(events))
        self.assertEqual(events[0]["action"],"protect")
        self.assertNotIn("vault_password",str(events))

    def test_remaining_plaintext_warning_and_authorized_cleanup(self):
        self.login()
        original=self.key.read_bytes()
        self.action("protect")
        # Simuliramo zaostalu istu kopiju posle ranije neuspelog unlink-a.
        self.key.write_bytes(original)
        page=self.client.get("/key-security").get_data(as_text=True)
        self.assertIn("At-rest protection is incomplete",page)
        self.assertEqual(self.action("finish_removal").status_code,302)
        self.assertFalse(self.key.exists())
        self.assertTrue(protected_path(self.key).exists())

    def test_expired_web_unlock_blocks_next_operation_and_clears_request_context(self):
        self.login()
        self.action("protect")
        self.action("unlock")
        gate=self.app.extensions["key_gate"]
        with patch("key_protection.time.monotonic",return_value=gate.expires+1):
            response=self.client.post("/transform",data={"policy":"basic","csrf_token":self.csrf()})
            self.assertEqual(response.location,"/key-security")
        self.assertIsNone(gate.key)
        self.assertIsNone(ACTIVE_KEY.get())
        self.assertTrue(ALLOW_PROMPT.get())

    def test_migration_of_encrypted_key_needs_no_passphrase_and_preserves_envelope(self):
        self.login()
        self.action("protect")
        destination=Path(self.tmp.name)/"new"
        shutil.copytree(BASE_DIR/"policies",destination/"policies")
        with contextlib.redirect_stdout(io.StringIO()):
            migrate_from(self.root,destination)
            setup_demo(destination)
        self.assertFalse((destination/".secrets/token_map.key").exists())
        self.assertEqual(protected_path(self.key).read_bytes(),(destination/".secrets/token_map.key.enc").read_bytes())
        self.assertEqual(len(decrypt_key(destination/".secrets/token_map.key.enc",PASSWORD)),44)


if __name__ == "__main__":
    unittest.main()
