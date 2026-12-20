"""Regresija novih zahteva: formati, šifrovani backup i bezbedan rollback."""

import base64
import contextlib
import io
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from cryptography.fernet import Fernet
from app import BASE_DIR, create_app
from setup_demo import setup_demo
from backups import HEADER
from database import read_database, write_database
from dataset import read_csv, write_csv, STUDENT_FIELDS
from validate_output import validate_output
from web_store import query
from format_contracts import sqlite_schema_matches


class FinalRequirementsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        shutil.copytree(BASE_DIR / 'policies', self.root / 'policies')
        self.passwords = {'admin': 'Admin-password-for-tests', 'tester': 'Tester-password-for-tests'}
        with contextlib.redirect_stdout(io.StringIO()):
            setup_demo(self.root, passwords=self.passwords)
        self.app = create_app(self.root, {'TESTING': True})
        self.client = self.app.test_client()
        self.service = self.app.extensions['backups']
        self.store = self.root / 'instance/web.db'
        self.key = self.root / '.secrets/token_map.key'
        self.source = self.root / 'data/source.db'
        self.login()

    def csrf(self):
        with self.client.session_transaction() as state:
            return state['csrf']

    def login(self, name='admin'):
        self.client.get('/login')
        self.client.post('/login', data={'username': name, 'password': self.passwords[name], 'csrf_token': self.csrf()})

    def new_run(self, policy='compatible', algorithm='fernet'):
        with contextlib.redirect_stdout(io.StringIO()):
            response = self.client.post('/transform', data={'policy': policy, 'map_algorithm': algorithm, 'csrf_token': self.csrf()})
        self.assertRegex(response.location, r'/runs/[0-9a-f]{32}$')
        return response.location.rsplit('/', 1)[-1]

    def lab(self, policy='balanced', domain='customers'):
        response = self.client.post('/laboratory', data={'domain': domain, 'policy': policy, 'csrf_token': self.csrf()})
        self.assertRegex(response.location, r'/laboratory/[0-9a-f]{32}$')
        return response.location.rsplit('/', 1)[-1]

    def validate(self, run_id, sqlite=False):
        output, private = self.service.runs_paths('school', run_id)
        record = self.service.record('school', run_id)
        return validate_output(input_dir=None if sqlite else output,
            database_path=output / 'test.db' if sqlite else None,
            source_database=self.source, map_path=private / 'token_map.enc',
            policy_path=self.root / 'policies' / (record['policy'] + '.json'), key_file=self.key)

    def restore(self, backup_id):
        return self.client.post('/backups/' + backup_id + '/restore', data={'confirm': 'restore', 'csrf_token': self.csrf()})

    def test_compatible_all_ciphers_keep_schema_dates_width_links_and_source(self):
        original = self.source.read_bytes()
        originals, _ = read_database(self.source)
        for algorithm in ['fernet', 'aes256gcm', 'chacha20']:
            run_id = self.new_run(algorithm=algorithm)
            output, _ = self.service.runs_paths('school', run_id)
            students, grades = read_database(output / 'test.db', 'masked')
            self.assertEqual(list(students[0]), STUDENT_FIELDS)
            self.assertEqual((len(students), len(grades)), (20, 100))
            self.assertTrue(all(len(row['student_id']) == 4 and row['student_id'].isdigit() for row in students))
            self.assertTrue(all(row['date_of_birth'] != source['date_of_birth'] and row['date_of_birth'][:4] == source['date_of_birth'][:4] for row, source in zip(students, originals)))
            self.assertTrue(self.validate(run_id)['valid'])
            self.assertTrue(self.validate(run_id, True)['valid'])
            self.assertTrue(sqlite_schema_matches(self.source, output / 'test.db'))
        self.assertEqual(self.source.read_bytes(), original)

    def test_numeric_leading_zeros_remain_text_in_sqlite_and_csv(self):
        students, grades = read_database(self.source)
        mapping = {row['student_id']: str(index).zfill(8) for index, row in enumerate(students, 1)}
        for row in students:
            row['student_id'] = mapping[row['student_id']]
        for row in grades:
            row['student_id'] = mapping[row['student_id']]
        target = self.root / 'source-new.db'
        write_database(target, students, grades, 'source')
        target.replace(self.source)
        run_id = self.new_run()
        output, _ = self.service.runs_paths('school', run_id)
        sql_rows, _ = read_database(output / 'test.db')
        csv_rows = read_csv(output / 'students.csv')
        self.assertEqual([x['student_id'] for x in sql_rows], [x['student_id'] for x in csv_rows])
        self.assertTrue(all(len(x['student_id']) == 8 for x in sql_rows))

    def test_compatible_rejects_non_numeric_source_without_activation(self):
        # Windows fix: test zatvara vezu pre čišćenja privremenih fajlova.
        with contextlib.closing(sqlite3.connect(self.source)) as connection, connection:
            connection.execute("UPDATE students SET student_id='invalid' WHERE student_id='1001'")
            connection.execute("UPDATE grades SET student_id='invalid' WHERE student_id='1001'")
        with contextlib.redirect_stdout(io.StringIO()):
            response = self.client.post('/transform', data={'policy': 'compatible', 'csrf_token': self.csrf()})
        self.assertIn('/transform', response.location)
        self.assertIsNone(self.service.active('school'))
        self.assertEqual(query(self.store, 'SELECT * FROM runs'), [])

    def test_fresh_contract_rejects_original_or_malformed_date(self):
        run_id = self.new_run()
        output, _ = self.service.runs_paths('school', run_id)
        rows = read_csv(output / 'students.csv')
        original, _ = read_database(self.source)
        for value in [original[0]['date_of_birth'], '2013', '2013-02-31']:
            rows[0]['date_of_birth'] = value
            write_csv(output / 'students.csv', rows)
            self.assertFalse(self.validate(run_id)['valid'])

    def test_backup_captures_consistent_source_and_previous_map_but_no_keys(self):
        first = self.new_run('basic')
        self.new_run()
        backup = self.service.list()[0]
        payload, files = self.service.read(backup['id'])
        self.assertEqual(payload['active']['id'], first)
        self.assertIn('source/source.db', files)
        self.assertIn('private/token_map.enc', files)
        self.assertEqual(files['output/students.csv'], (self.root / 'data/runs' / first / 'students.csv').read_bytes())
        self.assertFalse(any('key' in name or 'web.db' in name for name in files))
        raw = (self.root / 'private/backups' / (backup['id'] + '.enc')).read_bytes()
        self.assertNotIn(b'pupil001@example.test', raw)
        self.assertNotIn(self.key.read_bytes(), raw)

    def test_rollback_restores_actual_files_as_new_run_and_keeps_history(self):
        first = self.new_run('basic')
        expected = (self.root / 'data/runs' / first / 'students.csv').read_bytes()
        second = self.new_run('strict')
        backup = self.service.list()[0]['id']
        (self.root / 'data/runs' / first / 'students.csv').write_text('broken after backup')
        response = self.restore(backup)
        restored = self.service.active('school')
        self.assertNotIn(restored, [first, second])
        self.assertIn(restored, response.location)
        self.assertEqual((self.root / 'data/runs' / restored / 'students.csv').read_bytes(), expected)
        self.assertTrue(self.validate(restored)['valid'])
        self.assertTrue(self.validate(restored, True)['valid'])
        self.assertEqual(len(query(self.store, 'SELECT * FROM runs')), 3)
        self.assertEqual(len(self.service.list()), 3)
        self.assertEqual(query(self.store, 'SELECT * FROM rollback_events')[0]['backup_id'], backup)

    def test_rollback_restores_source_and_keeps_users_and_current_safety_snapshot(self):
        self.new_run('basic')
        self.new_run()
        target = self.service.list()[0]['id']
        source_before, grades_before = read_database(self.source)
        users = query(self.store, 'SELECT * FROM users')
        # Windows fix: zadržavamo transakciju, ali ne i otvoren fajl baze.
        with contextlib.closing(sqlite3.connect(self.source)) as connection, connection:
            connection.execute("UPDATE grades SET grade=5 WHERE grade_id='1'")
        (self.root / 'data/original/students.csv').write_text('changed mirror')
        self.restore(target)
        self.assertEqual(read_database(self.source), (source_before, grades_before))
        self.assertIn('student_id', (self.root / 'data/original/students.csv').read_text(encoding='utf-8-sig'))
        self.assertEqual(query(self.store, 'SELECT * FROM users'), users)
        event = query(self.store, 'SELECT * FROM rollback_events')[0]
        _, safety_files = self.service.read(event['safety_id'])
        self.assertEqual(safety_files['source/students.csv'], b'changed mirror')

    def test_rollback_first_snapshot_clears_active_but_preserves_created_run(self):
        run_id = self.new_run()
        first_snapshot = self.service.list()[0]['id']
        self.restore(first_snapshot)
        self.assertIsNone(self.service.active('school'))
        self.assertEqual(len(query(self.store, 'SELECT * FROM runs')), 1)
        self.assertEqual(self.client.get('/runs/' + run_id).status_code, 200)

    def test_modified_backup_rejected_before_source_or_active_changes(self):
        run_id = self.new_run()
        backup = self.service.list()[0]['id']
        path = self.root / 'private/backups' / (backup + '.enc')
        raw = bytearray(path.read_bytes()); raw[-15] ^= 1; path.write_bytes(raw)
        original = self.source.read_bytes()
        with self.assertRaises(ValueError):
            self.service.restore(backup)
        self.assertEqual(self.service.active('school'), run_id)
        self.assertEqual(self.source.read_bytes(), original)
        self.assertEqual(len(self.service.list()), 1)

    def test_wrong_master_key_rejects_backup(self):
        self.new_run()
        backup = self.service.list()[0]['id']
        original_key = self.key.read_bytes()
        self.key.write_bytes(Fernet.generate_key())
        try:
            with self.assertRaises(ValueError):
                self.service.read(backup)
        finally:
            self.key.write_bytes(original_key)

    def test_backup_failure_blocks_new_transform_and_preserves_active(self):
        previous = self.new_run()
        with patch.object(self.service, 'create', side_effect=OSError('disk full')):
            self.client.post('/transform', data={'policy': 'basic', 'csrf_token': self.csrf()})
        self.assertEqual(self.service.active('school'), previous)
        self.assertEqual(len(query(self.store, 'SELECT * FROM runs')), 1)

    def test_transform_failure_keeps_backup_and_previous_active(self):
        previous = self.new_run()
        with patch('app.transform', side_effect=ValueError('bad input')):
            self.client.post('/transform', data={'policy': 'basic', 'csrf_token': self.csrf()})
        self.assertEqual(self.service.active('school'), previous)
        self.assertEqual(len(self.service.list()), 2)

    def test_backup_exclusive_create_never_overwrites_file(self):
        fixed = SimpleNamespace(hex='a' * 32)
        with patch('backups.uuid.uuid4', return_value=fixed):
            backup = self.service.create('school')
            path = self.root / 'private/backups' / (backup + '.enc')
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                self.service.create('school')
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(len(self.service.list()), 1)

    def test_sqlite_backup_includes_committed_wal_changes(self):
        # Windows fix: WAL veza ostaje otvorena tokom snimanja, zatim se zatvara.
        with contextlib.closing(sqlite3.connect(self.source)) as connection, connection:
            connection.execute('PRAGMA journal_mode=WAL')
            connection.execute("UPDATE grades SET grade=4 WHERE grade_id='1'")
            connection.commit()
            backup = self.service.create('school')
            _, files = self.service.read(backup)
            target = self.root / 'wal-snapshot.db'; target.write_bytes(files['source/source.db'])
            _, grades = read_database(target)
            self.assertEqual(grades[0]['grade'], '4')

    def test_tester_cannot_access_backup_format_or_restore_routes(self):
        self.client.post('/logout', data={'csrf_token': self.csrf()})
        self.login('tester')
        for route in ['/backups', '/formats']:
            self.assertEqual(self.client.get(route).status_code, 403)
        for route in ['/backups', '/backups/' + 'a' * 32 + '/restore']:
            self.assertEqual(self.client.post(route, data={'scope': 'school', 'confirm': 'restore', 'csrf_token': self.csrf()}).status_code, 403)

    def test_csrf_confirmation_and_no_download_endpoint(self):
        self.new_run()
        backup = self.service.list()[0]['id']
        self.assertEqual(self.client.post('/backups', data={'scope': 'school'}).status_code, 400)
        self.assertEqual(self.client.post('/backups/' + backup + '/restore', data={'csrf_token': self.csrf()}).status_code, 400)
        self.assertEqual(self.client.get('/backups/' + backup + '.enc').status_code, 404)
        self.assertEqual(self.client.get('/private/backups/' + backup + '.enc').status_code, 404)
        self.assertEqual(self.client.get('/formats').status_code, 200)
        self.assertEqual(self.client.get('/backups').status_code, 200)

    def test_locked_protected_vault_prevents_backup_transform_and_rollback(self):
        self.new_run()
        backup = self.service.list()[0]['id']
        response = self.client.post('/key-security', data={'action': 'protect', 'vault_password': 'A long private vault passphrase', 'vault_confirm': 'A long private vault passphrase', 'csrf_token': self.csrf()})
        self.assertEqual(response.status_code, 302)
        for route, data in [('/backups', {'scope': 'school'}), ('/transform', {'policy': 'basic'}), ('/backups/' + backup + '/restore', {'confirm': 'restore'})]:
            data['csrf_token'] = self.csrf()
            self.assertIn('/key-security', self.client.post(route, data=data).location)
        self.assertEqual(len(self.service.list()), 1)
        self.client.post('/key-security', data={'action': 'unlock', 'vault_password': 'A long private vault passphrase', 'csrf_token': self.csrf()})
        self.assertIn('/backups', self.restore(backup).location)
        self.assertIsNone(self.service.active('school'))

    def test_matching_trusted_policy_required_for_restore(self):
        self.new_run('basic'); self.new_run()
        backup = self.service.list()[0]['id']
        policy = self.root / 'policies/basic.json'
        policy.write_text(policy.read_text() + ' ')
        with self.assertRaisesRegex(ValueError, 'Policy changed'):
            self.service.restore(backup)

    def test_incomplete_safety_copy_does_not_prevent_valid_older_restore(self):
        first = self.new_run('basic'); second = self.new_run()
        target = self.service.list()[0]['id']
        (self.root / 'data/runs' / second / 'grades.csv').unlink()
        self.restore(target)
        restored = self.service.active('school')
        self.assertNotEqual(restored, second)
        self.assertTrue(self.validate(restored)['valid'])
        incomplete = next(row for row in self.service.list() if not row['complete'])
        with self.assertRaises(ValueError):
            self.service.restore(incomplete['id'])

    def test_failed_source_restore_reverts_safety_and_removes_unpublished_copy(self):
        self.new_run('basic'); current = self.new_run()
        backup = self.service.list()[0]['id']
        real = self.service._restore_source
        calls = []
        def fail_once(files):
            calls.append(1)
            if len(calls) == 1:
                raise OSError('simulated restore failure')
            return real(files)
        count = len(list((self.root / 'data/runs').iterdir()))
        with patch.object(self.service, '_restore_source', side_effect=fail_once):
            with self.assertRaises(OSError):
                self.service.restore(backup)
        self.assertEqual(self.service.active('school'), current)
        self.assertEqual(len(list((self.root / 'data/runs').iterdir())), count)
        self.assertTrue(self.validate(current)['valid'])

    def test_lab_backup_and_restore_preserve_school_state_and_maps(self):
        school = self.new_run()
        first = self.lab('balanced'); self.lab('strict')
        target = next(row for row in self.service.list() if row['scope'] == 'lab_customers')
        self.assertEqual(target['previous_id'], first)
        response = self.restore(target['id'])
        restored = self.service.active('lab_customers')
        self.assertNotEqual(restored, first)
        self.assertIn(restored, response.location)
        self.assertEqual(self.service.active('school'), school)
        page = self.client.get(response.location)
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'Restored from an encrypted backup', page.data)
        checked = self.client.post('/laboratory/' + restored + '/validate', data={'csrf_token': self.csrf()})
        record = json.loads((self.root / 'instance/lab_runs' / (restored + '.json')).read_text())
        self.assertTrue(record['validation']['valid'])

    def test_corrupt_current_test_database_is_safety_copied_before_restore(self):
        self.new_run('basic'); current = self.new_run()
        target = self.service.list()[0]['id']
        (self.root / 'data/runs' / current / 'test.db').write_bytes(b'corrupted SQLite demo')
        self.restore(target)
        restored = self.service.active('school')
        self.assertNotEqual(restored, current)
        self.assertTrue(self.validate(restored, True)['valid'])
        incomplete = next(row for row in self.service.list() if not row['complete'])
        _, files = self.service.read(incomplete['id'])
        self.assertEqual(files['output/test.db'], b'corrupted SQLite demo')

    def test_backup_payload_rejects_unknown_file_paths(self):
        self.new_run(); backup = self.service.list()[0]['id']
        payload, files = self.service.read(backup)
        payload['files']['../../outside'] = base64.b64encode(b'wrong').decode()
        path = self.root / 'private/backups' / (backup + '.enc')
        path.write_bytes(HEADER + self.service.cipher().encrypt(json.dumps(payload).encode()))
        with self.assertRaises(ValueError):
            self.service.restore(backup)


if __name__ == '__main__':
    unittest.main()
