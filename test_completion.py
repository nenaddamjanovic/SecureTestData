"""Provere FF1, opšteg pipeline-a, napada, statistike i novih web tokova."""

import contextlib
import copy
import io
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet,InvalidToken
from ffx import FF1
from app import BASE_DIR,create_app
BASE = BASE_DIR
from setup_demo import setup_demo
from vault import load_cipher
from flex_pipeline import load_config,validate_config,transform_tables,run_files
from flex_validate import validate_flex,recover_column_id
from lab_data import generate_lab,schema
from text_redaction import TextRedactor
from evaluation import evaluate_release,run_evaluation,ff1_checks,crypto_evaluation,MODES
from attacks import linkage_attack,frequency_attack,salted_dictionary_attack
from utility import statistical_utility,ml_evaluation
from dataset import write_csv,read_csv


class GenericTests(unittest.TestCase):
    def setUp(self):
        self.key=Fernet.generate_key()

    def config(self,domain='school',mode='balanced'):
        return load_config(BASE/'lab_policies'/f'{domain}_{mode}.json')

    def test_ff1_known_vectors_roundtrip_short_domain_and_tweak_separation(self):
        result=ff1_checks(self.key)
        self.assertTrue(result['nist_sample_vectors_pass'])
        self.assertTrue(result['short_domain_rejected'])
        cipher=FF1(bytes(32),radix=10)
        first=cipher.encrypt('01234567',tweak=b'a')
        self.assertNotEqual(first,cipher.encrypt('01234567',tweak=b'b'))
        self.assertEqual(cipher.decrypt(first,tweak=b'a'),'01234567')

    def test_all_domains_policies_preserve_counts_unique_keys_and_references(self):
        for domain in ['school','customers']:
            data=generate_lab(domain,40)
            for mode in MODES:
                with self.subTest(domain=domain,mode=mode):
                    out,maps,audit=transform_tables(data,self.config(domain,mode),self.key)
                    parent,identity,child,measure=schema(domain)
                    self.assertEqual(len(out[parent]),40)
                    self.assertEqual(len(out[child]),len(data[child]))
                    tokens={x[identity] for x in out[parent]}
                    self.assertEqual(len(tokens),40)
                    self.assertTrue(all(x[identity] in tokens for x in out[child]))
                    self.assertNotIn('columns',audit)
                    if mode=='fpe':self.assertTrue(all(x[identity].isdigit() and len(x[identity])==8 for x in out[parent]))

    def test_unknown_methods_missing_columns_and_bad_references_rejected(self):
        for mutation in ['unknown','missing','forward','primary']:
            c=self.config()
            if mutation=='unknown':c['tables']['students']['columns']['city']['rule']={'method':'eval'}
            if mutation=='missing':del c['tables']['students']['columns']['city']['classification']
            if mutation=='forward':c['tables']['students']['columns']['city']['rule']={'method':'reference','table':'grades','column':'grade_id'}
            if mutation=='primary':c['tables']['students']['columns']['student_id']['rule']={'method':'drop'}
            with self.assertRaises(ValueError):validate_config(c)

    def test_malformed_rule_types_fail_cleanly(self):
        for value in [None,True,[],{}]:
            c=self.config();c['tables']['students']['columns']['city']['classification']=value
            with self.assertRaises(ValueError):validate_config(c)
        c=self.config();c['tables']['students']['columns']['first_name']['rule']['kind']=[]
        with self.assertRaises(ValueError):validate_config(c)

    def test_ner_removes_known_person_email_phone_but_not_unknown_names(self):
        redactor=TextRedactor(['Ana Novak'])
        text=redactor.redact('Ana Novak: ana@example.test, +386 40 123 456. Unknown Person remains.')
        self.assertNotIn('Ana Novak',text);self.assertNotIn('ana@example.test',text);self.assertNotIn('+386',text)
        self.assertIn('[PERSON]',text);self.assertIn('[EMAIL]',text);self.assertIn('[PHONE]',text)
        self.assertIn('Unknown Person',text)

    def test_shuffling_retains_marginal_values_but_changes_person_profiles(self):
        source=generate_lab('school',100)
        out,maps,audit=transform_tables(source,self.config(mode='shuffle'),self.key)
        self.assertEqual(sorted(x['grade'] for x in source['grades']),sorted(x['grade'] for x in out['grades']))
        metrics=statistical_utility(source,out,maps['students.student_id'],'school')
        self.assertAlmostEqual(metrics['distribution_tv'],0)
        self.assertLess(metrics['per_person_average_preserved_rate'],1)

    def test_repeated_values_hmac_and_scope_separation(self):
        source=generate_lab('customers',40);c=self.config('customers','pseudonym')
        first,maps,_=transform_tables(source,c,self.key)
        second,other,_=transform_tables(source,c,self.key)
        self.assertEqual(maps['customers.customer_id'],other['customers.customer_id'])
        self.assertEqual(maps['customers.city'],other['customers.city'])
        c['tables']['customers']['columns']['customer_id']['rule']['scope']='other_org'
        changed,new,_=transform_tables(source,c,self.key)
        self.assertNotEqual(maps['customers.customer_id'],new['customers.customer_id'])
        self.assertEqual(len(maps['customers.city']),len({x['city'] for x in source['customers']}))

    def test_invalid_source_links_duplicates_and_short_fpe_rejected(self):
        for problem in ['link','duplicate','fpe','null']:
            data=generate_lab('school',40);c=self.config(mode='fpe' if problem=='fpe' else 'balanced')
            if problem=='link':data['grades'][0]['student_id']='missing'
            if problem=='duplicate':data['students'][1]['student_id']=data['students'][0]['student_id']
            if problem=='fpe':data['students'][0]['student_id']='1001'
            if problem=='null':data['students'][0]['city']=None
            with self.assertRaises(ValueError):transform_tables(data,c,self.key)

    def test_generic_csv_roundtrip_validator_and_recovery_all_map_ciphers(self):
        for algorithm in ['fernet','aes256gcm','chacha20']:
            with self.subTest(algorithm=algorithm),tempfile.TemporaryDirectory() as temporary:
                base=Path(temporary);source=base/'source';source.mkdir();key=base/'map.key';key.write_bytes(self.key)
                data=generate_lab('customers',40)
                for table,rows in data.items():write_csv(source/(table+'.csv'),rows)
                config=BASE/'lab_policies/customers_fpe.json'
                run_files(source,base/'out',base/'vault',config,key,algorithm)
                checked=validate_flex(base/'out',config,base/'vault/column_maps.enc',key,source)
                self.assertTrue(checked['valid'],checked)
                token=read_csv(base/'out/customers.csv')[0]['customer_id']
                original=recover_column_id(base/'vault/column_maps.enc',key,'customers','customer_id',token)
                self.assertIn(original,[x['customer_id'] for x in data['customers']])
                with self.assertRaises(FileExistsError):run_files(source,base/'out',base/'vault',config,key,algorithm)
                with self.assertRaises(ValueError):run_files(source,source,base/'vault2',config,key,algorithm)
                wrong=base/'wrong.key';wrong.write_bytes(Fernet.generate_key())
                with self.assertRaises(ValueError):recover_column_id(base/'vault/column_maps.enc',wrong,'customers','customer_id',token)

    def test_swapping_legitimate_foreign_keys_is_detected_with_trusted_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);source=base/'source';source.mkdir();key=base/'map.key';key.write_bytes(self.key)
            for table,rows in generate_lab('school',40).items():write_csv(source/(table+'.csv'),rows)
            config=BASE/'lab_policies/school_balanced.json'
            run_files(source,base/'out',base/'vault',config,key)
            grades=read_csv(base/'out/grades.csv')
            people=read_csv(base/'out/students.csv')
            grades[0]['student_id']=next(x['student_id'] for x in people if x['student_id']!=grades[0]['student_id'])
            write_csv(base/'out/grades.csv',grades)
            checked=validate_flex(base/'out',config,base/'vault/column_maps.enc',key,source)
            self.assertFalse(checked['valid'])

    def test_traversal_table_names_and_oversized_config_rejected(self):
        c=self.config();c['tables']['../bad']=c['tables'].pop('students')
        with self.assertRaises(ValueError):validate_config(c)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'huge.json';p.write_text(' '*65537)
            with self.assertRaises(ValueError):load_config(p)
    def test_ner_dictionary_is_redacted_from_public_report(self):
        from flex_pipeline import public_config
        c=self.config()
        original_names=c['tables']['students']['columns']['notes']['rule']['names']
        public=public_config(c)
        content=json.dumps(public)
        for name in original_names:self.assertNotIn(name,content)
        self.assertEqual(c['tables']['students']['columns']['notes']['rule']['names'],original_names)

    def test_arbitrary_third_schema_works_without_school_column_names(self):
        c={'version':1,'name':'organization', 'tables':{
            'employees':{'primary_key':'employee_number','columns':{
                'employee_number':{'classification':'direct','rule':{'method':'ff1','tweak':'org-employees'}},
                'department':{'classification':'quasi','rule':{'method':'hmac','scope':'org-dept'}}}},
            'tasks':{'primary_key':'task_number','columns':{
                'task_number':{'classification':'operational','rule':{'method':'keep'}},
                'owner':{'classification':'operational','rule':{'method':'reference','table':'employees','column':'employee_number'}}}}}}
        data={'employees':[{'employee_number':'12345678','department':'IT'},{'employee_number':'87654321','department':'HR'}],
              'tasks':[{'task_number':'T1','owner':'12345678'},{'task_number':'T2','owner':'87654321'}]}
        out,maps,audit=transform_tables(data,c,self.key)
        self.assertEqual({x['owner'] for x in out['tasks']},{x['employee_number'] for x in out['employees']})
        self.assertNotEqual(out['employees'][0]['department'],'IT')
        c['tables']['employees']['primary_key']=[]
        with self.assertRaises(ValueError):validate_config(c)


class AttackTests(unittest.TestCase):
    def setUp(self):
        self.source=generate_lab('school',100)
        self.key=Fernet.generate_key()

    def score(self,mode):
        c=load_config(BASE/'lab_policies'/f'school_{mode}.json')
        out,maps,audit=transform_tables(self.source,c,self.key)
        return evaluate_release(self.source,out,c,maps,'school',self.source['students']),out,maps,audit

    def test_generalization_reduces_quasi_linkage_on_controlled_population(self):
        balanced,*_=self.score('balanced');strict,*_=self.score('strict')
        self.assertGreater(balanced['attacks']['quasi_linkage']['success_rate'],strict['attacks']['quasi_linkage']['success_rate'])
        self.assertGreater(strict['attacks']['profile_linkage']['success_rate'],0)

    def test_shuffle_reduces_known_profile_attack_and_sensitive_inference(self):
        balanced,*_=self.score('balanced');shuffled,*_=self.score('shuffle')
        self.assertLess(shuffled['attacks']['profile_linkage']['success_rate'],balanced['attacks']['profile_linkage']['success_rate'])
        self.assertLess(shuffled['ml']['inference_accuracy'],balanced['ml']['inference_accuracy'])
        self.assertEqual(shuffled['utility']['distribution_tv'],0)

    def test_frequency_attack_decodes_stable_categories_under_stated_assumption(self):
        score,*_=self.score('pseudonym')
        self.assertTrue(score['attacks']['frequency']['applicable'])
        self.assertEqual(score['attacks']['frequency']['accuracy'],1)
        score,*_=self.score('strict')
        self.assertFalse(score['attacks']['frequency']['applicable'])

    def test_frequency_ties_abstain(self):
        auxiliary=[{'id':'1','city':'A'},{'id':'2','city':'B'}]
        released=[{'id':'x','city':'tokA'},{'id':'y','city':'tokB'}]
        result=frequency_attack(released,auxiliary,'id',{'x':'1','y':'2'},'hmac')
        self.assertIsNone(result['accuracy'])

    def test_dictionary_hash_attack_needs_no_secret_key(self):
        score,out,maps,audit=self.score('salted')
        result=salted_dictionary_attack(out['students'],'student_id',{v:k for k,v in maps['students.student_id'].items()},audit['public_hash_salt'],[x['student_id'] for x in self.source['students']])
        self.assertEqual(result['success_rate'],1)
        missing=salted_dictionary_attack(out['students'],'student_id',{v:k for k,v in maps['students.student_id'].items()},audit['public_hash_salt'],['not-a-real-id'])
        self.assertEqual(missing['success_rate'],0)

    def test_wrong_ground_truth_changes_score_not_attacker_guesses(self):
        people=self.source['students'];truth={x['student_id']:x['student_id'] for x in people}
        correct=linkage_attack(people,people,'student_id',truth,None)
        wrong=linkage_attack(people,people,'student_id',{k:'not-correct' for k in truth},None)
        self.assertEqual(correct['guesses'],wrong['guesses']);self.assertEqual(wrong['correct'],0)

    def test_ml_split_and_subgroups_are_reported_and_labels_not_features(self):
        score,*_=self.score('strict')
        self.assertEqual(score['ml']['train_records'],70);self.assertEqual(score['ml']['test_records'],30)
        self.assertEqual(sum(v['count'] for v in score['ml']['business_groups'].values()),30)
        from utility import feature_rows
        fields=next(iter(feature_rows(self.source['students'],self.source['grades'],'school').values()))
        self.assertNotIn('sensitive',fields);self.assertNotIn('student_id',fields)

    def test_cryptographic_comparison_checks_all_algorithms(self):
        result=crypto_evaluation(self.key)
        self.assertEqual(len(result),3)
        for row in result:
            self.assertTrue(row['roundtrip']);self.assertTrue(row['wrong_key_rejected']);self.assertTrue(row['tamper_rejected'])


class CompleteWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        shutil.copytree(BASE_DIR/'policies',self.root/'policies')
        self.passwords={'admin':'Admin-completion-password','tester':'Tester-completion-password'}
        with contextlib.redirect_stdout(io.StringIO()):setup_demo(self.root,passwords=self.passwords)
        self.app=create_app(self.root,{'TESTING':True});self.client=self.app.test_client()

    def csrf(self):
        with self.client.session_transaction() as state:return state['csrf']

    def login(self,username='admin'):
        self.client.get('/login')
        self.client.post('/login',data={'username':username,'password':self.passwords[username],'csrf_token':self.csrf()})

    def test_lab_all_domains_ff1_and_strict_validate_and_recover(self):
        self.login()
        for domain,policy in [('customers','fpe'),('school','strict')]:
            response=self.client.post('/laboratory',data={'domain':domain,'policy':policy,'map_algorithm':'aes256gcm','csrf_token':self.csrf()})
            self.assertEqual(response.status_code,302);lab_id=response.location.rsplit('/',1)[-1]
            self.assertEqual(self.client.get(response.location).status_code,200)
            parent,identity,_,_=schema(domain)
            token=read_csv(self.root/'data/lab_runs'/lab_id/(parent+'.csv'))[0][identity]
            recovered=self.client.post(response.location+'/recover',data={'token':token,'csrf_token':self.csrf()})
            self.assertIn('Original ID:',recovered.get_data(as_text=True))
            self.client.post(response.location+'/validate',data={'csrf_token':self.csrf()})
            record=json.loads((self.root/'instance/lab_runs'/(lab_id+'.json')).read_text())
            self.assertTrue(record['validation']['valid'],record)
            for filename in [parent+'.csv','report.json']:
                download=self.client.get(response.location+'/download/'+filename);self.assertEqual(download.status_code,200);download.close()
            self.assertEqual(self.client.get(response.location+'/download/column_maps.enc').status_code,404)

    def test_tester_cannot_start_jobs_lab_or_recover(self):
        self.login('tester')
        self.assertEqual(self.client.get('/evaluation').status_code,200)
        self.assertEqual(self.client.get('/laboratory').status_code,200)
        for path in ['/evaluation','/laboratory']:
            self.assertEqual(self.client.post(path,data={'csrf_token':self.csrf()}).status_code,403)
        self.assertEqual(self.client.get('/laboratory/'+'a'*32+'/recover').status_code,403)

    def test_unknown_job_paths_and_invalid_selections_rejected(self):
        self.login()
        self.assertEqual(self.client.get('/evaluation/not-id').status_code,404)
        self.assertEqual(self.client.get('/laboratory?domain=../private').status_code,400)
        self.assertEqual(self.client.post('/evaluation',data={'size':'999999','csrf_token':self.csrf()}).status_code,400)
        self.assertEqual(self.client.post('/evaluation',data={'size':'100'}).status_code,400)

    def test_locked_key_blocks_lab_and_evaluation_start(self):
        self.login()
        self.client.post('/key-security',data={'action':'protect','vault_password':'A strong completion vault passphrase','vault_confirm':'A strong completion vault passphrase','csrf_token':self.csrf()})
        for path in ['/evaluation','/laboratory']:
            response=self.client.post(path,data={'csrf_token':self.csrf()})
            self.assertEqual(response.location,'/key-security')

    def test_evaluation_launch_passes_key_via_pipe_not_arguments_and_prevents_duplicates(self):
        self.login()
        import unittest.mock as mock
        process=mock.Mock();process.poll.return_value=None
        with patch('web_lab.subprocess.Popen',return_value=process) as launch:
            response=self.client.post('/evaluation',data={'size':'100','speed':'quick','csrf_token':self.csrf()})
            self.assertEqual(response.status_code,302)
            raw=(self.root/'.secrets/token_map.key').read_bytes()
            self.assertNotIn(raw.decode(),str(launch.call_args.args))
            self.assertEqual(process.stdin.write.call_args.args[0],raw+b'\n')
            duplicate=self.client.post('/evaluation',data={'size':'100','speed':'quick','csrf_token':self.csrf()})
            self.assertEqual(duplicate.location,'/evaluation');self.assertEqual(launch.call_count,1)

    def test_completed_report_page_and_allowlisted_downloads(self):
        self.login()
        identity='1'*32
        out=self.root/'data/evaluations'/identity;private=self.root/'private/evaluations'/identity
        report=run_evaluation(out,private,load_cipher(self.root/'.secrets/token_map.key').master_key,40,[],1)
        record=self.root/'instance/evaluations';record.mkdir(parents=True)
        (record/(identity+'.json')).write_text(json.dumps({'id':identity,'created_at':'2026-12-18T00:00:00','state':'queued','progress':0,'message':'starting'}))
        response=self.client.get('/evaluation/'+identity)
        self.assertEqual(response.status_code,200);self.assertIn('Quasi linkage',response.get_data(as_text=True))
        for filename in ['report.json','summary.csv','masked_datasets.zip','school_privacy_utility.png']:
            response=self.client.get(f'/evaluation/{identity}/files/{filename}');self.assertEqual(response.status_code,200);response.close()
        self.assertEqual(self.client.get(f'/evaluation/{identity}/files/column_maps.enc').status_code,404)
        self.assertEqual(len(report['results']),16)
        import zipfile
        with zipfile.ZipFile(out/'masked_datasets.zip') as archive:
            self.assertFalse(any(x.endswith('.enc') or '.key' in x for x in archive.namelist()))
            self.assertFalse(any('/original/' in x for x in archive.namelist()))


if __name__=='__main__':unittest.main()
