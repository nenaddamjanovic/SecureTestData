"""Reprodukovani napadi, korisnost i benchmark nad isključivo sintetičkim podacima."""

import argparse
import copy
import hashlib
import importlib.metadata
import json
import os
import platform
import statistics
import subprocess
import sys
import time
import zipfile
from datetime import datetime,timezone
from pathlib import Path
from cryptography.fernet import Fernet,InvalidToken
from crypto_methods import MapCipher,ALGORITHMS
from dataset import write_csv
from lab_data import generate_lab,schema
from flex_pipeline import load_config,transform_tables,ff1_cipher,public_config
from attacks import linkage_attack,profile_linkage,frequency_attack,salted_dictionary_attack
from utility import statistical_utility,ml_evaluation

BASE=Path(__file__).resolve().parent
MODES=['balanced','strict','pseudonym','shuffle','synthetic','fpe','salted']


def write_json(path,document):
    path=Path(path)
    temporary=path.with_suffix(path.suffix+'.tmp')
    temporary.write_text(json.dumps(document,indent=2,ensure_ascii=False),encoding='utf-8')
    os.replace(temporary,path)


def crypto_evaluation(key):
    payload=json.dumps({'10000000':'example-token','10000001':'another-token'}).encode()
    results=[]
    for algorithm in ALGORITHMS:
        cipher=MapCipher(key,algorithm)
        times=[]
        encrypted=cipher.encrypt(payload)
        wrong_rejected=False;tamper_rejected=False
        try:MapCipher(Fernet.generate_key()).decrypt(encrypted)
        except InvalidToken:wrong_rejected=True
        changed=bytearray(encrypted);changed[-1]^=1
        try:cipher.decrypt(bytes(changed))
        except InvalidToken:tamper_rejected=True
        for iteration in range(100):
            start=time.perf_counter_ns()
            assert cipher.decrypt(cipher.encrypt(payload))==payload
            times.append((time.perf_counter_ns()-start)/1000)
        results.append({'algorithm':algorithm,'payload_bytes':len(payload),'ciphertext_bytes':len(encrypted),
            'roundtrip':cipher.decrypt(encrypted)==payload,'wrong_key_rejected':wrong_rejected,
            'tamper_rejected':tamper_rejected,'median_roundtrip_microseconds':statistics.median(times),
            'iterations':100,'scope':'Same in-memory JSON; adapter/key derivation included; no file I/O.'})
    return results


def ff1_checks(key):
    from ffx import FF1
    official_key=bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')
    cipher=FF1(official_key,radix=10)
    vectors=[('', '2433477484'),('39383736353433323130','6124200773')]
    checks=[]
    for tweak,expected in vectors:
        encrypted=cipher.encrypt('0123456789',tweak=bytes.fromhex(tweak))
        checks.append(encrypted==expected and cipher.decrypt(expected,tweak=bytes.fromhex(tweak))=='0123456789')
    short_rejected=False
    try:cipher.encrypt('1001')
    except ValueError:short_rejected=True
    actual=ff1_cipher(key,'customers','customer_id')
    encrypted=actual.encrypt('10000000',tweak=b'customers-identifiers-v1')
    recovered=actual.decrypt(encrypted,tweak=b'customers-identifiers-v1')
    return {'nist_sample_vectors_pass':all(checks),'vectors':len(checks),'short_domain_rejected':short_rejected,
        'same_length_digits':encrypted.isascii() and encrypted.isdigit() and len(encrypted)==8,
        'roundtrip':recovered=='10000000',
        'limits':'FF1 is deterministic, reversible and unauthenticated. Passing vectors is not cryptographic certification.'}


def evaluate_release(original,released,config,maps,domain,auxiliary):
    parent,identity,child,measure=schema(domain)
    category='subject' if domain=='school' else 'product'
    if config is None:
        mapping={row[identity]:row[identity] for row in original[parent]}
        rules=None
    else:
        mapping=maps[parent+'.'+identity]
        rules=config['tables'][parent]['columns']
    ground_truth={token:original_id for original_id,token in mapping.items()}
    attacks={'quasi_linkage':linkage_attack(released[parent],auxiliary,identity,ground_truth,rules),
        'profile_linkage':profile_linkage(released[parent],released[child],original[child],identity,category,measure,ground_truth),
        'frequency':frequency_attack(released[parent],original[parent],identity,ground_truth,rules['city']['rule']['method'] if rules else 'keep')}
    return {'attacks':attacks,'utility':statistical_utility(original,released,mapping,domain),
            'ml':ml_evaluation(original,released,mapping,domain)}


def create_charts(report,output):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    for domain in ['school','customers']:
        rows=[row for row in report['results'] if row['domain']==domain]
        names=[row['policy'] for row in rows]
        fig,axes=plt.subplots(2,1,figsize=(11,8),layout='constrained')
        x=list(range(len(rows)));width=.25
        for offset,label,key in [(-width,'Quasi-identifier linkage','quasi_linkage'),(0,'Known-profile linkage','profile_linkage')]:
            axes[0].bar([v+offset for v in x],[r['attacks'][key]['success_rate']*100 for r in rows],width,label=label)
        axes[0].bar([v+width for v in x],[r['ml']['inference_accuracy']*100 for r in rows],width,label='Sensitive-attribute inference')
        axes[0].set_ylabel('Correct (%)');axes[0].set_ylim(0,105);axes[0].set_xticks(x,names);axes[0].legend(fontsize=8)
        axes[0].set_title(domain.capitalize()+': simulated attacks (different assumptions, not an anonymity score)')
        axes[1].plot(names,[r['ml']['business_ml_accuracy']*100 for r in rows],marker='o',label='Held-out business ML accuracy')
        axes[1].plot(names,[r['utility']['per_person_average_preserved_rate']*100 for r in rows],marker='s',label='Per-person averages preserved')
        axes[1].set_ylim(0,105);axes[1].set_ylabel('Utility (%)');axes[1].legend(fontsize=8)
        fig.savefig(output/(domain+'_privacy_utility.png'),dpi=150);plt.close(fig)
    if report['benchmarks']:
        fig,axes=plt.subplots(1,2,figsize=(11,4),layout='constrained')
        for mode in ['balanced','strict','pseudonym','synthetic','fpe']:
            rows=[r for r in report['benchmarks'] if r['domain']=='school' and r['policy']==mode]
            axes[0].plot([r['parent_records'] for r in rows],[r['median_seconds'] for r in rows],marker='o',label=mode)
            axes[1].plot([r['parent_records'] for r in rows],[r['peak_python_mib'] for r in rows],marker='o',label=mode)
        axes[0].set_ylabel('Median seconds');axes[1].set_ylabel('Peak Python allocations (MiB)')
        for ax in axes:ax.set_xlabel('Students (5 grades each)');ax.legend()
        fig.suptitle('Isolated benchmark: transformation + CSV serialization + encrypted map; no disk I/O')
        fig.savefig(output/'benchmarks.png',dpi=150);plt.close(fig)


def run_evaluation(output_dir,vault_dir,key,size=250,benchmark_sizes=None,repeats=3,seed=42):
    output=Path(output_dir).resolve();vault=Path(vault_dir).resolve()
    from transform_data import overlaps
    if overlaps(output,vault) or output.exists() or vault.exists():
        raise ValueError('Choose new, separate evaluation output and vault directories')
    Fernet(key)
    if benchmark_sizes is None:benchmark_sizes=[100,500,1000]
    output.mkdir(parents=True,mode=0o700);vault.mkdir(parents=True,mode=0o700)
    started=time.perf_counter()
    status={'state':'running','message':'Preparing synthetic experiments','progress':0}
    write_json(output/'status.json',status)
    try:
        report={'version':1,'created_at_utc':datetime.now(timezone.utc).isoformat(),'seed':seed,'records_per_domain':size,
            'results':[],'benchmarks':[],'crypto':crypto_evaluation(key),'ff1':ff1_checks(key),
            'environment':{'python':platform.python_version(),'platform':platform.platform()},
            'methodology':{'data':'Synthetic school and customer domains; not an evaluation of your live 20-student database.',
             'linkage':'Auxiliary population has target records plus an equal number of distractors. Attacker matches only released quasi-identifiers.',
             'scorer':'Private ID maps are used only to score guesses, not as attacker inputs. Row order is shuffled.',
             'inference':'Decision tree trained on original 70% background records predicts original sensitive labels from masked held-out 30%.',
             'utility_ml':'Separate decision tree trained/tested on masked features, fixed disjoint identity split and original business labels.',
             'frequency':'Rank matching on deterministic HMAC city tokens; exact-population auxiliary frequencies; abstains on tied ranks.',
             'memory':'tracemalloc peak Python allocations, not total process RSS. Benchmark workers use fresh ephemeral keys.',
             'synthetic':'Preserves schema/counts/links, not per-person real attributes. Names and evaluation labels are synthetic.'}}
        for package in ['cryptography','Faker','libffx','numpy','pandas','matplotlib','scikit-learn','spacy']:
            report['environment'][package]=importlib.metadata.version(package)
        for domain in ['school','customers']:
            original=generate_lab(domain,size,seed)
            parent,identity,child,measure=schema(domain)
            decoys=generate_lab(domain,size,seed+1)[parent]
            for i,row in enumerate(decoys):row[identity]=str(20000000+i)
            auxiliary=copy.deepcopy(original[parent])+decoys
            baseline=evaluate_release(original,original,None,None,domain,auxiliary)
            baseline.update({'domain':domain,'policy':'original','direct_id_overlap_rate':1.0})
            report['results'].append(baseline)
            for mode in MODES:
                config=load_config(BASE/'lab_policies'/f'{domain}_{mode}.json')
                released,maps,audit=transform_tables(original,config,key,seed)
                score=evaluate_release(original,released,config,maps,domain,auxiliary)
                score.update({'domain':domain,'policy':mode,'policy_sha256':hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()})
                original_ids={x[identity] for x in original[parent]}
                score['direct_id_overlap_rate']=sum(row[identity] in original_ids for row in released[parent])/size
                if mode=='salted':
                    # Poznat raspon sadrži i kandidate koji nisu u konkretnom skupu.
                    candidates=[str(10000000+i) for i in range(size*2)]
                    score['attacks']['salted_dictionary']=salted_dictionary_attack(released[parent],identity,
                        {token:oid for oid,token in maps[parent+'.'+identity].items()},audit['public_hash_salt'],candidates)
                directory=output/'datasets'/f'{domain}_{mode}';directory.mkdir(parents=True)
                for table,rows in released.items():write_csv(directory/(table+'.csv'),rows)
                write_json(directory/'policy.json',public_config(config))
                write_json(directory/'audit.json',audit)
                # Javni izvoz ne sadrži stvarnu token mapu.
                private_map=vault/f'{domain}_{mode}.enc'
                fd=os.open(private_map,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                with os.fdopen(fd,'wb') as file:file.write(MapCipher(key,'aes256gcm').encrypt(json.dumps({'version':1,'columns':maps,'public_hash_salt':audit['public_hash_salt']}).encode()))
                report['results'].append(score)
                status.update(message=f'{domain}: {mode} evaluated',progress=int(len(report['results'])/16*60))
                write_json(output/'status.json',status)
        total=2*5*len(benchmark_sizes);completed=0
        for domain in ['school','customers']:
            for mode in ['balanced','strict','pseudonym','synthetic','fpe']:
                for count in benchmark_sizes:
                    status.update(message=f'Benchmark {domain}/{mode}/{count}',progress=60+int(completed/max(1,total)*30))
                    write_json(output/'status.json',status)
                    child_process=subprocess.run([sys.executable,str(BASE/'benchmark_worker.py'),'--domain',domain,
                        '--policy',mode,'--size',str(count),'--repeats',str(repeats)],capture_output=True,text=True,timeout=180)
                    if child_process.returncode!=0:raise ValueError('Benchmark subprocess failed; check installed dependencies')
                    report['benchmarks'].append(json.loads(child_process.stdout));completed+=1
        report['elapsed_seconds']=time.perf_counter()-started
        write_json(output/'report.json',report)
        import pandas as pd
        summary=[]
        for row in report['results']:
            summary.append({'domain':row['domain'],'policy':row['policy'],
              'quasi_linkage_rate':row['attacks']['quasi_linkage']['success_rate'],
              'profile_linkage_rate':row['attacks']['profile_linkage']['success_rate'],
              'inference_accuracy':row['ml']['inference_accuracy'],'business_ml_accuracy':row['ml']['business_ml_accuracy'],
              'distribution_tv':row['utility']['distribution_tv'],
              'per_person_average_preserved':row['utility']['per_person_average_preserved_rate']})
        pd.DataFrame(summary).to_csv(output/'summary.csv',index=False)
        if report['benchmarks']:pd.DataFrame(report['benchmarks']).to_csv(output/'benchmarks.csv',index=False)
        create_charts(report,output)
        with zipfile.ZipFile(output/'masked_datasets.zip','w',zipfile.ZIP_DEFLATED) as bundle:
            for file in sorted((output/'datasets').rglob('*')):
                if file.is_file():bundle.write(file,file.relative_to(output))
        report['elapsed_seconds']=time.perf_counter()-started
        write_json(output/'report.json',report)
        write_json(output/'status.json',{'state':'complete','message':'Experiments completed','progress':100})
        return report
    except Exception as error:
        # Do veřejného stavu zapisujeme jen typ chyby, nikoli tajné hodnoty nebo cesty.
        write_json(output/'status.json',{'state':'failed','message':'Evaluation failed: '+type(error).__name__,'progress':status['progress']})
        raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--vault',type=Path,required=True)
    parser.add_argument('--key-file',type=Path);parser.add_argument('--key-stdin',action='store_true',help=argparse.SUPPRESS)
    parser.add_argument('--size',type=int,default=250);parser.add_argument('--quick',action='store_true')
    args=parser.parse_args()
    try:
        if args.key_stdin:
            key=sys.stdin.buffer.readline(4096).strip()
        elif args.key_file:
            from vault import load_cipher
            key=load_cipher(args.key_file).master_key
        else:raise ValueError('Provide --key-file')
        run_evaluation(args.output,args.vault,key,args.size,[100,250] if args.quick else None,2 if args.quick else 3)
        print('Evaluation completed. Read report.json and charts.')
    except Exception as error:
        # Bez traceback-a sa lokalnim vrednostima pri pokretanju iz sajta.
        if not args.output.exists():
            args.output.mkdir(parents=True,exist_ok=True)
            write_json(args.output/'status.json',{'state':'failed','message':'Evaluation could not start: '+type(error).__name__,'progress':0})
        raise SystemExit('Evaluation rejected: '+type(error).__name__) from None
