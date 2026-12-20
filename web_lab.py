"""Dodatne lokalne stranice za opšti pipeline i pozadinske eksperimente."""

import json
import os
import re
import subprocess
import sqlite3
import sys
import tempfile
import threading
import uuid
from pathlib import Path
from flask import abort,flash,g,redirect,render_template,request,send_file,url_for
from dataset import read_csv,write_csv
from lab_data import generate_lab,schema
from flex_pipeline import load_config,run_files
from evaluation import MODES,write_json
from vault import load_cipher
from flex_validate import validate_flex,recover_column_id
from web_store import query

BASE=Path(__file__).resolve().parent


def register_lab(app,root,store,key_gate,admin_required,login_required,now):
    launch_lock=threading.Lock()
    backups=app.extensions['backups']
    processes={}
    app.extensions['evaluation_processes']=processes

    def paths(kind,identity):
        if re.fullmatch(r'[0-9a-f]{32}',identity) is None:abort(404)
        folder=root/'data'/kind/identity
        private=root/'private'/kind/identity
        return folder,private

    def metadata(kind,identity):
        paths(kind,identity)
        file=root/'instance'/kind/(identity+'.json')
        if not file.is_file():abort(404)
        return json.loads(file.read_text())

    def jobs(kind):
        folder=root/'instance'/kind
        if not folder.exists():return []
        items=[]
        for file in sorted(folder.glob('*.json'),reverse=True):
            record=json.loads(file.read_text())
            output,_=paths(kind,record['id'])
            if kind=='evaluations':
                state=output/'status.json'
                if state.is_file():record.update(json.loads(state.read_text()))
                if record.get('state') in ['queued','running'] and record['id'] in processes and processes[record['id']].poll() is not None:
                    record.update(state='failed',message='Worker exited before producing a status file.')
            items.append(record)
        return sorted(items,key=lambda x:x['created_at'],reverse=True)

    def save_metadata(kind,record):
        folder=root/'instance'/kind;folder.mkdir(parents=True,exist_ok=True)
        fd=os.open(folder/(record['id']+'.json'),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as file:json.dump(record,file)

    def send_approved(kind,identity,filename,allowed):
        metadata(kind,identity)
        if filename not in allowed:abort(404)
        output,_=paths(kind,identity)
        file=(output/filename).resolve()
        if file.parent!=output.resolve() or not file.is_file():abort(404)
        return send_file(file,as_attachment=not filename.endswith('.png'),download_name=filename)

    @app.route('/laboratory',methods=['GET','POST'])
    @login_required
    def laboratory():
        domain=request.form.get('domain','school') if request.method=='POST' else request.args.get('domain','school')
        mode=request.form.get('policy','balanced') if request.method=='POST' else request.args.get('policy','balanced')
        if domain not in ['school','customers'] or mode not in MODES:abort(400)
        config_path=BASE/'lab_policies'/f'{domain}_{mode}.json'
        config=load_config(config_path)
        if request.method=='POST':
            if g.user['role']!='admin':abort(403)
            if not key_gate.available():
                flash('Unlock Key security before running the laboratory.','error');return redirect(url_for('key_security'))
            algorithm=request.form.get('map_algorithm','fernet')
            if algorithm not in ['fernet','aes256gcm','chacha20']:abort(400)
            identity=uuid.uuid4().hex;output,vault=paths('lab_runs',identity)
            with tempfile.TemporaryDirectory(prefix='securetestdata-lab-') as temporary:
                source=Path(temporary)
                data=generate_lab(domain,100)
                for table,rows in data.items():write_csv(source/(table+'.csv'),rows)
                try:
                    # Novo: izvor i prethodna aktivna lab kopija ulaze u šifrovani backup.
                    with backups.lock:
                        backup_id=backups.create('lab_'+domain,g.user['id'],source)
                        run_files(source,output,vault,config_path,root/'.secrets/token_map.key',algorithm)
                        result=validate_flex(output,config_path,vault/'column_maps.enc',root/'.secrets/token_map.key',source)
                        if not result['valid']:
                            import shutil
                            shutil.rmtree(output);shutil.rmtree(vault)
                            raise ValueError('Laboratory validation failed')
                        save_metadata('lab_runs',{'id':identity,'domain':domain,'policy':mode,'created_at':now(),'backup_id':backup_id})
                        backups.activate('lab_'+domain,identity)
                except (OSError,ValueError,sqlite3.Error):
                    flash('Laboratory rejected the input, policy or key. No existing run was overwritten.','error')
                    return redirect(url_for('laboratory',domain=domain,policy=mode))
            return redirect(url_for('lab_result',lab_id=identity))
        return render_template('laboratory.html',domain=domain,selected=mode,modes=MODES,config=config,runs=jobs('lab_runs'))

    @app.get('/laboratory/<lab_id>')
    @login_required
    def lab_result(lab_id):
        record=metadata('lab_runs',lab_id);output,_=paths('lab_runs',lab_id)
        parent,identity,child,measure=schema(record['domain'])
        people=read_csv(output/(parent+'.csv'));details=read_csv(output/(child+'.csv'))
        report=json.loads((output/'report.json').read_text())
        return render_template('lab_result.html',run=record,people=people[:20],details=details[:20],
            count=len(people),child_count=len(details),parent=parent,child=child,report=report)

    @app.post('/laboratory/<lab_id>/validate')
    @login_required
    def lab_validate(lab_id):
        record=metadata('lab_runs',lab_id)
        if not key_gate.available():
            flash('Full validation needs an administrator to unlock Key security.','error')
            return redirect(url_for('lab_result',lab_id=lab_id))
        output,vault=paths('lab_runs',lab_id)
        try:
            with tempfile.TemporaryDirectory(prefix='securetestdata-lab-source-') as temporary:
                for table,rows in generate_lab(record['domain'],100).items():write_csv(Path(temporary)/(table+'.csv'),rows)
                result=validate_flex(output,BASE/'lab_policies'/f"{record['domain']}_{record['policy']}.json",
                    vault/'column_maps.enc',root/'.secrets/token_map.key',Path(temporary))
        except (OSError,ValueError,sqlite3.Error):
            result={'valid':False,'checks':[{'name':'dataset_map_policy_readable','passed':False}]}
        record['validation']=result
        write_json(root/'instance/lab_runs'/(lab_id+'.json'),record)
        return redirect(url_for('lab_result',lab_id=lab_id))

    @app.route('/laboratory/<lab_id>/recover',methods=['GET','POST'])
    @admin_required
    def lab_recover(lab_id):
        record=metadata('lab_runs',lab_id);output,vault=paths('lab_runs',lab_id)
        parent,identity,child,measure=schema(record['domain'])
        original=None;error=None
        if request.method=='POST':
            if not key_gate.available():
                flash('Unlock Key security before recovering an ID.','error');return redirect(url_for('key_security'))
            token=request.form.get('token','').strip()
            if not token or len(token)>100:abort(400)
            try:
                original=recover_column_id(vault/'column_maps.enc',root/'.secrets/token_map.key',parent,identity,token)
            except (OSError,ValueError,sqlite3.Error):error='Recovery rejected: token not in this map, wrong key or damaged map.'
            query(store,'INSERT INTO key_events (user_id,created_at,action) VALUES (?,?,?)',
                  (g.user['id'],now(),'lab_recovery_success' if original else 'lab_recovery_rejected'))
        return render_template('lab_recover.html',run=record,original=original,error=error)

    @app.get('/laboratory/<lab_id>/download/<filename>')
    @login_required
    def lab_file(lab_id,filename):
        record=metadata('lab_runs',lab_id)
        parent,identity,child,measure=schema(record['domain'])
        return send_approved('lab_runs',lab_id,filename,[parent+'.csv',child+'.csv','report.json'])

    @app.route('/evaluation',methods=['GET','POST'])
    @login_required
    def evaluation_index():
        if request.method=='POST':
            if g.user['role']!='admin':abort(403)
            if not key_gate.available():
                flash('Unlock Key security before starting an evaluation.','error');return redirect(url_for('key_security'))
            size=request.form.get('size','250');speed=request.form.get('speed','quick')
            if size not in ['100','250','500'] or speed not in ['quick','full']:abort(400)
            with launch_lock:
                if any(x.get('state') in ['queued','running'] for x in jobs('evaluations')):
                    flash('An evaluation is already running. Open its progress page.','error')
                    return redirect(url_for('evaluation_index'))
                identity=uuid.uuid4().hex;output,vault=paths('evaluations',identity)
                key=load_cipher(root/'.secrets/token_map.key').master_key
                save_metadata('evaluations',{'id':identity,'created_at':now(),'state':'queued','message':'Starting worker','progress':0,'size':int(size),'speed':speed})
                command=[sys.executable,str(BASE/'evaluation.py'),'--output',str(output),'--vault',str(vault),'--size',size,'--key-stdin']
                if speed=='quick':command.append('--quick')
                try:
                    # Tajni ključ ide samo kroz lokalni pipe u RAM-u, ne u argumente/fajl/log.
                    process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=str(BASE))
                    processes[identity]=process
                    process.stdin.write(key+b'\n');process.stdin.close()
                except OSError:
                    output.mkdir(parents=True,exist_ok=True)
                    write_json(output/'status.json',{'state':'failed','message':'Could not start local worker. Check requirements.','progress':0})
            return redirect(url_for('evaluation_detail',evaluation_id=identity))
        return render_template('evaluation_index.html',jobs=jobs('evaluations'))

    @app.get('/evaluation/<evaluation_id>')
    @login_required
    def evaluation_detail(evaluation_id):
        metadata('evaluations',evaluation_id)
        record=next(x for x in jobs('evaluations') if x['id']==evaluation_id)
        output,_=paths('evaluations',evaluation_id)
        report=None
        if record.get('state')=='complete':report=json.loads((output/'report.json').read_text())
        return render_template('evaluation_detail.html',job=record,report=report)

    @app.get('/evaluation/<evaluation_id>/files/<filename>')
    @login_required
    def evaluation_file(evaluation_id,filename):
        record=metadata('evaluations',evaluation_id)
        output,_=paths('evaluations',evaluation_id)
        if not (output/'status.json').is_file() or json.loads((output/'status.json').read_text()).get('state')!='complete':abort(404)
        return send_approved('evaluations',evaluation_id,filename,
            ['report.json','summary.csv','benchmarks.csv','masked_datasets.zip','school_privacy_utility.png','customers_privacy_utility.png','benchmarks.png'])
