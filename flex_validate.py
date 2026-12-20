"""Ponovna validacija opšteg CSV izvoza uz pouzdanu politiku i šifrovane mape."""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
from cryptography.fernet import InvalidToken
from crypto_methods import derive_key
from dataset import read_csv
from flex_pipeline import load_config,ff1_cipher
from vault import load_cipher


def read_column_maps(path,cipher):
    try:
        document=json.loads(cipher.decrypt(Path(path).read_bytes()).decode('utf-8'))
    except (InvalidToken,UnicodeDecodeError,json.JSONDecodeError):
        raise ValueError('Column map rejected: wrong key or damaged map') from None
    if not isinstance(document,dict) or set(document)!={'version','columns','public_hash_salt'} or type(document['version']) is not int or document['version']!=1:
        raise ValueError('Invalid column map structure')
    if not isinstance(document['columns'],dict):raise ValueError('Invalid column maps')
    for key,mapping in document['columns'].items():
        if not isinstance(key,str) or not isinstance(mapping,dict):raise ValueError('Invalid column mapping')
        if any(not isinstance(k,str) or not isinstance(v,str) or not k or not v for k,v in mapping.items()):raise ValueError('Invalid map entries')
        if len(set(mapping.values()))!=len(mapping):raise ValueError('Duplicate tokens')
    try:
        salt=bytes.fromhex(document['public_hash_salt'])
    except (ValueError,TypeError):raise ValueError('Invalid hash salt') from None
    if len(salt)!=16:raise ValueError('Invalid hash salt')
    return document


def recover_column_id(map_path,key_file,table,column,token):
    document=read_column_maps(map_path,load_cipher(key_file))
    mapping=document['columns'].get(table+'.'+column,{})
    matches=[source for source,value in mapping.items() if value==token]
    if len(matches)!=1:raise ValueError('Token not found in requested column map')
    return matches[0]


def validate_flex(output_dir,config_path,map_path,key_file,original_dir=None):
    config=load_config(config_path);cipher=load_cipher(key_file)
    document=read_column_maps(map_path,cipher);maps=document['columns']
    checks=[];tables={}
    def add(name,value):checks.append({'name':name,'passed':bool(value)})
    for table,spec in config['tables'].items():
        expected=[column for column,d in spec['columns'].items() if d['rule']['method']!='drop']
        rows=read_csv(Path(output_dir)/(table+'.csv'),expected)
        tables[table]=rows;identity=spec['primary_key']
        add(table+'_unique_primary_keys',len({x[identity] for x in rows})==len(rows))
        for column,definition in spec['columns'].items():
            rule=definition['rule'];method=rule['method']
            if method in ['random_token','hmac','ff1','salted_hash']:
                mapping=maps.get(table+'.'+column,{})
                add(table+'_'+column+'_map_matches',set(mapping.values())=={x[column] for x in rows})
                correct=True
                for original,token in mapping.items():
                    if method=='ff1':
                        try:expected_token=ff1_cipher(cipher.master_key,table,column).encrypt(original,tweak=rule['tweak'].encode())
                        except ValueError:correct=False;continue
                        if expected_token!=token:correct=False
                    if method=='hmac':
                        key=derive_key(cipher.master_key,'flex/hmac/'+table+'/'+column)
                        expected_token='h_'+hmac.new(key,(rule['scope']+'\\0'+original).encode(),hashlib.sha256).hexdigest()
                        if expected_token!=token:correct=False
                    if method=='salted_hash':
                        expected_token='sha_'+hashlib.sha256(bytes.fromhex(document['public_hash_salt'])+original.encode()).hexdigest()
                        if expected_token!=token:correct=False
                add(table+'_'+column+'_cryptographic_rule',correct)
        if original_dir is not None:
            originals=read_csv(Path(original_dir)/(table+'.csv'),list(spec['columns']))
            add(table+'_count_preserved',len(originals)==len(rows))
            primary_map=maps.get(table+'.'+identity,{str(x[identity]):str(x[identity]) for x in originals})
            by_token={x[identity]:x for x in rows}
            keep_values=True;redactions=True
            for original in originals:
                token=primary_map.get(original[identity]);actual=by_token.get(token)
                if actual is None:keep_values=False;continue
                for field,definition in spec['columns'].items():
                    method=definition['rule']['method']
                    if method=='keep' and original[field]!=actual[field]:keep_values=False
                    if method=='reference':
                        rule=definition['rule']
                        target_map=maps.get(rule['table']+'.'+rule['column'])
                        expected_value=target_map.get(original[field]) if target_map is not None else original[field]
                        if actual[field]!=expected_value:keep_values=False
                    if method=='redact' and actual[field]!='[REDACTED]':redactions=False
            add(table+'_keep_values_preserved',keep_values)
            add(table+'_redactions_match',redactions)
    for table,spec in config['tables'].items():
        for column,d in spec['columns'].items():
            rule=d['rule']
            if rule['method']=='reference':
                valid={x[rule['column']] for x in tables[rule['table']]}
                add(table+'_'+column+'_links_valid',all(x[column] in valid for x in tables[table]))
    return {'valid':all(x['passed'] for x in checks),'checks':checks,
            'limits':'Checks structure, maps, supported crypto rules, keep/redact rules and links; not all synthetic/NER provenance and not anonymity.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path);parser.add_argument('--config',type=Path)
    parser.add_argument('--map',type=Path,required=True);parser.add_argument('--key-file',type=Path,required=True)
    parser.add_argument('--original',type=Path);parser.add_argument('--token');parser.add_argument('--table');parser.add_argument('--column')
    args=parser.parse_args()
    try:
        if args.token:
            if not args.table or not args.column:raise ValueError('Provide --table and --column for recovery')
            print('Original value:',recover_column_id(args.map,args.key_file,args.table,args.column,args.token))
        else:
            if not args.input or not args.config:raise ValueError('Provide --input and --config for validation')
            result=validate_flex(args.input,args.config,args.map,args.key_file,args.original)
            print(json.dumps(result,indent=2));raise SystemExit(0 if result['valid'] else 1)
    except (OSError,ValueError) as error:parser.exit(1,f'Error: {error}\n')
