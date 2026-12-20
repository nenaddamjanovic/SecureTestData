"""Opšti CSV pipeline: eksplicitna JSON šema, klasifikacija, relacije i metode zaštite."""

import argparse
import copy
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import shutil
from pathlib import Path
from cryptography.fernet import Fernet
from crypto_methods import MapCipher, derive_key, ALGORITHMS
from dataset import read_csv, write_csv
from text_redaction import TextRedactor
from vault import load_cipher

CLASSIFICATIONS = {"direct", "quasi", "sensitive", "free_text", "operational"}
METHOD_OPTIONS = {
    "keep": {"method"}, "drop": {"method"}, "redact": {"method"},
    "random_token": {"method"}, "hmac": {"method", "scope"},
    "salted_hash": {"method"}, "ff1": {"method", "tweak"},
    "synthetic": {"method", "kind"}, "year": {"method"},
    "year_band": {"method", "width"}, "group": {"method", "values"},
    "shuffle": {"method"}, "partial_phone": {"method"},
    "ner_redact": {"method", "names"},
    "reference": {"method", "table", "column"}}


def load_config(path):
    from policy_engine import no_duplicate_keys
    path = Path(path)
    if path.stat().st_size > 65536:
        raise ValueError("Config too large")
    document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicate_keys)
    validate_config(document)
    return document


def safe_name(name):
    return isinstance(name,str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,59}",name) is not None


def validate_config(config):
    if not isinstance(config,dict) or set(config) != {"version","name","tables"}:
        raise ValueError("Invalid generic config")
    if type(config["version"]) is not int or config["version"] != 1 or not safe_name(config["name"]):
        raise ValueError("Invalid config version/name")
    if not isinstance(config["tables"],dict) or not 1 <= len(config["tables"]) <= 8:
        raise ValueError("Invalid tables")
    seen = set()
    for table, spec in config["tables"].items():
        if not safe_name(table) or not isinstance(spec,dict) or set(spec) != {"primary_key","columns"}:
            raise ValueError("Invalid table specification")
        columns = spec["columns"]
        if not isinstance(columns,dict) or not 1 <= len(columns) <= 40 or not safe_name(spec["primary_key"]) or spec["primary_key"] not in columns:
            raise ValueError("Invalid columns/primary key")
        for column, definition in columns.items():
            if not safe_name(column) or not isinstance(definition,dict) or set(definition) != {"classification","rule"}:
                raise ValueError("Invalid column definition")
            if not isinstance(definition["classification"],str) or definition["classification"] not in CLASSIFICATIONS:
                raise ValueError("Unknown classification")
            rule=definition["rule"]
            if not isinstance(rule,dict) or not isinstance(rule.get("method"),str):
                raise ValueError("Invalid method")
            method=rule["method"]
            if method not in METHOD_OPTIONS or set(rule) != METHOD_OPTIONS[method]:
                raise ValueError("Unknown method or rule options")
            if column == spec["primary_key"] and method not in ["keep","random_token","hmac","salted_hash","ff1"]:
                raise ValueError("Primary key cannot be dropped/shuffled")
            if definition["classification"] == "direct" and method == "keep":
                raise ValueError("Direct identifiers require protection")
            for field in ["scope","tweak"]:
                if field in rule and (not isinstance(rule[field],str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}",rule[field])):
                    raise ValueError("Invalid scope/tweak")
            if "width" in rule and (type(rule["width"]) is not int or not 1 <= rule["width"] <= 100):
                raise ValueError("Invalid band width")
            if method == "synthetic" and (not isinstance(rule["kind"],str) or rule["kind"] not in ["first_name","last_name","email","phone","city","gender","sensitive","birthdate","grade","amount"]):
                raise ValueError("Invalid synthetic kind")
            if method == "group" and (not isinstance(rule["values"],dict) or not rule["values"] or any(not isinstance(k,str) or not isinstance(v,str) or not v for k,v in rule["values"].items())):
                raise ValueError("Invalid groups")
            if method == "ner_redact" and (not isinstance(rule["names"],list) or len(rule["names"]) > 200 or any(not isinstance(x,str) or not 1 <= len(x) <= 100 for x in rule["names"])):
                raise ValueError("Invalid NER names")
            if method == "reference":
                target=rule["table"]
                target_column=rule["column"]
                if not isinstance(target,str) or not isinstance(target_column,str) or target not in seen or target_column != config["tables"][target]["primary_key"]:
                    raise ValueError("References must target an earlier table's primary key")
                if column == spec["primary_key"]:
                    raise ValueError("Primary key cannot itself be a reference")
        seen.add(table)


def ff1_cipher(master_key, table, column):
    from ffx import FF1
    key=derive_key(master_key, "flex/ff1/"+table+"/"+column)
    return FF1(key,radix=10)


def transform_tables(data, config, master_key, seed=42):
    validate_config(config)
    Fernet(master_key)
    if set(data) != set(config["tables"]):
        raise ValueError("Input tables do not match config")
    rng=random.Random(seed)  # Služi samo sintetičkim vrednostima i mešanju, ne ključevima/tokenima.
    from faker import Faker
    fake=Faker("en_US")
    fake.seed_instance(seed)
    transformed={}
    maps={}
    audit=[]
    public_salt=secrets.token_bytes(16)
    for table,spec in config["tables"].items():
        rows=data[table]
        if not rows or len(rows) > 20000:
            raise ValueError("Empty or oversized table")
        columns=list(spec["columns"])
        original_keys=set()
        for row in rows:
            if list(row) != columns or any(x is None or not str(x).strip() for x in row.values()):
                raise ValueError("Unexpected columns or empty values")
            identity=str(row[spec["primary_key"]])
            if identity in original_keys:
                raise ValueError("Duplicate primary key")
            original_keys.add(identity)
        new_rows=[]
        for row in rows:
            new_rows.append({})
        for column,definition in spec["columns"].items():
            rule=definition["rule"]
            method=rule["method"]
            values=[str(row[column]) for row in rows]
            output=[]
            mapping={}
            if method == "drop":
                audit.append({"table":table,"column":column,"classification":definition["classification"],"method":method,"count":len(rows)})
                continue
            if method == "shuffle":
                output=list(values)
                rng.shuffle(output)
            elif method in ["random_token","hmac","salted_hash","ff1"]:
                used=set()
                cipher=ff1_cipher(master_key,table,column) if method == "ff1" else None
                for value in values:
                    if value not in mapping:
                        if method == "random_token":
                            token="tok_"+secrets.token_hex(16)
                            while token in used or token in original_keys:
                                token="tok_"+secrets.token_hex(16)
                        elif method == "hmac":
                            key=derive_key(master_key,"flex/hmac/"+table+"/"+column)
                            message=(rule["scope"]+"\\0"+value).encode()
                            token="h_"+hmac.new(key,message,hashlib.sha256).hexdigest()
                        elif method == "salted_hash":
                            token="sha_"+hashlib.sha256(public_salt+value.encode()).hexdigest()
                        else:
                            # Šest decimalnih cifara = najmanje milion mogućih vrednosti.
                            if re.fullmatch(r"[0-9]{6,18}",value) is None:
                                raise ValueError("FF1 requires 6–18 ASCII digits; short IDs are rejected")
                            token=cipher.encrypt(value,tweak=rule["tweak"].encode())
                        if token in used:
                            raise ValueError("Token collision")
                        mapping[value]=token
                        used.add(token)
                    output.append(mapping[value])
                maps[table+"."+column]=mapping
            elif method == "reference":
                key=rule["table"]+"."+rule["column"]
                mapping_target=maps.get(key)
                for value in values:
                    if mapping_target is None:
                        original_targets={str(x[rule["column"]]) for x in data[rule["table"]]}
                        if value not in original_targets:
                            raise ValueError("Invalid source reference")
                        output.append(value)
                    else:
                        if value not in mapping_target:
                            raise ValueError("Invalid source reference")
                        output.append(mapping_target[value])
            else:
                redactor=TextRedactor(rule["names"]) if method == "ner_redact" else None
                for index,value in enumerate(values):
                    if method == "keep": result=value
                    elif method == "redact": result="[REDACTED]"
                    elif method == "partial_phone": result="***"+re.sub(r"\D","",value)[-2:]
                    elif method == "year":
                        from datetime import date
                        result=str(date.fromisoformat(value).year)
                    elif method == "year_band":
                        from datetime import date
                        year=date.fromisoformat(value).year
                        start=max(1,year//rule["width"]*rule["width"])
                        result=f"{start}-{min(9999,start+rule['width']-1)}"
                    elif method == "group":
                        if value not in rule["values"]:
                            raise ValueError("Group policy has no mapping for a value")
                        result=rule["values"][value]
                    elif method == "ner_redact": result=redactor.redact(value)
                    elif method == "synthetic":
                        kind=rule["kind"]
                        if kind == "first_name": result=fake.first_name()
                        elif kind == "last_name": result=fake.last_name()
                        elif kind == "email": result=f"test{index:05d}@example.test"
                        elif kind == "phone": result=f"+000 {index:08d}"
                        elif kind == "city": result=rng.choice(["Ljubljana","Maribor","Celje","Kranj","Koper"])
                        elif kind == "gender": result=rng.choice(["F","M"])
                        elif kind == "sensitive": result=rng.choice(["standard","synthetic"])
                        elif kind == "birthdate": result=f"{rng.randrange(1960,2017)}-01-01"
                        elif kind == "grade": result=str(rng.randrange(1,6))
                        else: result=f"{rng.uniform(20,150):.2f}"
                    else: raise ValueError("Unsupported method")
                    output.append(str(result))
            for index,value in enumerate(output):
                new_rows[index][column]=value
            audit.append({"table":table,"column":column,"classification":definition["classification"],"method":method,"count":len(rows)})
        rng.shuffle(new_rows)  # Smanjuje trivijalno povezivanje po poziciji reda.
        transformed[table]=new_rows
        pk=spec["primary_key"]
        if len({x[pk] for x in new_rows}) != len(rows):
            raise ValueError("Transformed primary key not unique")
    for table,spec in config["tables"].items():
        for column,definition in spec["columns"].items():
            rule=definition["rule"]
            if rule["method"] == "reference":
                targets={row[rule["column"]] for row in transformed[rule["table"]]}
                if any(row[column] not in targets for row in transformed[table]):
                    raise ValueError("Transformed relation broken")
    return transformed,maps,{"operations":audit,"public_hash_salt":public_salt.hex(),
        "warning":"Salted hashing is an educational option vulnerable to candidate enumeration. FF1 is reversible, deterministic and not authenticated. No anonymity guarantee."}


def public_config(config):
    # NER rečnik može sadržati lična imena: ne izvozimo ga sa testnim podacima.
    result=copy.deepcopy(config)
    for spec in result['tables'].values():
        for definition in spec['columns'].values():
            if definition['rule']['method']=='ner_redact':
                definition['rule']['names']=['[PRIVATE PERSON PATTERNS REDACTED]']
    return result


def run_files(input_dir,output_dir,vault_dir,config_path,key_file,map_algorithm="fernet"):
    input_dir=Path(input_dir).resolve();output_dir=Path(output_dir).resolve();vault_dir=Path(vault_dir).resolve()
    from transform_data import validate_paths
    validate_paths(input_dir,output_dir,vault_dir,key_file)
    config=load_config(config_path)
    data={}
    for table in config["tables"]:
        data[table]=read_csv(input_dir/(table+".csv"))
    cipher=load_cipher(key_file,map_algorithm)
    output,maps,audit=transform_tables(data,config,cipher.master_key)
    created=[]
    try:
        for folder in [output_dir,vault_dir]:
            folder.mkdir(parents=True,exist_ok=False,mode=0o700);created.append(folder)
        for table,rows in output.items():
            write_csv(output_dir/(table+".csv"),rows)
        encrypted=cipher.encrypt(json.dumps({"version":1,"columns":maps,"public_hash_salt":audit["public_hash_salt"]}).encode())
        fd=os.open(vault_dir/"column_maps.enc",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"wb") as file: file.write(encrypted)
        report={"policy":public_config(config),"policy_snapshot_redacted":True,"audit":audit,"map_algorithm":map_algorithm}
        (output_dir/"report.json").write_text(json.dumps(report,indent=2))
    except Exception:
        for folder in reversed(created): shutil.rmtree(folder)
        raise
    return report


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--vault",type=Path,required=True)
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--key-file",type=Path,required=True)
    parser.add_argument("--map-algorithm",choices=list(ALGORITHMS),default="fernet")
    args=parser.parse_args()
    try:
        run_files(args.input,args.output,args.vault,args.config,args.key_file,args.map_algorithm)
        print("Generic transformation completed. Column map stays in the private vault.")
    except (OSError,ValueError) as error:
        parser.exit(1,f"Error: {error}\n")
