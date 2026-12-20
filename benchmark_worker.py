"""Izolovano merenje: transformacija, CSV serijalizacija i šifrovanje mape; bez disk I/O."""

import argparse
import csv
import io
import json
import statistics
import time
import tracemalloc
from pathlib import Path
from cryptography.fernet import Fernet
from flex_pipeline import load_config,transform_tables
from lab_data import generate_lab
from crypto_methods import MapCipher


def measure(domain,size,policy,repeats=3):
    if repeats not in [1,2,3] or size not in [40,100,250,500,1000]:
        raise ValueError('Unsupported benchmark size/repetitions')
    config=load_config(Path(__file__).parent/'lab_policies'/f'{domain}_{policy}.json')
    data=generate_lab(domain,size)
    key=Fernet.generate_key()
    transform_tables(data,config,key)  # Jedno zagrevanje; importi nisu deo merenja.
    timings=[];peaks=[]
    for repetition in range(repeats):
        tracemalloc.start()
        started=time.perf_counter()
        transformed,maps,audit=transform_tables(data,config,key)
        for rows in transformed.values():
            target=io.StringIO()
            writer=csv.DictWriter(target,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
        MapCipher(key).encrypt(json.dumps(maps).encode())
        timings.append(time.perf_counter()-started)
        peaks.append(tracemalloc.get_traced_memory()[1]/1024/1024)
        tracemalloc.stop()
    return {'domain':domain,'policy':policy,'parent_records':size,'repeats':repeats,
            'median_seconds':statistics.median(timings),'min_seconds':min(timings),
            'max_seconds':max(timings),'peak_python_mib':max(peaks),
            'scope':'Transform + CSV serialization + Fernet map encryption; no disk/SQLite I/O; Python allocations only, not RSS.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--domain',choices=['school','customers'],required=True)
    parser.add_argument('--size',type=int,required=True)
    parser.add_argument('--policy',choices=['balanced','strict','pseudonym','synthetic','fpe'],required=True)
    parser.add_argument('--repeats',type=int,default=3)
    args=parser.parse_args()
    print(json.dumps(measure(args.domain,args.size,args.policy,args.repeats)))
