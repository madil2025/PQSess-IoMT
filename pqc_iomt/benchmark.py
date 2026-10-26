"""Run reproducible local microbenchmarks; subprocess overhead is included."""
import argparse
import csv
import json
import platform
import statistics
import subprocess
import time
from pathlib import Path
from .core import Device, AuthServer, handshake, generate_keypair, sign, verify, encapsulate, decapsulate

def timed(fn, repeats):
    samples=[]
    for _ in range(repeats):
        t0=time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns()-t0)/1e6)
    return samples

def run_benchmark(repeats=10, output='results'):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    records=[]
    def add(name, fn):
        vals=timed(fn,repeats)
        records.append({'operation':name,'runs':repeats,'mean_ms':round(statistics.mean(vals),4),
                        'median_ms':round(statistics.median(vals),4),'min_ms':round(min(vals),4),
                        'max_ms':round(max(vals),4),'samples_ms':json.dumps(vals)})
    sk,pk=generate_keypair('ML-DSA-65')
    kk,kp=generate_keypair('ML-KEM-768')
    msg=b'IoMT benchmark payload'
    sig=sign(sk,msg)
    ct,ss=encapsulate(kp)
    add('ML-DSA-65 keygen',lambda:generate_keypair('ML-DSA-65'))
    add('ML-DSA-65 sign',lambda:sign(sk,msg))
    add('ML-DSA-65 verify',lambda:verify(pk,msg,sig))
    add('ML-KEM-768 keygen',lambda:generate_keypair('ML-KEM-768'))
    add('ML-KEM-768 encapsulate',lambda:encapsulate(kp))
    add('ML-KEM-768 decapsulate',lambda:decapsulate(kk,ct))
    server=AuthServer();a=Device.create('wearable-A');b=Device.create('wearable-B')
    server.register(a);server.register(b)
    add('PQC authenticated handshake',lambda:handshake(a,b,server))
    with (out/'benchmark.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=records[0].keys());w.writeheader();w.writerows(records)
    metadata={'openssl':subprocess.check_output(['openssl','version'],text=True).strip(),
              'python':platform.python_version(),'platform':platform.platform(),
              'repeats':repeats,'key_sizes_bytes':{'mldsa_public_pem':len(pk),'mldsa_private_pem':len(sk),
              'mldsa_signature':len(sig),'mlkem_public_pem':len(kp),'mlkem_private_pem':len(kk),
              'mlkem_ciphertext':len(ct),'mlkem_shared_secret':len(ss)}}
    (out/'metadata.json').write_text(json.dumps(metadata,indent=2))
    return records

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--repeats',type=int,default=10);p.add_argument('--output',default='results')
    args=p.parse_args()
    for row in run_benchmark(args.repeats,args.output):
        print(f"{row['operation']}: median {row['median_ms']:.3f} ms")
