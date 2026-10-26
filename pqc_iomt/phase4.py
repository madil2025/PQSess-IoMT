"""Phase 4: session-key renewal with time-bound epochs and explicit security tests.
Research simulation: two endpoints in one process; no sockets, packet loss or formal proof.
"""
from __future__ import annotations
import argparse, csv, hashlib, hmac, json, math, os, platform, statistics, subprocess, time
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .phase2 import Identity, run_handshake

DOMAIN=b'PQC-IOMT-SESSION-PHASE4-v1'
def enc(x): return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def derive(secret, salt, label):
    return HKDF(algorithm=hashes.SHA384(),length=32,salt=hashlib.sha384(salt).digest(),info=DOMAIN+b'|'+label).derive(secret)
def mac(key, label, data): return hmac.digest(key,DOMAIN+b'|'+label+b'|'+data,'sha384')

class SessionManager:
    """Single client/server experimental model; server and client secrets held separately."""
    def __init__(self, suite='pqc', lifetime=120, epoch_seconds=30):
        if suite not in ('pqc','hybrid'): raise ValueError('unsupported suite')
        if lifetime<1 or epoch_seconds<1: raise ValueError('invalid policy')
        self.suite=suite; self.lifetime=lifetime; self.epoch_seconds=epoch_seconds
        self.client=Identity('wearable-A',True); self.server=Identity('auth-server-B',True)
        self.state=None; self.revoked=set(); self.used=set()
    def full(self, now=None):
        now=int(time.time()) if now is None else int(now)
        r=run_handshake(self.suite,self.client,self.server)
        sid=os.urandom(16).hex()
        secret=derive(r['session_key'],r['transcript'],b'initial-chain')
        self.state={'sid':sid,'client_secret':secret,'server_secret':secret,'counter':0,
                    'issued':now,'expires':now+self.lifetime,'epoch':now//self.epoch_seconds}
        return {'mode':'full','duration_ms':r['duration_ms'],'handshake_bytes':r['handshake_bytes'],
                'session_key':derive(secret,sid.encode(),b'traffic')}
    def revoke(self):
        if self.state: self.revoked.add(self.state['sid'])
    def renew(self,now=None,client_nonce=None,alter_client_proof=False,alter_server_proof=False):
        start=time.perf_counter_ns()
        now=int(time.time()) if now is None else int(now)
        s=self.state
        if s is None: raise ValueError('full authentication required')
        if s['sid'] in self.revoked: raise ValueError('revoked session')
        if not (s['issued']<=now<s['expires']): raise ValueError('expired session')
        epoch=now//self.epoch_seconds
        # Each renewal is bound to its session ID, epoch, monotonic counter and both nonces.
        nonce_c=os.urandom(32) if client_nonce is None else client_nonce
        if len(nonce_c)!=32: raise ValueError('invalid nonce')
        req=enc({'v':1,'sid':s['sid'],'suite':self.suite,'epoch':epoch,
                 'counter':s['counter']+1,'nonce_c':nonce_c.hex(),
                 'client':self.client.name,'server':self.server.name})
        proof_c=mac(s['client_secret'],b'client',req)
        if alter_client_proof: proof_c=bytes([proof_c[0]^1])+proof_c[1:]
        if not hmac.compare_digest(proof_c,mac(s['server_secret'],b'client',req)):
            raise ValueError('client proof invalid')
        replay=(s['sid'],nonce_c)
        if replay in self.used: raise ValueError('replay detected')
        nonce_s=os.urandom(32)
        resp=enc({'v':1,'sid':s['sid'],'epoch':epoch,'counter':s['counter']+1,
                  'nonce_s':nonce_s.hex()})
        transcript=hashlib.sha384(req+proof_c+resp).digest()
        new_server=derive(s['server_secret'],transcript,b'chain-next')
        new_client=derive(s['client_secret'],transcript,b'chain-next')
        proof_s=mac(new_server,b'server',transcript)
        if alter_server_proof: proof_s=bytes([proof_s[0]^1])+proof_s[1:]
        if not hmac.compare_digest(proof_s,mac(new_client,b'server',transcript)):
            raise ValueError('server proof invalid')
        # Explicit client acknowledgement. No state is changed until all proofs pass.
        ack=mac(new_client,b'ack',transcript)
        if not hmac.compare_digest(ack,mac(new_server,b'ack',transcript)):
            raise ValueError('client acknowledgement invalid')
        self.used.add(replay)
        s['client_secret']=new_client;s['server_secret']=new_server
        s['counter']+=1;s['epoch']=epoch
        return {'mode':'renew','duration_ms':(time.perf_counter_ns()-start)/1e6,
                'handshake_bytes':len(req)+len(proof_c)+len(resp)+len(proof_s)+len(ack),
                'session_key':derive(new_client,transcript,b'traffic')}
    def connect(self,now=None):
        now=int(time.time()) if now is None else int(now)
        s=self.state
        if s is None or s['sid'] in self.revoked or now>=s['expires'] or now<s['issued']:
            return self.full(now)
        return self.renew(now)

def pct(v,q):
    a=sorted(v);return a[max(0,math.ceil(len(a)*q)-1)]
def benchmark(repeats=100,sessions=20,interval=5,lifetime=120,warmup=3,output='results/phase4'):
    if repeats<2 or sessions<2 or interval<1 or lifetime<1 or warmup<0: raise ValueError('invalid parameters')
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    rows=[]
    # Per workload all methods receive the same schedule. Setup costs are INCLUDED.
    for suite in ('pqc','hybrid'):
        for policy in ('always_full','session_renewal'):
            for trial in range(repeats+warmup):
                mgr=SessionManager(suite,lifetime=lifetime)
                durations=[];sizes=[];full_count=0
                start_time=1_700_000_000
                for index in range(sessions):
                    now=start_time+index*interval
                    result=mgr.full(now) if policy=='always_full' else mgr.connect(now)
                    durations.append(result['duration_ms']);sizes.append(result['handshake_bytes'])
                    full_count+=result['mode']=='full'
                if trial>=warmup:
                    rows.append({'suite':suite,'policy':policy,'trial':trial-warmup+1,
                       'sessions':sessions,'full_count':full_count,
                       'total_ms':round(sum(durations),6),'total_bytes':sum(sizes),
                       'mean_session_ms':round(statistics.mean(durations),6)})
    with (out/'trials.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    summary=[]
    for suite in ('pqc','hybrid'):
        for policy in ('always_full','session_renewal'):
            subset=[r for r in rows if r['suite']==suite and r['policy']==policy]
            t=[r['total_ms'] for r in subset]
            summary.append({'suite':suite,'policy':policy,'repeats':repeats,'sessions':sessions,
                'median_total_ms':round(statistics.median(t),6),
                'mean_total_ms':round(statistics.mean(t),6),
                'p95_total_ms':round(pct(t,.95),6),
                'mean_total_bytes':round(statistics.mean(r['total_bytes'] for r in subset),1),
                'mean_full_handshakes':round(statistics.mean(r['full_count'] for r in subset),2)})
    with (out/'summary.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=summary[0]);w.writeheader();w.writerows(summary)
    (out/'environment.json').write_text(json.dumps({'python':platform.python_version(),
        'platform':platform.platform(),'openssl':subprocess.check_output(['openssl','version'],text=True).strip(),
        'repeats':repeats,'sessions_per_trial':sessions,'interval_seconds':interval,'lifetime_seconds':lifetime,
        'limitations':['In-process simulated endpoints; no real network delay or energy measurement',
          'PQC uses OpenSSL CLI subprocesses; renewal uses in-process HMAC/HKDF',
          'Renewal uses prior shared state and does not independently recover from PSK compromise',
          'State commit assumes reliable delivery of final acknowledgement; real protocol needs retransmission and crash recovery',
          'No formal proof, secure storage or side-channel assessment','Not production-ready']},indent=2))
    return summary
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--repeats',type=int,default=100);p.add_argument('--sessions',type=int,default=20)
    p.add_argument('--interval',type=int,default=5);p.add_argument('--lifetime',type=int,default=120)
    p.add_argument('--warmup',type=int,default=3);p.add_argument('--output',default='results/phase4')
    a=p.parse_args()
    for r in benchmark(a.repeats,a.sessions,a.interval,a.lifetime,a.warmup,a.output):print(r)
