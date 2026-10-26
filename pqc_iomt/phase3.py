"""Phase 3 experimental resumption, gateway relay, and comparative benchmarks.
Research prototype only. Not a standardized PSK handshake or formal security proof.
"""
from __future__ import annotations
import argparse, csv, hashlib, hmac, json, math, os, platform, secrets, statistics, subprocess, time
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .phase2 import Identity, run_handshake

CONTEXT=b'PQC-IOMT-phase3-resumption-v1'

def kdf(psk, context, label):
    return HKDF(algorithm=hashes.SHA384(), length=32, salt=hashlib.sha384(context).digest(),info=CONTEXT+b'|'+label).derive(psk)

def encode(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()

class TicketAuthority:
    def __init__(self, lifetime=120, epoch_seconds=30):
        self.key=AESGCM.generate_key(bit_length=256)
        self.lifetime=lifetime
        self.epoch_seconds=epoch_seconds
        self.seen=set()
        self.revoked=set()
    def issue(self, suite, client, server, psk, now=None):
        now=int(time.time()) if now is None else int(now)
        tid=secrets.token_hex(16)
        data={'version':1,'suite':suite,'client':client,'server':server,'psk':psk.hex(),
              'issued':now,'expires':now+self.lifetime,'tid':tid}
        nonce=os.urandom(12)
        ticket=nonce+self._seal(nonce,encode(data))
        return ticket,tid
    def _seal(self,nonce,data):
        return AESGCM(self.key).encrypt(nonce,data,CONTEXT)
    def open(self,ticket):
        if len(ticket)<29: raise ValueError('invalid ticket')
        try: return json.loads(AESGCM(self.key).decrypt(ticket[:12],ticket[12:],CONTEXT))
        except Exception as exc: raise ValueError('invalid ticket') from exc
    def revoke(self,tid): self.revoked.add(tid)
    def resume(self,ticket,client,server,suite,psk,now=None,alter_proof=False,nonce_c=None):
        """Simulated two-party handshake, server-side ticket decryption and replay cache.
        PSK supplied to the client via prior authenticated full handshake; not sent on wire.
        """
        t0=time.perf_counter_ns()
        now=int(time.time()) if now is None else int(now)
        nonce_c=os.urandom(32) if nonce_c is None else nonce_c
        if len(nonce_c)!=32: raise ValueError('invalid client nonce')
        epoch=now//self.epoch_seconds
        request=encode({'v':1,'suite':suite,'client':client,'server':server,'epoch':epoch,
                        'nonce_c':nonce_c.hex(),'ticket':ticket.hex()})
        client_proof=hmac.digest(psk,CONTEXT+b'|client|'+request,'sha384')
        if alter_proof: client_proof=bytes([client_proof[0]^1])+client_proof[1:]
        record=self.open(ticket)
        if record['client']!=client or record['server']!=server or record['suite']!=suite:
            raise ValueError('ticket identity or suite mismatch')
        if now<record['issued'] or now>=record['expires']:
            raise ValueError('ticket expired or not yet valid')
        if record['tid'] in self.revoked: raise ValueError('revoked ticket')
        server_psk=bytes.fromhex(record['psk'])
        if not hmac.compare_digest(client_proof,hmac.digest(server_psk,CONTEXT+b'|client|'+request,'sha384')):
            raise ValueError('client authentication failed')
        replay_key=(record['tid'],nonce_c)
        if replay_key in self.seen: raise ValueError('replayed resumption request')
        nonce_s=os.urandom(32)
        response=encode({'v':1,'nonce_s':nonce_s.hex(),'epoch':epoch})
        transcript=hashlib.sha384(request+client_proof+response).digest()
        key_client=kdf(psk,transcript,b'session')
        key_server=kdf(server_psk,transcript,b'session')
        server_proof=hmac.digest(key_server,CONTEXT+b'|server|'+transcript,'sha384')
        expected=hmac.digest(key_client,CONTEXT+b'|server|'+transcript,'sha384')
        if not hmac.compare_digest(server_proof,expected): raise ValueError('server authentication failed')
        # Mark used only after both proofs succeed. Cache bounded by ticket lifetime in a real deployment.
        self.seen.add(replay_key)
        return {'duration_ms':(time.perf_counter_ns()-t0)/1e6,
                'handshake_bytes':len(request)+len(client_proof)+len(response)+len(server_proof),
                'session_key':key_client,'client_nonce':nonce_c,'epoch':epoch}

def setup(suite,authority):
    a=Identity('wearable-A',suite!='classical')
    b=Identity('gateway-B',suite!='classical')
    full=run_handshake(suite,a,b)
    psk=kdf(full['session_key'],hashlib.sha384(full['transcript']).digest(),b'resumption-psk')
    ticket,tid=authority.issue(suite,a.name,b.name,psk)
    return a,b,psk,ticket,tid,full

def gateway_relay(authority,ticket,client,server,suite,psk):
    """Trusted-for-availability opaque relay simulation, not network timing.
    The gateway forwards bytes and cannot decrypt the encrypted ticket or derive session keys.
    """
    return authority.resume(bytes(ticket),client,server,suite,psk)

def pct(values,q):
    v=sorted(values)
    return v[max(0,min(len(v)-1,math.ceil(q*len(v))-1))]

def benchmark(repeats=100,warmup=5,output='results/phase3'):
    if repeats<2 or warmup<0: raise ValueError('repeats >=2 and warmup >=0 required')
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    rows=[]
    configs=('full_pqc','pqc_resumption','hybrid_resumption','gateway_relay')
    for config in configs:
        suite='hybrid' if config=='hybrid_resumption' else 'pqc'
        authority=TicketAuthority()
        a,b,psk,ticket,tid,initial=setup(suite,authority)
        def run():
            if config=='full_pqc': return run_handshake('pqc',a,b)
            if config=='gateway_relay': return gateway_relay(authority,ticket,a.name,b.name,suite,psk)
            return authority.resume(ticket,a.name,b.name,suite,psk)
        for _ in range(warmup): run()
        for trial in range(repeats):
            r=run()
            rows.append({'configuration':config,'trial':trial+1,
                         'duration_ms':round(r['duration_ms'],6),'handshake_bytes':r['handshake_bytes']})
    with (out/'trials.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    summary=[]
    for config in configs:
        subset=[r for r in rows if r['configuration']==config]
        times=[r['duration_ms'] for r in subset]
        summary.append({'configuration':config,'repeats':repeats,
            'median_ms':round(statistics.median(times),6),'mean_ms':round(statistics.mean(times),6),
            'p95_ms':round(pct(times,.95),6),
            'mean_handshake_bytes':round(statistics.mean(r['handshake_bytes'] for r in subset),1)})
    with (out/'summary.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=summary[0]);w.writeheader();w.writerows(summary)
    (out/'environment.json').write_text(json.dumps({'python':platform.python_version(),
        'platform':platform.platform(),'openssl':subprocess.check_output(['openssl','version'],text=True).strip(),
        'repeats':repeats,'warmup':warmup,
        'limitations':['In-process simulation, no network or gateway hop delay','Full handshake uses OpenSSL subprocesses',
        'Resumption uses Python cryptography/HMAC','Ticket cache unbounded in prototype',
        'Resumption PSK compromise exposes resumption sessions; no fresh forward secrecy',
        'No energy or device-level memory measurements','Ticket bytes included in resumption request; initial full handshake and ticket issuance not amortized']},indent=2))
    return summary

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--repeats',type=int,default=100)
    parser.add_argument('--warmup',type=int,default=5)
    parser.add_argument('--output',default='results/phase3')
    args=parser.parse_args()
    for row in benchmark(args.repeats,args.warmup,args.output): print(row)
