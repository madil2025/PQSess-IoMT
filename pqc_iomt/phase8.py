"""Phase 8: risk-adaptive authentication *policy simulation*.

Synthetic ground-truth events and imperfect alerts. No actual attacks are
launched against the cryptographic protocol. A simulated successful full
reauthentication clears a transient compromise only under an explicit
attacker-departure assumption. A revoked identity is always rejected.
"""
from __future__ import annotations
import argparse,csv,heapq,json,math,random,statistics
from pathlib import Path
from .phase6 import load_costs

POLICIES=('always_full','session_renewal','periodic_matched','risk_adaptive')

def p95(xs):
    return sorted(xs)[max(0,math.ceil(.95*len(xs))-1)]

def make_workload(devices,sessions,interval,seed,attack_rate,false_alert_rate,alert_sensitivity):
    if not (0<=attack_rate<=1 and 0<=false_alert_rate<=1 and 0<=alert_sensitivity<=1):
        raise ValueError('probabilities must be between 0 and 1')
    rng=random.Random(seed); workload=[]
    for d in range(devices):
        attacked=rng.random()<attack_rate
        attack_start=rng.randrange(1,max(2,sessions-1)) if attacked else None
        revoked=attacked and rng.random()<0.08
        for j in range(sessions):
            active=attacked and j>=attack_start
            # Alert may be missed; benign devices may produce false alerts.
            alert=(rng.random()<alert_sensitivity) if active else (rng.random()<false_alert_rate)
            workload.append(dict(device=d,session=j,arrival_ms=(j*interval+d*interval/devices)*1000,
                                 attacked=active,alert=alert,revoked=revoked and active))
    return sorted(workload,key=lambda x:x['arrival_ms'])

def decide(policy,session,age,renewals,alert,revoked,lifetime,max_renewals,max_age):
    if revoked:return 'reject'
    if session==0 or age>=lifetime:return 'full'
    if policy=='always_full':return 'full'
    if policy=='session_renewal':return 'renew'
    if policy=='periodic_matched':
        return 'full' if renewals>=max_renewals or age>=max_age else 'renew'
    if policy=='risk_adaptive':
        return 'full' if alert or renewals>=max_renewals or age>=max_age else 'renew'
    raise ValueError('unknown policy')

def simulate(workload,policy,suite='pqc',workers=4,lifetime=120,max_renewals=8,
             max_age=60,one_way_ms=10,bandwidth_kbps=1000,costs=None):
    if policy not in POLICIES or workers<1 or lifetime<=0 or max_renewals<1 or max_age<=0:
        raise ValueError('invalid policy/configuration')
    c=(costs or load_costs())[suite]
    workers_heap=[0.]*workers;heapq.heapify(workers_heap)
    states={};latencies=[];waits=[];modes={'full':0,'renew':0,'reject':0}
    total_bytes=0;compromised_accepts=0;compromised_requests=0
    unnecessary_full=0;detected=0;recovery_delays=[];pending={}
    # Policy operates on per-device request timestamps, not wall clock.
    for e in workload:
        d=e['device'];j=e['session'];now=e['arrival_ms']/1000
        state=states.setdefault(d,dict(last_full=None,renewals=0,compromised=False,exposure_seen=False))
        if e['attacked'] and not state['exposure_seen']:
            state['exposure_seen']=True;state['compromised']=True;pending[d]=now
        age=math.inf if state['last_full'] is None else now-state['last_full']
        mode=decide(policy,j,age,state['renewals'],e['alert'],e['revoked'],lifetime,max_renewals,max_age)
        modes[mode]+=1
        if mode=='reject':
            if e['attacked'] and d in pending:
                detected+=1;recovery_delays.append(now-pending.pop(d))
            # This represents policy-level revocation, not cryptographic rejection timing.
            latencies.append(0.);waits.append(0.);continue
        if e['attacked']:compromised_requests+=1
        if mode=='full':
            if not e['attacked'] and e['alert'] and state['last_full'] is not None and age<max_age and state['renewals']<max_renewals:
                unnecessary_full+=1
            state['last_full']=now;state['renewals']=0
            # Attacker no longer has endpoint access, and identity keys remain secure.
            if state['compromised']:
                state['compromised']=False
                if d in pending:
                    detected+=1;recovery_delays.append(now-pending.pop(d))
        else:state['renewals']+=1
        # Exposure is assumed to recur on each attacked request only if not
        # already cleared; this is an optimistic one-time exposure model.
        if e['attacked'] and mode=='renew' and state['compromised']:
            compromised_accepts+=1
        size=c[mode+'_bytes'];cpu=c[mode+'_ms'];total_bytes+=size
        free=heapq.heappop(workers_heap);begin=max(free,e['arrival_ms'])
        wait=begin-e['arrival_ms'];finish=begin+cpu+2*one_way_ms+8*size/bandwidth_kbps
        heapq.heappush(workers_heap,finish)
        waits.append(wait);latencies.append(finish-e['arrival_ms'])
    return dict(policy=policy,suite=suite,devices=len(states),requests=len(workload),
        full_count=modes['full'],renew_count=modes['renew'],reject_count=modes['reject'],
        mean_latency_ms=statistics.mean(latencies),p95_latency_ms=p95(latencies),
        mean_queue_ms=statistics.mean(waits),wire_bytes=total_bytes,
        compromised_requests=compromised_requests,compromised_renewal_accepts=compromised_accepts,
        compromised_renewal_accept_rate=(compromised_accepts/compromised_requests if compromised_requests else 0.),
        unnecessary_alert_full=unnecessary_full,recovery_events=detected,
        mean_recovery_delay_s=(statistics.mean(recovery_delays) if recovery_delays else None))

def run(output='results/phase8',devices=(100,500),repeats=20,sessions=20,interval=5,
        workers=8,attack_rate=.15,false_alert_rate=.02,alert_sensitivity=.8,
        lifetime=120,max_renewals=8,max_age=60,summary_csv=None):
    if repeats<1 or sessions<3 or not devices or interval<=0:raise ValueError('invalid sweep')
    out=Path(output);out.mkdir(parents=True,exist_ok=True);costs=load_costs(summary_csv)
    rows=[]
    for n in devices:
        for rep in range(repeats):
            workload=make_workload(n,sessions,interval,seed=2026+rep,attack_rate=attack_rate,
                 false_alert_rate=false_alert_rate,alert_sensitivity=alert_sensitivity)
            for suite in ('pqc','hybrid'):
                for policy in POLICIES:
                    result=simulate(workload,policy,suite,workers,lifetime,max_renewals,max_age,costs=costs)
                    result['trial']=rep+1;rows.append(result)
    with (out/'trials.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    summary=[]
    metrics=[k for k in rows[0] if k not in ('policy','suite','devices','trial')]
    for n in devices:
        for suite in ('pqc','hybrid'):
            for policy in POLICIES:
                group=[r for r in rows if r['devices']==n and r['suite']==suite and r['policy']==policy]
                summary.append(dict(devices=n,suite=suite,policy=policy,repeats=repeats,**{
                    k:round(statistics.mean([r[k] for r in group if r[k] is not None]),5)
                    if any(r[k] is not None for r in group) else None for k in metrics}))
    with (out/'summary.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(summary[0]));w.writeheader();w.writerows(summary)
    (out/'metadata.json').write_text(json.dumps(dict(model='synthetic policy-level event evaluation',
        costs=costs,devices=list(devices),repeats=repeats,sessions=sessions,interval=interval,
        workers=workers,attack_rate=attack_rate,false_alert_rate=false_alert_rate,
        alert_sensitivity=alert_sensitivity,lifetime=lifetime,max_renewals=max_renewals,
        max_age=max_age,limitations=[
        'Risk alerts are synthetic and are not measured detector accuracy',
        'Attacker stops observing after a one-time compromise; private signing keys are uncompromised',
        'A full rekey is treated as clearing exposure; this is an assumption, not a security proof',
        'Compromised renewal acceptance is a policy proxy, not actual attacker impersonation success',
        'Rejection events are modeled with zero processing time and bytes',
        'No packet loss, retransmissions, or real network in this phase',
        'Queue model approximates workers holding CPU and network service together',
        'No persistent session state, cryptographic attack execution, or formal verification',
        'Policy alerts do not constitute independent evidence of malicious behavior',
        'The baseline uses the same fixed reauthentication limits but no risk-triggered early full handshake'
        ]),indent=2))
    return summary

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--devices',nargs='+',type=int,default=[100,500]);p.add_argument('--repeats',type=int,default=20)
    p.add_argument('--sessions',type=int,default=20);p.add_argument('--interval',type=float,default=5)
    p.add_argument('--workers',type=int,default=8);p.add_argument('--attack-rate',type=float,default=.15)
    p.add_argument('--false-alert-rate',type=float,default=.02);p.add_argument('--alert-sensitivity',type=float,default=.8)
    p.add_argument('--lifetime',type=float,default=120);p.add_argument('--max-renewals',type=int,default=8)
    p.add_argument('--max-age',type=float,default=60);p.add_argument('--summary-csv',default=None)
    p.add_argument('--output',default='results/phase8')
    a=p.parse_args();s=run(a.output,a.devices,a.repeats,a.sessions,a.interval,a.workers,
      a.attack_rate,a.false_alert_rate,a.alert_sensitivity,a.lifetime,a.max_renewals,a.max_age,a.summary_csv)
    print('Completed',len(s),'configurations. Summary:',a.output+'/summary.csv')
if __name__=='__main__':main()
