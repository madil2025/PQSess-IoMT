"""Phase 7: validated discrete-event gateway model and bounded compromise experiments.

All network quantities are SYNTHETIC. Service times use Phase 5 calibrated
costs. Full authentication is an independent, authenticated KEM exchange.
"""
from __future__ import annotations
import argparse,csv,heapq,json,math,random,statistics,time
from pathlib import Path
from .phase6 import load_costs
from .phase5 import TimeAwareSessionManager

POLICIES=("always_full","session_renewal","time_aware","periodic_matched")

def percentile(a,q):
    s=sorted(a);return s[max(0,math.ceil(len(s)*q)-1)]

def plan_modes(sessions,interval,lifetime,policy,max_renewals=8,max_age=60):
    """Same per-device schedule for each policy. Periodic_matched is an
    explicit periodic reauthentication comparator to time_aware.
    """
    if policy not in POLICIES:raise ValueError('invalid policy')
    period=min(max_renewals+1,max(1,math.ceil(max_age/interval)))
    modes=[];last_full=None
    for j in range(sessions):
        age=j*interval-(last_full if last_full is not None else -1e100)
        if policy=='always_full':is_full=True
        elif last_full is None or age>=lifetime:is_full=True
        elif policy in ('time_aware','periodic_matched') and age>=period*interval-1e-9:is_full=True
        else:is_full=False
        if is_full:last_full=j*interval
        modes.append('full' if is_full else 'renew')
    return modes

def simulate(devices=100,sessions=20,interval=5,lifetime=120,policy='session_renewal',
             suite='pqc',loss=0,one_way_ms=10,bandwidth_kbps=1000,
             gateway_workers=4,seed=42,costs=None,max_renewals=8,max_age=60,
             max_attempts=3):
    if not (1<=devices<=10000 and 1<=sessions<=1000 and interval>0 and lifetime>0
            and 0<=loss<1 and one_way_ms>=0 and bandwidth_kbps>0
            and 1<=gateway_workers<=1000 and 1<=max_attempts<=20):
        raise ValueError('invalid parameters')
    if suite not in ('pqc','hybrid'):raise ValueError('invalid suite')
    c=(costs or load_costs())[suite]
    rng=random.Random(seed)
    modes=plan_modes(sessions,interval,lifetime,policy,max_renewals,max_age)
    # Event ordering is chronological by arrival, not device-loop iteration.
    # Every request arrives once; each attempt occupies one worker for service
    # and modeled network delay. Retry attempts are local to the request.
    # Queueing is approximated by an FCFS heap of worker-availability times.
    requests=[]
    for j in range(sessions):
        for device in range(devices):
            arrival=j*interval*1000+device*interval*1000/devices
            requests.append((arrival,j,device))
    requests.sort()
    workers=[0.0]*gateway_workers;heapq.heapify(workers)
    latencies=[];waits=[];service=[];network=[];wires=0;failed=0;attempts=0
    completed=0;max_finish=0.0;busy_total=0.0
    for arrival,j,device in requests:
        mode=modes[j]
        size=c['full_bytes'] if mode=='full' else c['renew_bytes']
        cpu=c['full_ms'] if mode=='full' else c['renew_ms']
        avail=heapq.heappop(workers)
        begin=max(arrival,avail)
        wait=begin-arrival
        elapsed=0.0;net=0.0;cpu_total=0.0;ok=False
        for attempt in range(max_attempts):
            attempts+=1;wires+=size
            # Explicit separation: CPU service, propagation/serialization,
            # and retry penalty. Worker occupancy includes all of these.
            transmission=2*one_way_ms+8*size/bandwidth_kbps
            elapsed+=cpu+transmission;net+=transmission;cpu_total+=cpu
            if rng.random()>=loss and rng.random()>=loss:
                ok=True;break
            elapsed+=2*one_way_ms;net+=2*one_way_ms
        finish=begin+elapsed
        heapq.heappush(workers,finish)
        busy_total+=elapsed;max_finish=max(max_finish,finish)
        if not ok:failed+=1
        else:completed+=1
        latencies.append(finish-arrival);waits.append(wait)
        service.append(cpu_total);network.append(net)
    makespan=max_finish-requests[0][0]
    return dict(devices=devices,workers=gateway_workers,loss=loss,suite=suite,
        policy=policy,sessions=sessions,requests=len(requests),
        full_count=modes.count('full')*devices,
        renew_count=modes.count('renew')*devices,
        mean_latency_ms=statistics.mean(latencies),
        p95_latency_ms=percentile(latencies,.95),
        mean_queue_ms=statistics.mean(waits),
        p95_queue_ms=percentile(waits,.95),
        mean_crypto_service_ms=statistics.mean(service),
        mean_network_ms=statistics.mean(network),
        worker_occupancy_ratio=busy_total/(makespan*gateway_workers),
        throughput_success_per_s=completed/(makespan/1000),
        total_wire_bytes=wires,failed_requests=failed,attempts=attempts,
        makespan_ms=makespan)

def compromise_checks(suite):
    """Explicitly scoped exposure experiment: attacker learns an old chain
    secret, then loses access. A new full authenticated KEM replaces the chain.
    Does not model attacker control of endpoint or authentication private keys.
    """
    m=TimeAwareSessionManager(suite=suite,lifetime=120)
    first=m.full(1000)
    compromised=m.state['client_secret']
    before=m.renew(1001)
    assert compromised != m.state['client_secret']
    # Possession of the old chain secret is treated as compromised; renewal
    # cannot be claimed to recover secrecy against an adversary with state.
    # A full handshake with uncompromised identity credentials creates an
    # independent fresh chain, so the old secret is not equal to new chain.
    rekey=m.full(1002)
    new=m.state['client_secret']
    assert new!=compromised and rekey['session_key']!=first['session_key']
    return dict(suite=suite,old_secret_exposed=True,
        renewal_recovery='NOT ESTABLISHED',
        fresh_authenticated_kem_rekey='NEW INDEPENDENT SECRET ESTABLISHED',
        adversary_model='Old chain secret exposed once; no continuing endpoint access; identity signing keys not compromised',
        formal_post_compromise_security='NOT ESTABLISHED',
        replay_after_crash='NOT ESTABLISHED')

def run(output='results/phase7',devices=(100,200,300,400,500),workers=(1,2,4,8,16),
        repeats=10,sessions=20,interval=5,lifetime=120,loss=0,
        one_way_ms=10,bandwidth_kbps=1000,summary_csv=None):
    if repeats<1 or not devices or not workers:raise ValueError('invalid sweep')
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    costs=load_costs(summary_csv)
    rows=[]
    for n in devices:
        for w in workers:
            for suite in ('pqc','hybrid'):
                for policy in POLICIES:
                    for trial in range(repeats):
                        r=simulate(n,sessions,interval,lifetime,policy,suite,loss,
                                   one_way_ms,bandwidth_kbps,w,seed=42+trial,costs=costs)
                        r['trial']=trial+1;rows.append(r)
    with (out/'trials.csv').open('w',newline='') as f:
        wr=csv.DictWriter(f,fieldnames=list(rows[0]));wr.writeheader();wr.writerows(rows)
    metrics=('mean_latency_ms','p95_latency_ms','mean_queue_ms','p95_queue_ms',
             'mean_crypto_service_ms','mean_network_ms','worker_occupancy_ratio',
             'throughput_success_per_s','total_wire_bytes','failed_requests','makespan_ms')
    summary=[]
    for n in devices:
        for w in workers:
            for suite in ('pqc','hybrid'):
                for policy in POLICIES:
                    g=[r for r in rows if r['devices']==n and r['workers']==w and r['suite']==suite and r['policy']==policy]
                    entry=dict(devices=n,workers=w,suite=suite,policy=policy,loss=loss,repeats=repeats,
                               requests=g[0]['requests'],full_count=g[0]['full_count'])
                    entry.update({k:round(statistics.mean(r[k] for r in g),5) for k in metrics})
                    summary.append(entry)
    with (out/'summary.csv').open('w',newline='') as f:
        wr=csv.DictWriter(f,fieldnames=list(summary[0]));wr.writeheader();wr.writerows(summary)
    recovery={s:compromise_checks(s) for s in ('pqc','hybrid')}
    (out/'recovery_checks.json').write_text(json.dumps(recovery,indent=2))
    (out/'metadata.json').write_text(json.dumps(dict(model='synthetic FCFS gateway model; NOT measured network',
        costs=costs,devices=list(devices),workers=list(workers),repeats=repeats,
        sessions=sessions,interval_s=interval,lifetime_s=lifetime,loss=loss,
        one_way_ms=one_way_ms,bandwidth_kbps=bandwidth_kbps,
        caveats=['Worker occupancy includes synthetic network wait and is not CPU utilization',
        'Retries are modeled inside the same request worker; no separate retry queue',
        'Failed authentication requests do not alter future session schedules',
        'No device-specific session state in network simulator; modes from deterministic policy',
        'The periodic_matched comparator intentionally matches time_aware reauthentication cadence',
        'In-process recovery experiment does not establish post-compromise security',
        'Cryptographic costs calibrated from Phase 5 wall-clock measurements; no hardware energy data'],
        created_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())),indent=2))
    return summary,recovery

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--devices',type=int,nargs='+',default=[100,200,300,400,500])
    p.add_argument('--workers',type=int,nargs='+',default=[1,2,4,8,16])
    p.add_argument('--repeats',type=int,default=10)
    p.add_argument('--sessions',type=int,default=20)
    p.add_argument('--interval',type=float,default=5)
    p.add_argument('--lifetime',type=float,default=120)
    p.add_argument('--loss',type=float,default=0)
    p.add_argument('--one-way-ms',type=float,default=10)
    p.add_argument('--bandwidth-kbps',type=float,default=1000)
    p.add_argument('--summary-csv',default=None)
    p.add_argument('--output',default='results/phase7')
    a=p.parse_args()
    s,r=run(a.output,a.devices,a.workers,a.repeats,a.sessions,a.interval,
            a.lifetime,a.loss,a.one_way_ms,a.bandwidth_kbps,a.summary_csv)
    print('Completed',len(s),'configurations. Summary:',a.output+'/summary.csv')
    print('Recovery checks:',json.dumps(r,indent=2))
if __name__=='__main__':main()
