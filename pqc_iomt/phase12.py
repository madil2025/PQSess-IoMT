"""Phase 12: causal discrete-event gateway with completion-time commits.

Synthetic policy-level security, measured-in-Phase-5 cost inputs; cryptographic
execution is validated separately using real SessionManager calls.
"""
from __future__ import annotations
import argparse,csv,heapq,json,math,statistics
from pathlib import Path
from .phase10 import make_trace,read_trace,write_trace,trace_hash
from .phase6 import load_costs
from .phase8 import decide,POLICIES
from .phase11 import bootstrap_ci,real_protocol_conformance

def evaluate(rows,policy,suite,workers,costs,sensitivity=.8,false_alert_rate=.02,
             lifetime=120,max_renewals=8,max_age=60,one_way_ms=10,bandwidth_kbps=1000,
             log_requests=False):
    if policy not in POLICIES or suite not in costs or workers<1 or lifetime<=0 or max_renewals<1 or max_age<=0 or bandwidth_kbps<=0 or one_way_ms<0 or not (0<=sensitivity<=1 and 0<=false_alert_rate<=1):
        raise ValueError('invalid parameters')
    # All events ordered by (time, priority, serial): completion before arrivals at equal time.
    events=[];seq=0
    for r in rows:
        heapq.heappush(events,(float(r['arrival_ms']),1,seq,'arrival',r));seq+=1
    state={};waiting=[];idle=list(range(workers));heapq.heapify(idle)
    logs=[];lat=[];waits=[];busy=0.;wire=0.;full=renew=reject=0
    compromised=comp_renew=0;unnecessary=0;recovery=[];pending={};last_finish=0.
    # Device serialization prevents overlapping transactions against a mutable session.
    device_busy=set();device_waiting={};active=0;max_active=0
    def start_ready(t):
        nonlocal seq,busy,active,max_active
        while idle and waiting:
            _,_,job=heapq.heappop(waiting)
            worker=heapq.heappop(idle);job['worker']=worker
            job['start_ms']=t;job['queue_ms']=t-job['ready_ms']
            cpu=job['crypto_ms'];busy+=cpu;active+=1;max_active=max(max_active,active)
            heapq.heappush(events,(t+cpu,0,seq,'cpu_done',job));seq+=1
    def admit(r,t):
        nonlocal seq,full,renew,reject,unnecessary,wire
        d=int(r['device']);j=int(r['session']);arrival=float(r['arrival_ms']);now=t/1000
        st=state.setdefault(d,dict(last_full=None,renewals=0,compromised=False,exposure_seen=False))
        attacked=bool(int(r['attacked']));revoked=bool(int(r['revoked']))
        if attacked and not st['exposure_seen']:
            st['exposure_seen']=True;st['compromised']=True;pending[d]=t
        alert=float(r['risk_score'])<(sensitivity if attacked else false_alert_rate)
        age=math.inf if st['last_full'] is None else now-st['last_full']
        mode=decide(policy,j,age,st['renewals'],alert,revoked,lifetime,max_renewals,max_age)
        if mode=='reject':
            reject+=1
            if d in pending:recovery.append((t-pending.pop(d))/1000)
            logs.append(dict(device=d,session=j,mode=mode,arrival_ms=arrival,ready_ms=t,queue_ms=0.,crypto_ms=0.,network_ms=0.,latency_ms='',worker='',commit_ms='',attacked=int(attacked),compromised_at_commit=''))
            return False
        if mode=='full':
            full+=1
            if not attacked and alert and st['last_full'] is not None and age<max_age and st['renewals']<max_renewals:unnecessary+=1
        else:renew+=1
        c=costs[suite];cpu=float(c[mode+'_ms']);size=float(c[mode+'_bytes']);wire+=size
        net=2*one_way_ms+8*size/bandwidth_kbps
        job=dict(device=d,session=j,mode=mode,arrival_ms=arrival,ready_ms=t,crypto_ms=cpu,network_ms=net,attacked=int(attacked),alert=int(alert))
        heapq.heappush(waiting,(t,seq,job));seq+=1
        device_busy.add(d)
        return True
    def release_device(d,t):
        # A rejected queued request does not reserve the device. Drain further
        # queued requests until one is admitted or the backlog is exhausted.
        while device_waiting.get(d) and d not in device_busy:
            next_r=device_waiting[d].pop(0)
            if not device_waiting[d]:del device_waiting[d]
            admit(next_r,t)
    while events or waiting:
        if not events:
            raise AssertionError('pending jobs with no completion event')
        t,_,_,kind,obj=heapq.heappop(events)
        if kind=='arrival':
            d=int(obj['device'])
            if d in device_busy:
                device_waiting.setdefault(d,[]).append(obj)
            else:
                if not admit(obj,t):release_device(d,t)
        elif kind=='cpu_done':
            active-=1
            heapq.heappush(idle,obj['worker'])
            heapq.heappush(events,(t+obj['network_ms'],0,seq,'commit',obj));seq+=1
        elif kind=='commit':
            d=obj['device'];st=state[d];mode=obj['mode'];attacked=bool(obj['attacked'])
            # Only successful completion changes the session chain.
            if attacked:compromised+=1
            if mode=='full':
                st['last_full']=t/1000;st['renewals']=0
                if st['compromised']:
                    st['compromised']=False
                    if d in pending:recovery.append((t-pending.pop(d))/1000)
            else:
                st['renewals']+=1
                if attacked and st['compromised']:comp_renew+=1
            latency=t-obj['arrival_ms'];queue=obj['queue_ms']
            # Queue metric includes waiting for prior requests of the same device.
            queue_total=obj['start_ms']-obj['arrival_ms']
            if abs(latency-(queue_total+obj['crypto_ms']+obj['network_ms']))>1e-5:raise AssertionError('latency mismatch')
            lat.append(latency);waits.append(queue_total);last_finish=max(last_finish,t)
            logs.append(dict(device=d,session=obj['session'],mode=mode,arrival_ms=obj['arrival_ms'],ready_ms=obj['ready_ms'],queue_ms=queue_total,crypto_ms=obj['crypto_ms'],network_ms=obj['network_ms'],latency_ms=latency,worker=obj['worker'],commit_ms=t,attacked=int(attacked),compromised_at_commit=int(st['compromised'])))
            device_busy.remove(d)
            release_device(d,t)
        else:raise AssertionError('invalid event')
        start_ready(t)
    if full+renew+reject!=len(rows) or len(lat)!=full+renew or active or device_busy:raise AssertionError('accounting failure')
    first=min((float(r['arrival_ms']) for r in rows),default=0)
    span=max(0,last_finish-first)
    result=dict(devices=len({int(r['device']) for r in rows}),suite=suite,policy=policy,workers=workers,
      requests=len(rows),completed=len(lat),full_count=full,renew_count=renew,reject_count=reject,
      mean_latency_ms=statistics.mean(lat) if lat else None,p95_latency_ms=sorted(lat)[math.ceil(.95*len(lat))-1] if lat else None,
      mean_queue_ms=statistics.mean(waits) if waits else None,worker_cpu_utilization=busy/(workers*span) if span else None,
      max_concurrent_cpu=max_active,wire_bytes=wire,compromised_requests=compromised,
      compromised_renewal_accepts=comp_renew,compromised_renewal_accept_rate=comp_renew/compromised if compromised else 0.,
      unnecessary_alert_full=unnecessary,mean_recovery_delay_s=statistics.mean(recovery) if recovery else None,trace_hash=trace_hash(rows))
    return result,logs

def run(output='results/phase12',trace_csv=None,devices=(100,500),repeats=100,sessions=20,interval=5,
        workers=(4,8,16),sensitivity=.8,false_alert_rate=.02,attack_rate=.15,lifetime=120,
        max_renewals=8,max_age=60,summary_csv=None,protocol_checks=False,request_log=False,bootstrap_iterations=1000):
    if repeats<1 or not devices or not workers:raise ValueError('invalid sweep')
    out=Path(output);out.mkdir(parents=True,exist_ok=True);costs=load_costs(summary_csv)
    external=read_trace(trace_csv) if trace_csv else None
    if external is not None:devices=[len({int(r['device']) for r in external})];repeats=1
    trials=[];manifest=[]
    for n in devices:
      for rep in range(repeats):
        trace=external if external is not None else make_trace(n,sessions,interval,2026+rep,attack_rate)
        path=out/'traces'/f'n{n}_r{rep+1}.csv';write_trace(path,trace)
        manifest.append(dict(path=str(path),sha256=trace_hash(trace),devices=n,trial=rep+1))
        for w in workers:
          for suite in ('pqc','hybrid'):
            for policy in POLICIES:
              r,log=evaluate(trace,policy,suite,w,costs,sensitivity,false_alert_rate,lifetime,max_renewals,max_age,log_requests=request_log)
              r.update(trial=rep+1,sensitivity=sensitivity,false_alert_rate=false_alert_rate)
              trials.append(r)
              if request_log:
                lp=out/'request_logs'/f'n{n}_r{rep+1}_w{w}_{suite}_{policy}.csv';lp.parent.mkdir(parents=True,exist_ok=True)
                with lp.open('w',newline='') as f:
                  writer=csv.DictWriter(f,fieldnames=list(log[0]));writer.writeheader();writer.writerows(log)
    with (out/'trials.csv').open('w',newline='') as f:
      writer=csv.DictWriter(f,fieldnames=list(trials[0]));writer.writeheader();writer.writerows(trials)
    lookup={(r['devices'],r['workers'],r['suite'],r['trial'],r['policy']):r for r in trials}
    comparisons=[]
    for n in devices:
      for w in workers:
        for suite in ('pqc','hybrid'):
          for target in ('session_renewal','risk_adaptive','always_full'):
            pairs=[]
            for rep in range(1,repeats+1):
              b=lookup[(n,w,suite,rep,'periodic_matched')];a=lookup[(n,w,suite,rep,target)]
              if b['trace_hash']!=a['trace_hash']:raise AssertionError('trace mismatch')
              pairs.append((b,a))
            for metric in ('mean_latency_ms','mean_queue_ms','compromised_renewal_accept_rate','full_count','wire_bytes','reject_count'):
              diffs=[a[metric]-b[metric] for b,a in pairs if a[metric] is not None and b[metric] is not None]
              lo,hi=bootstrap_ci(diffs,iterations=bootstrap_iterations)
              comparisons.append(dict(devices=n,workers=w,suite=suite,baseline='periodic_matched',comparison=target,
                metric=metric,paired_trials=len(diffs),mean_difference=statistics.mean(diffs) if diffs else None,
                ci95_low=lo,ci95_high=hi,ci_method='paired percentile bootstrap'))
    with (out/'paired_comparisons.csv').open('w',newline='') as f:
      writer=csv.DictWriter(f,fieldnames=list(comparisons[0]));writer.writeheader();writer.writerows(comparisons)
    (out/'trace_manifest.json').write_text(json.dumps(manifest,indent=2))
    if protocol_checks:(out/'protocol_conformance.json').write_text(json.dumps({s:real_protocol_conformance(s) for s in ('pqc','hybrid')},indent=2))
    (out/'metadata.json').write_text(json.dumps(dict(model='causal discrete-event CPU gateway, serialized per-device sessions',
      trace_source='external, provenance unverified' if trace_csv else 'seeded synthetic',
      limitations=['Simulated policy actions do not execute real KEM on each gateway request',
      'Actual in-process cryptographic conformance is separate and only tests short traces',
      'Synthetic alerts and one-time session exposure; no trained IDS or formal PCS',
      'Network delay does not occupy gateway CPU; rejection cost assumed zero',
      'Phase 5 calibration includes subprocess overhead and is not a hardware benchmark',
      'Bootstrap intervals describe variation across synthetic traces only'],costs=costs),indent=2))
    return comparisons

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',default='results/phase12');p.add_argument('--trace-csv')
    p.add_argument('--devices',nargs='+',type=int,default=[100,500]);p.add_argument('--repeats',type=int,default=100)
    p.add_argument('--sessions',type=int,default=20);p.add_argument('--interval',type=float,default=5)
    p.add_argument('--workers',nargs='+',type=int,default=[4,8,16]);p.add_argument('--sensitivity',type=float,default=.8)
    p.add_argument('--false-alert-rate',type=float,default=.02);p.add_argument('--attack-rate',type=float,default=.15)
    p.add_argument('--lifetime',type=float,default=120);p.add_argument('--max-renewals',type=int,default=8)
    p.add_argument('--max-age',type=float,default=60);p.add_argument('--summary-csv')
    p.add_argument('--protocol-checks',action='store_true');p.add_argument('--request-log',action='store_true')
    p.add_argument('--bootstrap-iterations',type=int,default=1000)
    a=p.parse_args()
    results=run(a.output,a.trace_csv,a.devices,a.repeats,a.sessions,a.interval,a.workers,a.sensitivity,
      a.false_alert_rate,a.attack_rate,a.lifetime,a.max_renewals,a.max_age,a.summary_csv,
      a.protocol_checks,a.request_log,a.bootstrap_iterations)
    print(f'Completed {len(results)} paired comparisons: {a.output}/paired_comparisons.csv')
    if a.protocol_checks:print(f'Protocol conformance: {a.output}/protocol_conformance.json')
if __name__=='__main__':main()
