"""Phase 10: paired trace replay and auditable synthetic FCFS gateway model.

NOT measured network, IDS performance, or an actual cryptographic handshake.
Attack labels and detector scores are trace inputs; synthetic traces are explicitly marked.
"""
from __future__ import annotations
import argparse,csv,hashlib,heapq,json,math,random,statistics
from pathlib import Path
from .phase6 import load_costs
from .phase8 import decide,POLICIES

FIELDS=('device','session','arrival_ms','attacked','revoked','risk_score')

def make_trace(devices,sessions,interval,seed=2026,attack_rate=.15):
    if devices<1 or sessions<2 or interval<=0 or not 0<=attack_rate<=1:raise ValueError('invalid trace parameters')
    rng=random.Random(seed);rows=[]
    for d in range(devices):
        attacked=rng.random()<attack_rate
        onset=rng.randrange(1,sessions) if attacked else None
        revoked=attacked and rng.random()<.08
        for j in range(sessions):
            active=bool(attacked and j>=onset)
            # Uniform scores permit sensitivity and false-positive rate sweeps
            # on an IDENTICAL underlying event trace.
            rows.append(dict(device=d,session=j,arrival_ms=round(1000*interval*(j+d/devices),6),
                attacked=int(active),revoked=int(bool(revoked and active)),risk_score=round(rng.random(),12)))
    return sorted(rows,key=lambda r:(float(r['arrival_ms']),int(r['device']),int(r['session'])))

def write_trace(path,rows):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows)

def read_trace(path):
    with Path(path).open(newline='') as f:
        reader=csv.DictReader(f)
        if not set(FIELDS)<=set(reader.fieldnames or []):raise ValueError('missing trace columns')
        rows=[]
        for r in reader:
            d=int(r['device']);j=int(r['session']);t=float(r['arrival_ms']);s=float(r['risk_score'])
            if d<0 or j<0 or not math.isfinite(t) or t<0 or not 0<=s<=1:raise ValueError('invalid trace value')
            if r['attacked'] not in ('0','1') or r['revoked'] not in ('0','1'):raise ValueError('invalid boolean')
            rows.append(dict(device=d,session=j,arrival_ms=t,attacked=int(r['attacked']),
                             revoked=int(r['revoked']),risk_score=s))
    rows.sort(key=lambda r:(r['arrival_ms'],r['device'],r['session']))
    if len({(r['device'],r['session']) for r in rows})!=len(rows):raise ValueError('duplicate device/session')
    return rows

def trace_hash(rows):
    normalized=[{k:r[k] for k in FIELDS} for r in rows]
    return hashlib.sha256(json.dumps(normalized,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def evaluate(rows,policy,suite,workers,costs,sensitivity=.8,false_alert_rate=.02,
             lifetime=120,max_renewals=8,max_age=60,one_way_ms=10,bandwidth_kbps=1000,
             log_requests=False):
    if policy not in POLICIES or suite not in costs or workers<1 or lifetime<=0 or max_age<=0 or max_renewals<1 or bandwidth_kbps<=0 or one_way_ms<0:raise ValueError('invalid config')
    if not 0<=sensitivity<=1 or not 0<=false_alert_rate<=1:raise ValueError('invalid alert rates')
    worker_heap=[(0.,i) for i in range(workers)];heapq.heapify(worker_heap)
    states={};logs=[];latencies=[];waits=[];cpu_total=0.;network_total=0.;wire_total=0.;busy_total=0.
    full=renew=reject=0;compromised_requests=compromised_renewal_accepts=unnecessary_full=0
    pending={};recovery_delays=[];completed=0;last_finish=0.;first_arrival=None
    for e in rows:
        d=int(e['device']);j=int(e['session']);arrival=float(e['arrival_ms']);now=arrival/1000
        if first_arrival is None:first_arrival=arrival
        st=states.setdefault(d,dict(last_full=None,renewals=0,compromised=False,exposure_seen=False))
        attacked=bool(int(e['attacked']));revoked=bool(int(e['revoked']))
        if attacked and not st['exposure_seen']:
            st['exposure_seen']=True;st['compromised']=True;pending[d]=now
        alert=(float(e['risk_score'])< (sensitivity if attacked else false_alert_rate))
        age=math.inf if st['last_full'] is None else now-st['last_full']
        mode=decide(policy,j,age,st['renewals'],alert,revoked,lifetime,max_renewals,max_age)
        if mode=='reject':
            reject+=1
            if d in pending:recovery_delays.append(now-pending.pop(d))
            # Rejected requests are excluded from successful-request latency,
            # but counted in request and rejection totals. No gateway rejection cost is modeled.
            if log_requests:logs.append(dict(device=d,session=j,arrival_ms=arrival,mode=mode,alert=int(alert),attacked=int(attacked),queue_ms=0,crypto_ms=0,network_ms=0,latency_ms='',bytes=0,worker=''))
            continue
        if attacked:compromised_requests+=1
        if mode=='full':
            full+=1
            if not attacked and alert and st['last_full'] is not None and age<max_age and st['renewals']<max_renewals:unnecessary_full+=1
            st['last_full']=now;st['renewals']=0
            if st['compromised']:
                st['compromised']=False
                if d in pending:recovery_delays.append(now-pending.pop(d))
        else:
            renew+=1;st['renewals']+=1
            if attacked and st['compromised']:compromised_renewal_accepts+=1
        c=costs[suite];size=float(c[mode+'_bytes']);cpu=float(c[mode+'_ms'])
        net=2*one_way_ms+8*size/bandwidth_kbps
        free,w=heapq.heappop(worker_heap);start=max(arrival,free);wait=start-arrival;finish=start+cpu+net
        heapq.heappush(worker_heap,(finish,w))
        latency=finish-arrival
        if abs(latency-(wait+cpu+net))>1e-5:raise AssertionError('latency accounting mismatch')
        latencies.append(latency);waits.append(wait);cpu_total+=cpu;network_total+=net;busy_total+=cpu+net;wire_total+=size;completed+=1;last_finish=max(last_finish,finish)
        if log_requests:logs.append(dict(device=d,session=j,arrival_ms=arrival,mode=mode,alert=int(alert),attacked=int(attacked),queue_ms=round(wait,6),crypto_ms=round(cpu,6),network_ms=round(net,6),latency_ms=round(latency,6),bytes=size,worker=w))
    makespan=max(0,last_finish-(first_arrival or 0))
    result=dict(policy=policy,suite=suite,devices=len(states),requests=len(rows),completed=completed,full_count=full,renew_count=renew,reject_count=reject,
      mean_latency_ms=statistics.mean(latencies) if latencies else None,
      p95_latency_ms=sorted(latencies)[max(0,math.ceil(.95*len(latencies))-1)] if latencies else None,
      mean_queue_ms=statistics.mean(waits) if waits else None,
      mean_crypto_ms=cpu_total/completed if completed else None,
      mean_network_ms=network_total/completed if completed else None,
      total_crypto_ms=cpu_total,total_network_ms=network_total,total_queue_ms=sum(waits),
      worker_busy_ms=busy_total,worker_utilization=busy_total/(workers*makespan) if makespan else None,
      throughput_success_per_s=completed*1000/makespan if makespan else None,
      wire_bytes=wire_total,compromised_requests=compromised_requests,
      compromised_renewal_accepts=compromised_renewal_accepts,
      compromised_renewal_accept_rate=compromised_renewal_accepts/compromised_requests if compromised_requests else 0.,
      unnecessary_alert_full=unnecessary_full,mean_recovery_delay_s=statistics.mean(recovery_delays) if recovery_delays else None,
      trace_hash=trace_hash(rows))
    if full+renew+reject!=len(rows) or completed!=full+renew:raise AssertionError('request accounting mismatch')
    if abs(sum(latencies)-(sum(waits)+cpu_total+network_total))>max(1e-5,len(rows)*1e-6):raise AssertionError('total latency mismatch')
    return result,logs

def run(output='results/phase10',trace_csv=None,devices=(100,500),repeats=10,sessions=20,interval=5,
        workers=(4,8,16),sensitivities=(.5,.8,.95),false_alert_rates=(0,.02,.1),attack_rate=.15,
        lifetime=120,max_renewals=8,max_age=60,summary_csv=None,request_log=False):
    if repeats<1 or not devices or not workers or not sensitivities or not false_alert_rates:raise ValueError('empty/invalid sweep')
    out=Path(output);out.mkdir(parents=True,exist_ok=True);costs=load_costs(summary_csv)
    trace_input=read_trace(trace_csv) if trace_csv else None
    if trace_input is not None:devices=[len({r['device'] for r in trace_input})];repeats=1
    trials=[];trace_manifest=[]
    for n in devices:
      for rep in range(repeats):
        trace=trace_input if trace_input is not None else make_trace(n,sessions,interval,2026+rep,attack_rate)
        trace_path=out/'traces'/f'trace_n{n}_r{rep+1}.csv'
        write_trace(trace_path,trace)
        trace_manifest.append(dict(path=str(trace_path),sha256=trace_hash(trace),devices=n,trial=rep+1))
        for w in workers:
         for sens in sensitivities:
          for far in false_alert_rates:
           for suite in ('pqc','hybrid'):
            for policy in POLICIES:
             r,log=evaluate(trace,policy,suite,w,costs,sens,far,lifetime,max_renewals,max_age,log_requests=request_log)
             r.update(workers=w,sensitivity=sens,false_alert_rate=far,trial=rep+1)
             trials.append(r)
             if request_log:
              log_path=out/'request_logs'/f'n{n}_r{rep+1}_w{w}_s{sens}_f{far}_{suite}_{policy}.csv'
              log_path.parent.mkdir(parents=True,exist_ok=True)
              with log_path.open('w',newline='') as f:
               writer=csv.DictWriter(f,fieldnames=list(log[0]));writer.writeheader();writer.writerows(log)
    with (out/'trials.csv').open('w',newline='') as f:
     writer=csv.DictWriter(f,fieldnames=list(trials[0]));writer.writeheader();writer.writerows(trials)
    keys=('devices','workers','suite','policy','sensitivity','false_alert_rate')
    grouped={}
    for r in trials:grouped.setdefault(tuple(r[k] for k in keys),[]).append(r)
    summary=[]
    for key,grp in grouped.items():
     item=dict(zip(keys,key));item['repeats']=len(grp)
     for field in trials[0]:
      if field in keys or field in ('trial','trace_hash'):continue
      vals=[r[field] for r in grp if isinstance(r[field],(int,float)) and r[field] is not None]
      item[field]=round(statistics.mean(vals),6) if vals else None
     summary.append(item)
    with (out/'summary.csv').open('w',newline='') as f:
     writer=csv.DictWriter(f,fieldnames=list(summary[0]));writer.writeheader();writer.writerows(summary)
    (out/'trace_manifest.json').write_text(json.dumps(trace_manifest,indent=2))
    (out/'metadata.json').write_text(json.dumps(dict(model='synthetic FCFS trace replay with auditable latency accounting',trace_source='external CSV (user supplied)' if trace_csv else 'seeded synthetic trace',
       detector_scores='trace risk_score interpreted as uniform random score; not trained or calibrated detector',
       risk_threshold_rule='alert if risk_score < sensitivity for attacked events, else risk_score < false_alert_rate',
       limitations=['Trace scores are synthetic unless a user provides measured external scores; external input is not automatically validated as real IDS output',
       'Worker occupancy includes simulated propagation and serialization, not only CPU',
       'Rejects incur zero service and are excluded from successful-request latency; rejection rate is reported separately',
       'A full handshake clears one-time simulated exposure by assumption; not proof of post-compromise security',
       'Session states are policy-level, not connected to Phase 4 cryptographic state machine',
       'No measured network, real IoMT devices, detector training, or formal security proof'],
       costs=costs,workers=list(workers),sensitivities=list(sensitivities),false_alert_rates=list(false_alert_rates)),indent=2))
    return summary

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--output',default='results/phase10');p.add_argument('--trace-csv')
 p.add_argument('--devices',nargs='+',type=int,default=[100,500]);p.add_argument('--repeats',type=int,default=10)
 p.add_argument('--sessions',type=int,default=20);p.add_argument('--interval',type=float,default=5)
 p.add_argument('--workers',nargs='+',type=int,default=[4,8,16]);p.add_argument('--sensitivities',nargs='+',type=float,default=[.5,.8,.95])
 p.add_argument('--false-alert-rates',nargs='+',type=float,default=[0,.02,.1]);p.add_argument('--attack-rate',type=float,default=.15)
 p.add_argument('--lifetime',type=float,default=120);p.add_argument('--max-renewals',type=int,default=8);p.add_argument('--max-age',type=float,default=60)
 p.add_argument('--summary-csv');p.add_argument('--request-log',action='store_true')
 a=p.parse_args();result=run(a.output,a.trace_csv,a.devices,a.repeats,a.sessions,a.interval,a.workers,a.sensitivities,
      a.false_alert_rates,a.attack_rate,a.lifetime,a.max_renewals,a.max_age,a.summary_csv,a.request_log)
 print(f'Completed {len(result)} configurations. Summary: {a.output}/summary.csv')
 print(f'Trace manifest: {a.output}/trace_manifest.json')
if __name__=='__main__':main()
