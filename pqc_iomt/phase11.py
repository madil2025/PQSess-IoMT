"""Phase 11: paired statistical audit, request-level diagnostics, and real protocol conformance.

The simulator and cryptographic conformance test are separate. No real IDS or network is claimed.
"""
from __future__ import annotations
import argparse, csv, json, math, random, statistics
from pathlib import Path
from .phase10 import evaluate, make_trace, read_trace, write_trace, trace_hash
from .phase6 import load_costs
from .phase4 import SessionManager
from .phase8 import decide

POLICIES=('always_full','session_renewal','periodic_matched','risk_adaptive')

def percentile(values, p):
    if not values:return None
    s=sorted(values)
    return s[max(0,min(len(s)-1,math.ceil(p*len(s))-1))]

def bootstrap_ci(pairs, seed=2027, iterations=2000):
    """Paired percentile bootstrap CI for the mean within-trace difference."""
    if not pairs: return (None,None)
    rng=random.Random(seed); n=len(pairs); samples=[]
    for _ in range(iterations):
        samples.append(sum(pairs[rng.randrange(n)] for __ in range(n))/n)
    return (percentile(samples,.025),percentile(samples,.975))

def diagnostic(rows):
    """Summarize a Phase 10 request log, preserving accepted/rejected distinction."""
    modes={}
    for row in rows:
        mode=row['mode']; group=modes.setdefault(mode,[]);group.append(row)
    out={}
    for mode,group in modes.items():
        completed=[r for r in group if str(r.get('latency_ms','')).strip()]
        out[mode]={'requests':len(group),'completed':len(completed),
          'mean_latency_ms':statistics.mean(float(r['latency_ms']) for r in completed) if completed else None,
          'mean_queue_ms':statistics.mean(float(r['queue_ms']) for r in completed) if completed else None,
          'p95_latency_ms':percentile([float(r['latency_ms']) for r in completed],.95)}
        for r in completed:
            latency=float(r['latency_ms']); components=sum(float(r[k]) for k in ('queue_ms','crypto_ms','network_ms'))
            if abs(latency-components)>0.00001:raise AssertionError('request latency decomposition fails')
    return out

def real_protocol_conformance(suite='pqc'):
    """Actually call SessionManager full/renew according to decisions on a short clean trace.

    This is an in-process cryptographic conformance check, not network integration,
    compromise detection, or a measured policy latency benchmark.
    """
    now0=1700000000
    results={}
    for policy in POLICIES:
        manager=SessionManager(suite,lifetime=120)
        renewals=0;last_full=None;observed=[];expected=[]
        for j in range(6):
            now=now0+j*5;age=math.inf if last_full is None else now-last_full
            # deterministic synthetic alert at j=3 only
            alert=j==3
            mode=decide(policy,j,age,renewals,alert,False,120,8,60)
            if mode=='reject':raise AssertionError('unexpected reject in clean conformance trace')
            actual=manager.full(now) if mode=='full' else manager.renew(now)
            expected.append(mode);observed.append(actual['mode'])
            if actual['mode']!=mode:raise AssertionError('policy/cryptographic action mismatch')
            if mode=='full':last_full=now;renewals=0
            else:renewals+=1
        results[policy]={'expected':expected,'executed':observed,'match':expected==observed}
    return results

def run(output='results/phase11',trace_csv=None,devices=(100,500),repeats=30,sessions=20,interval=5,
        workers=(4,8,16),sensitivity=.8,false_alert_rate=.02,attack_rate=.15,
        lifetime=120,max_renewals=8,max_age=60,summary_csv=None,
        protocol_checks=False,request_log=False,bootstrap_iterations=2000):
    if repeats<1 or not workers or any(w<1 for w in workers) or bootstrap_iterations<100:raise ValueError('invalid arguments')
    out=Path(output);out.mkdir(parents=True,exist_ok=True);costs=load_costs(summary_csv)
    external=read_trace(trace_csv) if trace_csv else None
    if external is not None:devices=[len({r['device'] for r in external})];repeats=1
    trials=[];manifest=[];diagnostics=[]
    for n in devices:
        for rep in range(repeats):
            trace=external if external is not None else make_trace(n,sessions,interval,2026+rep,attack_rate)
            path=out/'traces'/f'n{n}_r{rep+1}.csv';write_trace(path,trace)
            manifest.append({'path':str(path),'sha256':trace_hash(trace),'trial':rep+1,'devices':n})
            for workers_count in workers:
                for suite in ('pqc','hybrid'):
                    for policy in POLICIES:
                        result,log=evaluate(trace,policy,suite,workers_count,costs,sensitivity,false_alert_rate,
                          lifetime,max_renewals,max_age,log_requests=True)
                        result.update(trial=rep+1,workers=workers_count,sensitivity=sensitivity,false_alert_rate=false_alert_rate)
                        trials.append(result)
                        diagnostics.append(dict(devices=n,trial=rep+1,workers=workers_count,suite=suite,policy=policy,**diagnostic(log)))
                        if request_log:
                            log_path=out/'request_logs'/f'n{n}_r{rep+1}_w{workers_count}_{suite}_{policy}.csv'
                            log_path.parent.mkdir(parents=True,exist_ok=True)
                            with log_path.open('w',newline='') as f:
                                writer=csv.DictWriter(f,fieldnames=list(log[0]));writer.writeheader();writer.writerows(log)
    with (out/'trials.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(trials[0]));writer.writeheader();writer.writerows(trials)
    (out/'request_diagnostics.json').write_text(json.dumps(diagnostics,indent=2))
    (out/'trace_manifest.json').write_text(json.dumps(manifest,indent=2))
    comparisons=[]
    group={}
    for row in trials:group[(row['devices'],row['workers'],row['suite'],row['trial'],row['trace_hash'],row['policy'])]=row
    for n in devices:
      for w in workers:
       for suite in ('pqc','hybrid'):
        for target in ('session_renewal','risk_adaptive','always_full'):
         matched=[]
         for rep in range(1,repeats+1):
            key_prefix=(n,w,suite,rep)
            base=next((r for r in trials if (r['devices'],r['workers'],r['suite'],r['trial'],r['policy'])==(*key_prefix,'periodic_matched')),None)
            alt=next((r for r in trials if (r['devices'],r['workers'],r['suite'],r['trial'],r['policy'])==(*key_prefix,target)),None)
            if base is None or alt is None:continue
            if base['trace_hash']!=alt['trace_hash']:raise AssertionError('unpaired trace')
            matched.append((base,alt))
         for metric in ('mean_latency_ms','mean_queue_ms','compromised_renewal_accept_rate','full_count','wire_bytes','reject_count'):
            diffs=[a[metric]-b[metric] for b,a in matched if a[metric] is not None and b[metric] is not None]
            lo,hi=bootstrap_ci(diffs,iterations=bootstrap_iterations)
            comparisons.append({'devices':n,'workers':w,'suite':suite,'baseline':'periodic_matched','comparison':target,
               'metric':metric,'paired_trials':len(diffs),'mean_difference':statistics.mean(diffs) if diffs else None,
               'ci95_low':lo,'ci95_high':hi,'ci_method':'paired percentile bootstrap'})
    with (out/'paired_comparisons.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(comparisons[0]));writer.writeheader();writer.writerows(comparisons)
    if protocol_checks:
        (out/'protocol_conformance.json').write_text(json.dumps({s:real_protocol_conformance(s) for s in ('pqc','hybrid')},indent=2))
    (out/'metadata.json').write_text(json.dumps({'trace_source':'external, provenance unverified' if trace_csv else 'seeded synthetic',
       'paired_trials':repeats,'bootstrap_iterations':bootstrap_iterations,
       'known_model_limitations':['Phase 10 scheduling retained: gateway worker is occupied during modeled network delay, which can overestimate CPU congestion',
       'Authentication state updates occur on simulated arrival, before gateway completion; queueing can make ordering noncausal',
       'Rejected requests have zero processing/network cost and are excluded from successful latency',
       'A full handshake clears modeled compromise by assumption; not proof of compromise recovery',
       'The protocol conformance check executes real crypto but is separate from the gateway simulation',
       'Synthetic scores are not a trained detector; external trace provenance must be established separately',
       'Bootstrap confidence intervals capture variation over sampled traces, not uncertainty in simulation assumptions'],
       'costs':costs},indent=2))
    return comparisons

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',default='results/phase11');p.add_argument('--trace-csv')
    p.add_argument('--devices',nargs='+',type=int,default=[100,500]);p.add_argument('--repeats',type=int,default=30)
    p.add_argument('--sessions',type=int,default=20);p.add_argument('--interval',type=float,default=5)
    p.add_argument('--workers',nargs='+',type=int,default=[4,8,16]);p.add_argument('--sensitivity',type=float,default=.8)
    p.add_argument('--false-alert-rate',type=float,default=.02);p.add_argument('--attack-rate',type=float,default=.15)
    p.add_argument('--lifetime',type=float,default=120);p.add_argument('--max-renewals',type=int,default=8)
    p.add_argument('--max-age',type=float,default=60);p.add_argument('--summary-csv')
    p.add_argument('--protocol-checks',action='store_true');p.add_argument('--request-log',action='store_true')
    p.add_argument('--bootstrap-iterations',type=int,default=2000)
    a=p.parse_args()
    comparisons=run(a.output,a.trace_csv,a.devices,a.repeats,a.sessions,a.interval,a.workers,a.sensitivity,
      a.false_alert_rate,a.attack_rate,a.lifetime,a.max_renewals,a.max_age,a.summary_csv,
      a.protocol_checks,a.request_log,a.bootstrap_iterations)
    print(f'Completed {len(comparisons)} paired metric comparisons: {a.output}/paired_comparisons.csv')
    print(f'Per-request diagnostics: {a.output}/request_diagnostics.json')
    if a.protocol_checks:print(f'Cryptographic conformance: {a.output}/protocol_conformance.json')
if __name__=='__main__':main()
