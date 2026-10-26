"""Time-aware PQC session renewal experiment (in-process research prototype)."""
import argparse, csv, math, statistics, json, platform
from pathlib import Path
from .phase4 import SessionManager

class TimeAwareSessionManager(SessionManager):
    def __init__(self, suite='pqc', lifetime=120, max_renewals=8, max_age=60):
        super().__init__(suite=suite, lifetime=lifetime)
        if max_renewals < 1 or max_age < 1: raise ValueError('invalid limits')
        self.max_renewals=max_renewals; self.max_age=max_age; self.renewals=0
    def full(self, now=None):
        result=super().full(now); self.renewals=0; return result
    def renew(self, now=None, **kwargs):
        result=super().renew(now, **kwargs); self.renewals+=1; return result
    def connect_policy(self, now, policy='time_aware'):
        if policy not in ('always_full','session_renewal','time_aware'): raise ValueError('invalid policy')
        if self.state and self.state['sid'] in self.revoked:
            raise ValueError('revoked: enrollment required')
        if policy=='always_full': return self.full(now)
        if self.state is None or now<self.state['issued'] or now>=self.state['expires']:
            return self.full(now)
        if policy=='time_aware' and (self.renewals>=self.max_renewals or now-self.state['issued']>=self.max_age):
            return self.full(now)
        return self.renew(now)

def benchmark(repeats=20,sessions=20,interval=5,lifetimes=(15,30,60,120),max_renewals=8,max_age=60,warmup=2,output='results/phase5'):
    if repeats<2 or sessions<2 or interval<1 or warmup<0 or not lifetimes or min(lifetimes)<1: raise ValueError('invalid arguments')
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    trials=[];policies=('always_full','session_renewal','time_aware')
    for lifetime in lifetimes:
        for suite in ('pqc','hybrid'):
            for policy in policies:
                for trial in range(-warmup,repeats):
                    mgr=TimeAwareSessionManager(suite,lifetime,max_renewals,max_age)
                    elapsed=0;bytes_sent=0;full=0
                    for index in range(sessions):
                        r=mgr.connect_policy(1700000000+index*interval,policy)
                        elapsed+=r['duration_ms'];bytes_sent+=r['handshake_bytes'];full+=r['mode']=='full'
                    if trial>=0:
                        trials.append(dict(suite=suite,policy=policy,lifetime_s=lifetime,interval_s=interval,sessions=sessions,trial=trial+1,total_ms=round(elapsed,6),total_bytes=bytes_sent,full_count=full,renew_count=sessions-full))
    with (out/'trials.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(trials[0]));w.writeheader();w.writerows(trials)
    summary=[]
    for lifetime in lifetimes:
        for suite in ('pqc','hybrid'):
            for policy in policies:
                group=[r for r in trials if (r['lifetime_s'],r['suite'],r['policy'])==(lifetime,suite,policy)]
                times=sorted(r['total_ms'] for r in group)
                summary.append(dict(suite=suite,policy=policy,lifetime_s=lifetime,sessions=sessions,repeats=repeats,median_total_ms=round(statistics.median(times),6),p95_total_ms=round(times[math.ceil(.95*len(times))-1],6),mean_total_bytes=round(statistics.mean(r['total_bytes'] for r in group),2),mean_full_handshakes=round(statistics.mean(r['full_count'] for r in group),3)))
    with (out/'summary.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(summary[0]));w.writeheader();w.writerows(summary)
    (out/'metadata.json').write_text(json.dumps(dict(python=platform.python_version(),platform=platform.platform(),repeats=repeats,sessions=sessions,interval=interval,lifetimes=list(lifetimes),max_renewals=max_renewals,max_age=max_age,warmup=warmup,limitations=['in-process simulation','no network delays','no post-compromise recovery guarantee','process overhead differs between full and renewal']),indent=2))
    return summary

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--repeats',type=int,default=20);p.add_argument('--sessions',type=int,default=20)
    p.add_argument('--interval',type=int,default=5);p.add_argument('--lifetimes',nargs='+',type=int,default=[15,30,60,120])
    p.add_argument('--max-renewals',type=int,default=8);p.add_argument('--max-age',type=int,default=60)
    p.add_argument('--warmup',type=int,default=2);p.add_argument('--output',default='results/phase5')
    a=p.parse_args()
    for row in benchmark(a.repeats,a.sessions,a.interval,a.lifetimes,a.max_renewals,a.max_age,a.warmup,a.output): print(row)
if __name__=='__main__': main()
