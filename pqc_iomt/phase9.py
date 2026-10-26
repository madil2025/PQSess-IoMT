"""Phase 9: reproducible protocol attack checks + detector-sensitivity experiments.

The protocol tests exercise real Phase-4 ML-KEM/ML-DSA session operations.
The sensitivity experiment reuses the synthetic Phase-8 risk-alert model.
Neither establishes a formal security proof or validates a real detector.
"""
from __future__ import annotations
import argparse, csv, hashlib, hmac, json, math, statistics
from pathlib import Path
from .phase4 import SessionManager, enc, mac
from .phase8 import POLICIES, make_workload, simulate
from .phase6 import load_costs

def _check_rejected(fn):
    try: fn()
    except (ValueError, RuntimeError): return True
    return False

def protocol_attack_checks(suite='pqc'):
    """Tests actual proofs and fresh KEM establishment, not an attacker network stack.

    The exposed-secret proof shows that a holder of a live chain secret can
    compute a valid client MAC for the corresponding counter. This is a
    security *failure* under active session-secret exposure, not a PASS.
    """
    m=SessionManager(suite,lifetime=120)
    m.full(1700000000)
    old=m.state['client_secret']
    old_sid=m.state['sid']
    initial_counter=m.state['counter']
    nonce=b'\x35'*32
    req=enc({'v':1,'sid':old_sid,'suite':suite,'epoch':1700000005//m.epoch_seconds,
             'counter':initial_counter+1,'nonce_c':nonce.hex(),
             'client':m.client.name,'server':m.server.name})
    forged=mac(old,b'client',req)
    compromised_can_authenticate=hmac.compare_digest(forged,mac(m.state['server_secret'],b'client',req))
    assert compromised_can_authenticate
    assert _check_rejected(lambda:m.renew(1700000005,alter_client_proof=True))
    assert m.state['counter']==initial_counter
    assert _check_rejected(lambda:m.renew(1700000005,alter_server_proof=True))
    assert m.state['counter']==initial_counter
    accepted=m.renew(1700000005,client_nonce=nonce)
    assert accepted['mode']=='renew'
    replay_rejected=_check_rejected(lambda:m.renew(1700000006,client_nonce=nonce))
    # The MAC for the old session is not valid under a fresh independent chain.
    m.full(1700000010)
    independent=m.state['client_secret']!=old and m.state['sid']!=old_sid
    old_proof_invalid=not hmac.compare_digest(forged,mac(m.state['server_secret'],b'client',req))
    m.revoke()
    revoked_rejected=_check_rejected(lambda:m.renew(1700000011))
    m.full(1700000020)
    expired_rejected=_check_rejected(lambda:m.renew(1700000140))
    return dict(suite=suite,forged_client_proof_rejected=True,forged_server_proof_rejected=True,
      replayed_nonce_rejected=replay_rejected,revoked_context_rejected=revoked_rejected,
      expired_context_rejected=expired_rejected,
      exposed_live_secret_can_generate_valid_client_mac=compromised_can_authenticate,
      fresh_authenticated_kem_rekey_established_independent_secret=independent,
      old_client_proof_invalid_after_fresh_rekey=old_proof_invalid,
      note='MAC demonstration is a local server-verification primitive, not a complete attacker handshake; crash recovery and formal PCS remain unestablished')

def sweep(output='results/phase9',devices=(100,500),repeats=30,sessions=20,interval=5,
          workers=8,attack_rate=.15,false_alert_rates=(0,.02,.1),
          sensitivities=(0,.5,.8,.95,1),lifetime=120,max_renewals=8,max_age=60,
          summary_csv=None,protocol=True):
    if repeats<1 or sessions<3 or not devices or any(n<1 for n in devices):raise ValueError('invalid sweep')
    if not all(0<=x<=1 for x in (*sensitivities,*false_alert_rates)):raise ValueError('invalid probabilities')
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    costs=load_costs(summary_csv)
    rows=[]
    # Identical seeded workloads for all policies at each detector setting.
    for n in devices:
      for sens in sensitivities:
       for far in false_alert_rates:
        for rep in range(repeats):
         workload=make_workload(n,sessions,interval,2026+rep,attack_rate,far,sens)
         for suite in ('pqc','hybrid'):
          for policy in POLICIES:
           result=simulate(workload,policy,suite,workers,lifetime,max_renewals,max_age,costs=costs)
           result.update(trial=rep+1,alert_sensitivity=sens,false_alert_rate=far)
           rows.append(result)
    with (out/'trials.csv').open('w',newline='') as f:
     w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    summary=[]
    metrics=[k for k in rows[0] if k not in ('policy','suite','devices','trial','alert_sensitivity','false_alert_rate')]
    for n in devices:
     for sens in sensitivities:
      for far in false_alert_rates:
       for suite in ('pqc','hybrid'):
        for policy in POLICIES:
         group=[r for r in rows if r['devices']==n and r['suite']==suite and r['policy']==policy and r['alert_sensitivity']==sens and r['false_alert_rate']==far]
         agg={}
         for k in metrics:
          vals=[r[k] for r in group if r[k] is not None]
          agg[k]=round(statistics.mean(vals),5) if vals else None
         summary.append(dict(devices=n,suite=suite,policy=policy,alert_sensitivity=sens,
           false_alert_rate=far,repeats=repeats,**agg))
    with (out/'summary.csv').open('w',newline='') as f:
     w=csv.DictWriter(f,fieldnames=list(summary[0]));w.writeheader();w.writerows(summary)
    checks={suite:protocol_attack_checks(suite) for suite in ('pqc','hybrid')} if protocol else {'skipped':'--skip-protocol-checks'}
    (out/'protocol_checks.json').write_text(json.dumps(checks,indent=2))
    (out/'metadata.json').write_text(json.dumps(dict(devices=list(devices),repeats=repeats,sessions=sessions,
      interval=interval,workers=workers,attack_rate=attack_rate,sensitivities=list(sensitivities),
      false_alert_rates=list(false_alert_rates),lifetime=lifetime,max_renewals=max_renewals,max_age=max_age,
      limitations=['Risk alerts and attack events are synthetic and are not measured IDS outputs',
      'The detector-sensitivity sweep changes a modeled probability, not an actual classifier',
      'Phase 8 policy simulation is not cryptographically coupled to the Phase 4 protocol execution',
      'Local protocol attack checks are unit-level adversarial cases, not network penetration testing',
      'An exposed live session secret allows a valid client MAC; fresh rekey assumes protected signing keys and attacker departure',
      'No formal proof, crash-safe persistence, actual device/network energy measurement, or live attack traces',
      'Repeated trials share the same deterministic model; confidence intervals do not account for model uncertainty'],
      calibrated_costs=costs),indent=2))
    return summary

def main():
 p=argparse.ArgumentParser()
 p.add_argument('--devices',nargs='+',type=int,default=[100,500]);p.add_argument('--repeats',type=int,default=30)
 p.add_argument('--sessions',type=int,default=20);p.add_argument('--interval',type=float,default=5)
 p.add_argument('--workers',type=int,default=8);p.add_argument('--attack-rate',type=float,default=.15)
 p.add_argument('--false-alert-rates',nargs='+',type=float,default=[0,.02,.1])
 p.add_argument('--sensitivities',nargs='+',type=float,default=[0,.5,.8,.95,1])
 p.add_argument('--lifetime',type=float,default=120);p.add_argument('--max-renewals',type=int,default=8)
 p.add_argument('--max-age',type=float,default=60);p.add_argument('--summary-csv',default=None)
 p.add_argument('--output',default='results/phase9');p.add_argument('--skip-protocol-checks',action='store_true')
 a=p.parse_args()
 results=sweep(a.output,a.devices,a.repeats,a.sessions,a.interval,a.workers,a.attack_rate,
    a.false_alert_rates,a.sensitivities,a.lifetime,a.max_renewals,a.max_age,a.summary_csv,not a.skip_protocol_checks)
 print('Completed',len(results),'configurations. Summary:',str(Path(a.output)/'summary.csv'))
 print('Protocol checks:',str(Path(a.output)/'protocol_checks.json'))
if __name__=='__main__':main()
