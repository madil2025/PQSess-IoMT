import csv,pytest
from pqc_iomt.phase10 import make_trace,write_trace,read_trace,trace_hash,evaluate,run
from pqc_iomt.phase6 import load_costs

def test_trace_replay(tmp_path):
 t=make_trace(8,5,1);p=tmp_path/'trace.csv';write_trace(p,t)
 assert trace_hash(t)==trace_hash(read_trace(p))

def test_invalid_duplicate(tmp_path):
 t=make_trace(2,3,1);p=tmp_path/'x.csv';write_trace(p,t+[t[0]])
 with pytest.raises(ValueError):read_trace(p)

@pytest.mark.parametrize('policy',('always_full','session_renewal','periodic_matched','risk_adaptive'))
def test_accounting(policy):
 t=make_trace(10,5,1);r,logs=evaluate(t,policy,'pqc',4,load_costs(),log_requests=True)
 assert r['full_count']+r['renew_count']+r['reject_count']==len(t)
 assert len(logs)==len(t)
 accepted=[x for x in logs if x['mode']!='reject']
 assert abs(sum(float(x['latency_ms']) for x in accepted)-sum(float(x['queue_ms'])+float(x['crypto_ms'])+float(x['network_ms']) for x in accepted))<.01

def test_paired_trace(tmp_path):
 t=make_trace(10,5,1);c=load_costs()
 a,_=evaluate(t,'periodic_matched','pqc',4,c,sensitivity=0,false_alert_rate=0)
 b,_=evaluate(t,'risk_adaptive','pqc',4,c,sensitivity=0,false_alert_rate=0)
 assert a=={**b,'policy':'periodic_matched'}

def test_trace_run(tmp_path):
 t=make_trace(5,4,1);p=tmp_path/'in.csv';write_trace(p,t)
 summary=run(str(tmp_path/'out'),str(p),workers=[2],sensitivities=[.8],false_alert_rates=[.02])
 assert len(summary)==8
 assert (tmp_path/'out/trace_manifest.json').exists()
