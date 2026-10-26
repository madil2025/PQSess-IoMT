import pytest
from pqc_iomt.phase12 import evaluate
from pqc_iomt.phase10 import make_trace
from pqc_iomt.phase6 import load_costs

def test_all_policies_accounting():
    trace=make_trace(4,5,1,2026,.5)
    for policy in ('always_full','session_renewal','periodic_matched','risk_adaptive'):
        r,logs=evaluate(trace,policy,'pqc',2,load_costs(),log_requests=True)
        assert r['full_count']+r['renew_count']+r['reject_count']==len(trace)
        assert r['max_concurrent_cpu']<=2
        assert all(abs(float(x['latency_ms'])-float(x['queue_ms'])-float(x['crypto_ms'])-float(x['network_ms']))<1e-5 for x in logs if x['latency_ms']!='')

def test_per_device_serialized_commit():
    trace=make_trace(1,4,.001,2026,0)
    r,logs=evaluate(trace,'session_renewal','pqc',4,load_costs())
    rows=sorted((x for x in logs if x['mode']!='reject'),key=lambda x:x['session'])
    assert [x['mode'] for x in rows]==['full','renew','renew','renew']
    assert all(rows[i]['ready_ms']>=rows[i-1]['commit_ms'] for i in range(1,len(rows)))

def test_network_does_not_block_cpu():
    trace=make_trace(2,2,5,2026,0)
    r,logs=evaluate(trace,'always_full','pqc',1,load_costs(),one_way_ms=1000)
    assert r['max_concurrent_cpu']==1
    assert min(x['commit_ms'] for x in logs)>min(x['arrival_ms'] for x in logs)

def test_reject_no_commit():
    trace=make_trace(2,4,5,2026,1)
    for x in trace:
        if x['session']>=1:x['revoked']=1
    r,logs=evaluate(trace,'risk_adaptive','pqc',2,load_costs())
    assert r['reject_count']>0
    assert all(x['commit_ms']=='' for x in logs if x['mode']=='reject')

def test_invalid_parameters():
    with pytest.raises(ValueError):evaluate(make_trace(2,3,5), 'risk_adaptive','pqc',0,load_costs())
