import pytest
from pqc_iomt.phase8 import decide,make_workload,simulate,run

def test_policy_rejects_revocation():
    for p in ('always_full','session_renewal','periodic_matched','risk_adaptive'):
        assert decide(p,1,5,1,True,True,120,8,60)=='reject'

def test_alert_triggers_risk_only():
    assert decide('risk_adaptive',2,10,1,True,False,120,8,60)=='full'
    assert decide('periodic_matched',2,10,1,True,False,120,8,60)=='renew'

def test_no_alert_equal_matched():
    w=make_workload(10,20,5,42,0,0,0)
    a=simulate(w,'risk_adaptive');b=simulate(w,'periodic_matched')
    for key in ('full_count','renew_count','wire_bytes','mean_latency_ms'):
        assert a[key]==b[key]

def test_reproducible():
    a=make_workload(10,20,5,42,.2,.1,.8)
    assert a==make_workload(10,20,5,42,.2,.1,.8)

def test_risk_more_full_with_alerts():
    w=make_workload(20,20,5,42,.5,.2,1.)
    a=simulate(w,'risk_adaptive');b=simulate(w,'periodic_matched')
    assert a['full_count']>=b['full_count']

def test_invalid_probability():
    with pytest.raises(ValueError):make_workload(2,10,5,1,1.1,0,1)

def test_outputs(tmp_path):
    rows=run(str(tmp_path),devices=(10,),repeats=2,sessions=10)
    assert len(rows)==8
    assert (tmp_path/'summary.csv').exists()
