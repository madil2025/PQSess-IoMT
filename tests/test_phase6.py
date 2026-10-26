import pytest
from pqc_iomt.phase6 import security_checks,simulate,run,load_costs

def test_security_pqc():
    c=security_checks("pqc")
    assert all(v=="PASS" for k,v in c.items() if not k.startswith(("post_compromise","crash_","formal_"))),c

def test_security_hybrid():
    c=security_checks("hybrid")
    assert all(v=="PASS" for k,v in c.items() if not k.startswith(("post_compromise","crash_","formal_"))),c

def test_deterministic_network():
    a=simulate(devices=10,sessions=3,seed=99)
    b=simulate(devices=10,sessions=3,seed=99)
    assert a==b

def test_network_policy_counts():
    for policy in ("always_full","session_renewal","time_aware"):
        r=simulate(devices=10,sessions=20,policy=policy)
        assert r["full_count"]+r["renew_count"]==200
        assert r["total_wire_bytes"]>0

def test_loss_overhead():
    a=simulate(devices=10,sessions=10,loss=0,seed=7)
    b=simulate(devices=10,sessions=10,loss=.5,seed=7)
    assert b["total_wire_bytes"]>=a["total_wire_bytes"]

def test_bad_input():
    with pytest.raises(ValueError):simulate(devices=0)

def test_output(tmp_path):
    summary,checks=run(output=str(tmp_path),devices=(10,),losses=(0,),repeats=1,sessions=3)
    assert len(summary)==6
    assert (tmp_path/"summary.csv").exists()
    assert (tmp_path/"security_checks.json").exists()
