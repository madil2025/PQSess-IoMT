import pytest
from pqc_iomt.phase7 import simulate,plan_modes,compromise_checks,run

def test_policy_schedule():
    assert plan_modes(20,5,120,'always_full').count('full')==20
    assert plan_modes(20,5,120,'session_renewal').count('full')==1
    assert plan_modes(20,5,120,'time_aware').count('full')==3
    assert plan_modes(20,5,120,'periodic_matched')==plan_modes(20,5,120,'time_aware')

def test_more_workers_less_queue():
    a=simulate(devices=100,sessions=20,gateway_workers=1)
    b=simulate(devices=100,sessions=20,gateway_workers=8)
    assert b['mean_queue_ms']<a['mean_queue_ms']

def test_counts_and_zero_loss():
    r=simulate(devices=10,sessions=20,loss=0)
    assert r['requests']==200 and r['failed_requests']==0
    assert r['full_count']==10 and r['renew_count']==190

def test_repeatable():
    assert simulate(devices=10,loss=.05,seed=77)==simulate(devices=10,loss=.05,seed=77)

def test_invalid():
    with pytest.raises(ValueError):simulate(devices=0)
    with pytest.raises(ValueError):simulate(loss=1)

def test_compromise_pqc():
    r=compromise_checks('pqc')
    assert r['formal_post_compromise_security']=='NOT ESTABLISHED'

def test_compromise_hybrid():
    r=compromise_checks('hybrid')
    assert r['fresh_authenticated_kem_rekey']=='NEW INDEPENDENT SECRET ESTABLISHED'

def test_outputs(tmp_path):
    s,r=run(str(tmp_path),devices=(10,),workers=(1,2),repeats=1,sessions=3)
    assert len(s)==16
    assert (tmp_path/'summary.csv').exists()
    assert (tmp_path/'recovery_checks.json').exists()
