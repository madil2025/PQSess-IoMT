import pytest
from pqc_iomt.phase5 import TimeAwareSessionManager,benchmark

def test_renewal():
    m=TimeAwareSessionManager(max_age=60)
    assert m.connect_policy(1000)['mode']=='full'
    assert m.connect_policy(1005)['mode']=='renew'

def test_expiration():
    m=TimeAwareSessionManager(lifetime=15,max_age=1000)
    assert m.connect_policy(1000)['mode']=='full'
    assert m.connect_policy(1015)['mode']=='full'

def test_renewal_limit():
    m=TimeAwareSessionManager(max_renewals=2,max_age=1000)
    assert [m.connect_policy(1000+i)['mode'] for i in range(4)]==['full','renew','renew','full']

def test_max_age():
    m=TimeAwareSessionManager(max_age=10)
    assert m.connect_policy(1000)['mode']=='full'
    assert m.connect_policy(1009)['mode']=='renew'
    assert m.connect_policy(1010)['mode']=='full'

def test_revocation():
    m=TimeAwareSessionManager();m.connect_policy(1000);m.revoke()
    with pytest.raises(ValueError,match='revoked'):m.connect_policy(1001)

def test_benchmark(tmp_path):
    r=benchmark(repeats=2,sessions=3,lifetimes=(15,),warmup=0,output=str(tmp_path))
    assert len(r)==6
    assert (tmp_path/'summary.csv').exists()
