import pytest
from pqc_iomt.phase4 import SessionManager

def test_full_and_renewal_keys_differ():
    m=SessionManager();a=m.connect(1000);b=m.connect(1001)
    assert a['mode']=='full' and b['mode']=='renew' and a['session_key']!=b['session_key']

def test_counter_and_epoch():
    m=SessionManager(epoch_seconds=10);m.connect(1000);m.connect(1011)
    assert m.state['counter']==1 and m.state['epoch']==101

def test_expiry_triggers_new_full():
    m=SessionManager(lifetime=10);m.connect(1000)
    assert m.connect(1010)['mode']=='full'

def test_revocation_forces_full():
    m=SessionManager();m.connect(1000);m.revoke()
    with pytest.raises(ValueError):m.renew(1001)
    assert m.connect(1001)['mode']=='full'

def test_client_tamper_no_state_change():
    m=SessionManager();m.connect(1000)
    with pytest.raises(ValueError):m.renew(1001,alter_client_proof=True)
    assert m.state['counter']==0

def test_server_tamper_no_state_change():
    m=SessionManager();m.connect(1000)
    with pytest.raises(ValueError):m.renew(1001,alter_server_proof=True)
    assert m.state['counter']==0

def test_replay_nonce_rejected():
    m=SessionManager();m.connect(1000);n=b'x'*32;m.renew(1001,client_nonce=n)
    with pytest.raises(ValueError):m.renew(1002,client_nonce=n)

def test_expired_renewal_rejected():
    m=SessionManager(lifetime=5);m.connect(1000)
    with pytest.raises(ValueError):m.renew(1005)

def test_hybrid_renewal():
    m=SessionManager('hybrid');m.connect(1000)
    assert m.renew(1001)['mode']=='renew'
