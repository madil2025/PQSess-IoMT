import os,pytest
from pqc_iomt.phase3 import TicketAuthority,setup,gateway_relay

@pytest.fixture(scope='module')
def session():
    authority=TicketAuthority(lifetime=120)
    a,b,psk,ticket,tid,full=setup('pqc',authority)
    return authority,a,b,psk,ticket,tid

def test_resume(session):
    auth,a,b,psk,ticket,tid=session
    r=auth.resume(ticket,a.name,b.name,'pqc',psk)
    assert len(r['session_key'])==32

def test_replay(session):
    auth,a,b,psk,ticket,tid=session
    nonce=os.urandom(32)
    auth.resume(ticket,a.name,b.name,'pqc',psk,nonce_c=nonce)
    with pytest.raises(ValueError,match='replayed'): auth.resume(ticket,a.name,b.name,'pqc',psk,nonce_c=nonce)

def test_wrong_psk(session):
    auth,a,b,psk,ticket,tid=session
    with pytest.raises(ValueError,match='authentication failed'):
        auth.resume(ticket,a.name,b.name,'pqc',os.urandom(32))

def test_tampered_proof(session):
    auth,a,b,psk,ticket,tid=session
    with pytest.raises(ValueError,match='authentication failed'):
        auth.resume(ticket,a.name,b.name,'pqc',psk,alter_proof=True)

def test_wrong_identity(session):
    auth,a,b,psk,ticket,tid=session
    with pytest.raises(ValueError,match='identity'):
        auth.resume(ticket,'other',b.name,'pqc',psk)

def test_tampered_ticket(session):
    auth,a,b,psk,ticket,tid=session
    bad=bytearray(ticket);bad[-1]^=1
    with pytest.raises(ValueError,match='invalid ticket'):
        auth.resume(bytes(bad),a.name,b.name,'pqc',psk)

def test_expiry():
    auth=TicketAuthority(lifetime=5)
    a,b,psk,ticket,tid,full=setup('classical',auth)
    record=auth.open(ticket)
    with pytest.raises(ValueError,match='expired'):
        auth.resume(ticket,a.name,b.name,'classical',psk,now=record['expires'])

def test_revocation():
    auth=TicketAuthority()
    a,b,psk,ticket,tid,full=setup('classical',auth)
    auth.revoke(tid)
    with pytest.raises(ValueError,match='revoked'):
        auth.resume(ticket,a.name,b.name,'classical',psk)

def test_gateway_relay(session):
    auth,a,b,psk,ticket,tid=session
    assert len(gateway_relay(auth,ticket,a.name,b.name,'pqc',psk)['session_key'])==32

def test_fresh_keys(session):
    auth,a,b,psk,ticket,tid=session
    assert auth.resume(ticket,a.name,b.name,'pqc',psk)['session_key'] != auth.resume(ticket,a.name,b.name,'pqc',psk)['session_key']
