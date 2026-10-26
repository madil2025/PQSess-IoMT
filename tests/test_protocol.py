import pytest
from pqc_iomt.core import Device, AuthServer, handshake, encrypt_message, decrypt_message, verify, canonical, unb64

@pytest.fixture(scope='module')
def env():
    server=AuthServer(epoch_seconds=60)
    a=Device.create('a');b=Device.create('b')
    server.register(a);server.register(b)
    return server,a,b

def test_credential_signature(env):
    s,a,b=env
    cert=s.credential('a',now=120)
    assert s.validate(cert,now=120)['device_id']=='a'
    assert verify(s.sign_public,canonical(cert['body']),unb64(cert['signature']))

def test_expired_epoch(env):
    s,a,b=env
    cert=s.credential('a',now=120)
    with pytest.raises(ValueError,match='Expired'):
        s.validate(cert,now=180)

def test_handshake_and_encrypted_message(env):
    s,a,b=env
    result=handshake(a,b,s)
    sid=b'unique-session-id'
    pkt=encrypt_message(result['session_key'],b'patient telemetry',1,sid)
    seen=set()
    assert decrypt_message(result['session_key'],pkt,sid,seen)==b'patient telemetry'
    with pytest.raises(ValueError,match='Replay'):
        decrypt_message(result['session_key'],pkt,sid,seen)

def test_tampered_packet(env):
    s,a,b=env
    result=handshake(a,b,s)
    pkt=encrypt_message(result['session_key'],b'data',2,b'session')
    with pytest.raises(Exception):
        decrypt_message(result['session_key'],pkt,b'wrong-session',set())

def test_revocation(env):
    s,a,b=env
    s.revoked.add('a')
    with pytest.raises(ValueError):
        handshake(a,b,s)
    s.revoked.remove('a')

def test_invalid_credential_signature(env):
    s,a,b=env
    cert=s.credential('a',now=120)
    cert['body']['device_id']='b'
    with pytest.raises(ValueError):
        s.validate(cert,now=120)
