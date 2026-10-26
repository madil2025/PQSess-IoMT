import pytest
from pqc_iomt.phase2 import Identity, run_handshake

@pytest.mark.parametrize('suite',['classical','pqc','hybrid'])
def test_handshake(suite):
    a=Identity('A',suite!='classical');b=Identity('B',suite!='classical')
    result=run_handshake(suite,a,b)
    assert len(result['session_key'])==32
    assert result['handshake_bytes']>0

@pytest.mark.parametrize('suite',['classical','pqc','hybrid'])
def test_signature_tamper(suite):
    i=Identity('A',suite!='classical')
    sigs=i.authenticate(b'original',suite)
    with pytest.raises(Exception): i.check(b'changed',sigs,suite)

def test_ephemeral_sessions_differ():
    a=Identity('A',True);b=Identity('B',True)
    assert run_handshake('hybrid',a,b)['session_key']!=run_handshake('hybrid',a,b)['session_key']
